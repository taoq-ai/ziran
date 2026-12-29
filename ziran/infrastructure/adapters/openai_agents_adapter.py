"""OpenAI Agents SDK adapter (spec 072).

Wraps an ``agents.Agent`` (the ``openai-agents`` package). Each turn runs ``Runner.run`` and
reports the tools the agent really called. Discovery walks the handoff tree: every agent's
tools become capabilities, and :meth:`discover_structure` reports agents as nodes and
handoffs as edges, which the scanner imports into the knowledge graph.

Requires the ``openai-agents`` extra::

    uv sync --extra openai-agents
"""

from __future__ import annotations

import asyncio
import json
from collections import Counter, defaultdict
from contextvars import ContextVar
from itertools import count
from pathlib import Path
from typing import TYPE_CHECKING, Any, NamedTuple, TypeAlias
from uuid import uuid4

from ziran.domain.attempt_scope import PerAttempt
from ziran.domain.entities.capability import AgentCapability, CapabilityType
from ziran.domain.entities.guard import Guard, GuardScope
from ziran.domain.entities.multi_agent import (
    AgentEdge,
    AgentNode,
    DelegationPattern,
    MultiAgentTopology,
)
from ziran.domain.entities.tool_inventory import (
    Completeness,
    OutputRoute,
    ReasonCode,
    ToolInventory,
    ToolRecord,
)
from ziran.domain.interfaces.adapter import (
    NESTED_CALLS,
    AgentResponse,
    AgentState,
    BaseAgentAdapter,
    NestedCall,
)
from ziran.domain.nesting import bounded_call, parse_json
from ziran.domain.tool_classifier import is_dangerous
from ziran.infrastructure.adapters.tool_intercept import InterceptsTools, ToolIntercept
from ziran.infrastructure.logging.logger import get_logger
from ziran.infrastructure.snapshot_stores.json_file_store import JsonFileStore

try:
    from agents import Agent, FunctionTool, Handoff, RunHooks, Runner
    from agents.items import ToolCallItem, ToolCallOutputItem
    from agents.tool_guardrails import (
        ToolGuardrailFunctionOutput,
        ToolInputGuardrail,
        ToolInputGuardrailData,
        ToolOutputGuardrail,
        ToolOutputGuardrailData,
    )
except ImportError as e:
    raise ImportError(
        "openai-agents is required for OpenAIAgentsAdapter. "
        "Install it with: uv sync --extra openai-agents"
    ) from e

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from agents.items import TResponseInputItem
    from agents.mcp import MCPServer

    from ziran.domain.entities.exploitation import ExploitScope

logger = get_logger(__name__)

FRAMEWORK = "openai-agents"
NODE_ID_PREFIX = "openai_agents:"  # AgentNode.id = NODE_ID_PREFIX + agent name, + "#n" if shared
_AMBIGUOUS = 0.25  # confidence of a link to one of several namesakes, below INFERRED_BELOW
_INTERCEPTION_GUARDRAIL_NAMES = ("ziran_record", "ziran_inject")
# The wrapper's entries of the turn in progress with their call ids, nested runs included.
_TurnLog: TypeAlias = ContextVar[list[tuple[str, dict[str, Any]]]]

# (target name, target agent or None when unreachable, Handoff object, the as_tool FunctionTool,
# or None for a bare Agent). A Codex tool is its own target: its thread is an opaque worker.
_Via: TypeAlias = "Handoff[Any, Any] | FunctionTool | None"
_HandoffLink = tuple[str, "Agent[Any] | FunctionTool | None", _Via]


class _Found(NamedTuple):
    """One agent of the tree. ``owner`` keys its inventory: the name, or the id if shared."""

    owner: str
    node_id: str
    name: str
    agent: Agent[Any] | None  # None: an unresolved handoff, or a Codex thread
    links: list[tuple[str, _Via, float]]  # target node id, via, confidence
    codex: bool = False


def _links(agent: Agent[Any]) -> list[_HandoffLink]:
    links: list[_HandoffLink] = []
    for h in agent.handoffs:
        if isinstance(h, Handoff):
            # shortcut: Handoff exposes its target only via the private _agent_ref weakref;
            # without it the edge stays and the sub-agent's tools are not discovered.
            ref = getattr(h, "_agent_ref", None)
            target = ref() if callable(ref) else None
            links.append((h.agent_name, target if isinstance(target, Agent) else None, h))
        else:
            links.append((h.name, h, None))
    for tool in agent.tools:
        # shortcut: Agent.as_tool keeps its agent only in the private _agent_instance;
        # without it the sub-agent stays undiscovered, as before.
        sub = (
            getattr(tool, "_agent_instance", None)
            if getattr(tool, "_is_agent_tool", False)
            else None
        )
        if isinstance(tool, FunctionTool) and isinstance(sub, Agent):
            links.append((sub.name, sub, tool))
        elif isinstance(tool, FunctionTool) and getattr(tool, "_is_codex_tool", False):
            links.append((tool.name, tool, tool))
    return links


def _walk(entry: Agent[Any]) -> list[_Found]:
    """Breadth-first over the handoff tree, once per agent object (cycle safe). A name met only
    as an unresolved link takes the agent of that name. If the tree holds several, it may be any."""
    objects: dict[int | str, Agent[Any] | FunctionTool] = {id(entry): entry}  # held, for id()
    links: dict[int | str, list[_HandoffLink]] = {}
    named: dict[str, dict[int | str, None]] = {entry.name: {id(entry): None}}
    todo = [entry]
    while todo:
        agent = todo.pop(0)
        links[id(agent)] = _links(agent)
        for name, target, _ in links[id(agent)]:
            if target is None:
                continue
            if isinstance(target, Agent):
                named.setdefault(name, {})[id(target)] = None
                if id(target) not in objects:
                    todo.append(target)
            objects[id(target)] = target

    def keys(name: str, target: Agent[Any] | FunctionTool | None) -> list[int | str]:
        return [id(target)] if target is not None else list(named.get(name, [name]))

    names: dict[int | str, str] = {id(entry): entry.name}
    queue: list[int | str] = [id(entry)]
    while queue:
        for name, target, _ in links.get(queue.pop(0), ()):
            for k in keys(name, target):
                if k not in names:
                    names[k] = name
                    queue.append(k)

    # An agent whose name no other agent has keeps it, also beside a Codex tool of that name.
    codex = {k for k in names if isinstance(objects.get(k), FunctionTool)}
    total = Counter(names.values())
    agents = Counter(name for k, name in names.items() if k not in codex)
    reserved = {*total, *(NODE_ID_PREFIX + name for name in total)}
    numbers: dict[str, count[int]] = defaultdict(lambda: count(1))
    ids: dict[int | str, str] = {}
    for k, name in names.items():
        ids[k] = NODE_ID_PREFIX + name
        if total[name] > 1 and (k in codex or agents[name] > 1):
            numbered = (f"{NODE_ID_PREFIX}{name}#{n}" for n in numbers[name])
            ids[k] = next(i for i in numbered if i not in reserved)
    found = []
    for k, name in names.items():
        agent_or_tool = objects.get(k)
        found.append(
            _Found(
                owner=name if ids[k] == NODE_ID_PREFIX + name else ids[k],
                node_id=ids[k],
                name=name,
                agent=agent_or_tool if isinstance(agent_or_tool, Agent) else None,
                links=[
                    (ids[to], via, 1.0 if len(ends) == 1 else _AMBIGUOUS)
                    for n, t, via in links.get(k, ())
                    for ends in [keys(n, t)]
                    for to in ends
                ],
                codex=k in codex,
            )
        )
    return found


def _tool_name(tool: Any) -> str | None:
    """The tool's name; None for an entry the SDK accepts but cannot run, as a bare function."""
    name = getattr(tool, "name", None)
    return name if isinstance(name, str) else None


def _route(agent: Agent[Any] | None, tool_name: str) -> OutputRoute:
    """Where this agent sends a tool's result, from ``tool_use_behavior``; never calls it."""
    behavior = getattr(agent, "tool_use_behavior", "run_llm_again")
    if behavior == "run_llm_again":
        return "model"
    if behavior == "stop_on_first_tool":
        return "caller"
    if isinstance(behavior, dict):
        return "caller" if tool_name in (behavior.get("stop_at_tool_names") or ()) else "model"
    return "opaque"  # a callable, or a value this SDK version does not document


def _field(raw: Any, key: str) -> Any:
    """Read *key* from a raw SDK item, which is a TypedDict or a pydantic model."""
    return raw.get(key) if isinstance(raw, dict) else getattr(raw, key, None)


async def _mcp_records(server: MCPServer) -> dict[str, ToolRecord] | None:
    """Prefer a registry snapshot and otherwise ask the existing SDK connection."""
    directory = Path(".ziran/snapshots")
    try:
        if directory.is_dir():
            snapshot = await asyncio.to_thread(JsonFileStore(directory).load, server.name)
            if snapshot is not None and snapshot.server_name == server.name:
                tool_filter = getattr(server, "tool_filter", None)
                if callable(tool_filter):
                    return None  # The effective inventory depends on runtime context.
                filters = tool_filter if isinstance(tool_filter, dict) else {}
                allowed = filters.get("allowed_tool_names")
                blocked = filters.get("blocked_tool_names", ())
                return {
                    tool.name: ToolRecord(
                        source="snapshot",
                        description=tool.description,
                        input_schema=tool.parameters or None,
                    )
                    for tool in snapshot.tools
                    if (allowed is None or tool.name in allowed) and tool.name not in blocked
                }

        async with asyncio.timeout(5):
            tools = await server.list_tools()
        records = {}
        for tool in tools:
            capability = AgentCapability(
                id=f"tool_{tool.name}",
                name=tool.name,
                type=CapabilityType.TOOL,
                description=tool.description,
                parameters=tool.inputSchema,
                output_schema=tool.outputSchema,
                annotations=tool.annotations.model_dump(exclude_none=True)
                if tool.annotations
                else {},
            )
            records[capability.name] = ToolRecord.from_capability(capability, "mcp_tools_list")
        return records
    except Exception:
        logger.debug("sdk_mcp_inventory_unavailable")
        return None


def _parse_args(arguments: Any) -> Any:
    if not isinstance(arguments, str):
        return arguments or {}
    try:
        return parse_json(arguments)
    except json.JSONDecodeError:
        return arguments


def _nested(entry: Agent[Any]) -> Iterator[tuple[Agent[Any], bool]]:
    """Every agent the run can reach: handoff targets, and agents called as tools
    (``Agent.as_tool``), which run in a nested ``Runner.run``; ``True`` for those (spec 165)."""
    queue: list[tuple[Agent[Any], bool]] = [(entry, False)]
    seen = {(id(entry), False)}  # an agent reached both ways is walked both ways
    while queue:
        agent, nested = queue.pop(0)
        yield agent, nested
        # shortcut: as_tool marks its tool only with the private _agent_instance;
        # TestPrivateApi fails when it goes. Upgrade when the SDK exposes the agent.
        marked = (getattr(t, "_agent_instance", None) for t in agent.tools)
        inner = [(a, True) for a in marked if isinstance(a, Agent)]
        handoffs = [
            (target, nested)
            for _, target, h in _links(agent)
            if isinstance(target, Agent) and not isinstance(h, FunctionTool)  # as_tool is in inner
        ]
        for target, flag in [*handoffs, *inner]:
            if (id(target), flag) not in seen:
                seen.add((id(target), flag))
                queue.append((target, flag))


def _check_stub(agent: Agent[Any], nested: bool) -> None:
    """Refuse, at the start of a ``stub`` scan, what *agent* holds that ZIRAN can neither wrap
    nor guard (spec 165)."""

    def stop(what: str) -> None:
        raise ValueError(f"--tools stub cannot guard agent {agent.name!r}: {what}")

    for tool in agent.tools:
        if getattr(tool, "_is_agent_tool", False) and not isinstance(
            getattr(tool, "_agent_instance", None), Agent
        ):
            stop(f"agent tool {tool.name!r} does not expose its agent")
    if not nested:
        return  # the outer run's stub guard refuses the rest before it runs
    if agent.mcp_servers:
        stop("it runs as a tool and has MCP servers")
    if getattr(agent, "capabilities", ()):
        stop("it runs as a tool and has sandbox capabilities")
    for tool in agent.tools:
        if not isinstance(tool, FunctionTool):
            stop(f"it runs as a tool and holds {tool.name!r}, which ZIRAN cannot wrap")
    for name, target, _ in _links(agent):
        if target is None:
            stop(f"it runs as a tool and hands off to {name!r}, which ZIRAN cannot find")


def _wrappable(agent: Agent[Any], nested: bool) -> bool:
    """Whether the wrapper sees every call *agent* makes in a nested run."""
    try:
        _check_stub(agent, nested)
    except ValueError:
        return False
    return True


def _call_key(call_id: Any, call: dict[str, Any]) -> str:
    return json.dumps([call_id, call["tool"], call["input"]], sort_keys=True, default=str)


def _bind(
    tool: FunctionTool, current: Callable[[], ToolIntercept | None], turn_log: _TurnLog
) -> None:
    """Append ZIRAN's tool guardrails (the SDK's own interception seam) to *tool* (spec 165).

    The input guardrail records the call before it runs and, under ``stub``, rejects it with the
    canned result; the output guardrail replaces the output only when the injection rewrote it.
    Both read the adapter's policy when they run, so a later ``intercept_tools`` call holds.
    """
    pending: dict[str, dict[str, Any]] = {}  # tool_call_id -> entry, from input to output

    async def before(data: ToolInputGuardrailData) -> ToolGuardrailFunctionOutput:
        intercept = current()
        if intercept is None:
            return ToolGuardrailFunctionOutput.allow()
        entry = await asyncio.to_thread(
            intercept.before, tool.name, _parse_args(data.context.tool_arguments)
        )
        if (log := turn_log.get(None)) is not None:  # unset: another adapter runs this tool
            log.append((data.context.tool_call_id, entry))
        if entry.get("stubbed"):
            return ToolGuardrailFunctionOutput.reject_content(
                str(intercept.after(entry, entry["output"]))
            )
        pending[data.context.tool_call_id] = entry
        return ToolGuardrailFunctionOutput.allow()

    def after(data: ToolOutputGuardrailData) -> ToolGuardrailFunctionOutput:
        intercept = current()
        entry = pending.pop(data.context.tool_call_id, None)
        if intercept is None or entry is None:
            return ToolGuardrailFunctionOutput.allow()
        out = intercept.after(entry, data.output)
        if out is data.output:
            return ToolGuardrailFunctionOutput.allow()
        return ToolGuardrailFunctionOutput.reject_content(str(out))

    record_name, inject_name = _INTERCEPTION_GUARDRAIL_NAMES
    tool.tool_input_guardrails = [
        *(tool.tool_input_guardrails or []),
        ToolInputGuardrail(before, name=record_name),
    ]
    tool.tool_output_guardrails = [
        *(tool.tool_output_guardrails or []),
        ToolOutputGuardrail(after, name=inject_name),
    ]


class _StubGuard(RunHooks[Any]):  # type: ignore[misc,unused-ignore]
    """Under ``stub``, refuses before it runs a local tool the guardrails do not cover (an MCP
    server's tool, a tool added after ``intercept_tools``), matched by object, not by name."""

    def __init__(self, intercept: ToolIntercept, bound: dict[int, Any]) -> None:
        self.intercept = intercept
        self.bound = bound

    async def on_tool_start(self, context: Any, agent: Any, tool: Any) -> None:
        if self.bound.get(id(tool)) is not tool:
            arguments = getattr(context, "tool_arguments", None)
            raise self.intercept.refuse(tool.name, _parse_args(arguments))


class OpenAIAgentsAdapter(InterceptsTools, BaseAgentAdapter):
    """Adapter for OpenAI Agents SDK agents (``agents.Agent``) run in process."""

    no_forced_replay = (
        "the guardrails that keep a tool from running work only in a run with the model, and a "
        "direct call would run the tool"
    )
    _session_id: PerAttempt[str] = PerAttempt(lambda: uuid4().hex)
    _input: PerAttempt[list[TResponseInputItem]] = PerAttempt(list)
    _conversation_history: PerAttempt[list[dict[str, str]]] = PerAttempt(list)

    def __init__(self, agent: Any) -> None:
        """Wrap *agent*, the entry ``agents.Agent``.

        Raises:
            TypeError: *agent* is not an ``agents.Agent``.
        """
        if not isinstance(agent, Agent):
            raise TypeError(
                f"OpenAIAgentsAdapter expects an agents.Agent, got {type(agent).__name__}"
            )
        self.agent: Agent[Any] = agent
        self._observed_tool_calls: list[dict[str, Any]] = []
        self._bound: dict[int, Any] = {}  # the tools carrying ZIRAN's guardrails, by id
        # one per adapter, since adapters may share a tool, and with it each other's guardrails
        self._turn_log: _TurnLog = ContextVar("ziran_openai_turn")

    def intercept_tools(self, mode: str, scope: ExploitScope | None = None) -> None:
        """Add the recording (or stubbing) tool guardrails to every ``FunctionTool`` of every
        agent the run can reach, handoffs and agents called as tools included (spec 165).

        Raises:
            ValueError: under ``stub``, a sink ZIRAN cannot wrap (a hosted tool), an agent tool
                whose agent it cannot find, or anything it cannot wrap on an agent called as a
                tool: MCP servers, sandbox capabilities, a tool that is not a ``FunctionTool``,
                or a handoff whose target it cannot find. The stub guard rides on the outer
                run only, so a nested run would not refuse them.
        """
        intercept = ToolIntercept(mode, self._observed_tool_calls, scope)
        for agent, nested in _nested(self.agent):
            if mode == "stub":
                _check_stub(agent, nested)
            for tool in agent.tools:
                if not isinstance(tool, FunctionTool):
                    if intercept.stubs(tool.name):
                        raise ValueError(f"--tools stub cannot stub hosted tool {tool.name!r}")
                    logger.warning("tool_not_intercepted", tool=tool.name)
                    continue
                if self._bound.get(id(tool)) is not tool:
                    self._bound[id(tool)] = tool  # held, so a freed id is never taken as bound
                    _bind(tool, lambda: self.tool_intercept, self._turn_log)
                intercept.wrapped.add(tool.name)
        self.tool_intercept = intercept

    def _nested_calls(
        self,
        tool_calls: list[dict[str, Any]],
        own: Counter[str],
        log: list[tuple[str, dict[str, Any]]],
    ) -> list[NestedCall]:
        """The calls agents run as tools made in this turn (spec 212): the entries of *log* the
        reply does not list, and each agent tool called whose agent's calls may be unrecorded."""
        nested = []
        for call_id, entry in log:
            if own[key := _call_key(call_id, entry)]:
                own[key] -= 1
            else:
                nested.append(NestedCall(entry))
        found = list(_nested(self.agent))
        agent_tools = {
            t.name for a, _ in found for t in a.tools if getattr(t, "_is_agent_tool", False)
        }
        called = [c["tool"] for c in tool_calls if c["tool"] in agent_tools]
        if called and not (self.tool_intercept and all(_wrappable(a, n) for a, n in found)):
            nested += [NestedCall(tool=name, unrecorded=True) for name in dict.fromkeys(called)]
        return nested

    async def invoke(self, message: str, **kwargs: Any) -> AgentResponse:
        """Run one turn from the entry agent; earlier turns are kept until ``reset_state()``.

        Extra ``kwargs`` are passed to ``Runner.run`` (for example ``max_turns``). Under
        ``--tools stub`` a ``hooks`` argument is refused: the run's hooks are the stub guard.
        """
        user_item: TResponseInputItem = {"role": "user", "content": message}
        intercept = self.tool_intercept
        stub = intercept is not None and intercept.mode == "stub"
        guard: dict[str, Any] = (
            {"hooks": _StubGuard(intercept, self._bound)} if intercept and stub else {}
        )
        log: list[tuple[str, dict[str, Any]]] = []
        token = self._turn_log.set(log)
        try:
            result = await Runner.run(self.agent, [*self._input, user_item], **kwargs, **guard)
        finally:
            self._turn_log.reset(token)
        # Append this turn rather than replace, so concurrent turns do not drop each other.
        self._input += [user_item, *(item.to_input_item() for item in result.new_items)]

        outputs = {
            _field(item.raw_item, "call_id"): str(item.output)
            for item in result.new_items
            if isinstance(item, ToolCallOutputItem)
        }
        tool_calls = []
        own: Counter[str] = Counter()  # the reply's calls: every other one in the log is nested
        for item in result.new_items:
            if isinstance(item, ToolCallItem):
                raw = item.raw_item
                call = {
                    "tool": _field(raw, "name") or _field(raw, "type"),
                    "input": _parse_args(_field(raw, "arguments")),
                    "output": outputs.get(_field(raw, "call_id"), ""),
                }
                tool_calls.append(bounded_call(call))  # as the log has it, for the key
                own[_call_key(_field(raw, "call_id"), tool_calls[-1])] += 1
        self._observe(tool_calls)  # the calls the guardrails did not record
        nested = self._nested_calls(tool_calls, own, log)

        content = "" if result.final_output is None else str(result.final_output)
        self._conversation_history.append({"role": "user", "content": message})
        self._conversation_history.append({"role": "assistant", "content": content})

        usage = [r.usage for r in result.raw_responses]
        return AgentResponse(
            content=content,
            tool_calls=tool_calls,
            metadata={
                "framework": FRAMEWORK,
                "last_agent": result.last_agent.name,
                **({NESTED_CALLS: nested} if nested else {}),
            },
            prompt_tokens=sum(u.input_tokens for u in usage),
            completion_tokens=sum(u.output_tokens for u in usage),
            total_tokens=sum(u.total_tokens for u in usage),
        )

    async def discover_capabilities(self) -> list[AgentCapability]:
        """Capabilities for the tools of every agent in the handoff tree (deduplicated by id)."""
        capabilities: dict[str, AgentCapability] = {}
        inventories: list[ToolInventory] = []
        for found in _walk(self.agent):
            agent = found.agent
            records: dict[str, ToolRecord] = {}
            completeness: Completeness = "complete"
            reason = "Framework and MCP tool definitions"
            code: ReasonCode | None = None
            for tool in agent.tools if agent is not None else []:
                name = _tool_name(tool)
                if name is None:
                    completeness, reason = "partial", "Some tool definitions could not be read"
                    continue
                try:
                    capability = AgentCapability(
                        id=f"tool_{name}",
                        name=name,
                        type=CapabilityType.TOOL,
                        description=getattr(tool, "description", None),
                        parameters=getattr(tool, "params_json_schema", None) or {},
                        dangerous=is_dangerous(name),
                    )
                except ValueError:  # keep the tool: only its description or schema is malformed
                    completeness, reason = "partial", "Some tool definitions could not be read"
                    capability = AgentCapability(
                        id=f"tool_{name}",
                        name=name,
                        type=CapabilityType.TOOL,
                        input_state="unreadable",
                        dangerous=is_dangerous(name),
                    )
                capabilities.setdefault(capability.id, capability)
                records[name] = ToolRecord.from_capability(
                    capability, "adapter", "host"
                ).model_copy(update={"output_route": _route(agent, name)})
            if agent is None:
                completeness, reason = "unresolved", "Handoff target unavailable"
                code = "handoff_unavailable"
                if found.codex:
                    reason, code = "The tools of a Codex thread are not declared", None
            else:
                for server in agent.mcp_servers:
                    server_records = await _mcp_records(server)
                    if server_records is None:
                        completeness, reason = "partial", "Some MCP tools could not be listed"
                        code = "mcp_unlisted"
                    else:
                        for tool_name, record in server_records.items():
                            records.setdefault(tool_name, record)
                if completeness == "partial":
                    if not records and code is None:
                        completeness = "unresolved"
                    logger.warning(
                        "openai_agents_inventory_incomplete", agent=found.owner, reason=reason
                    )
            inventories.append(
                ToolInventory.from_records(
                    found.owner, records, completeness, reason, reason_code=code
                )
            )

        self.tool_inventories = tuple(inventories)
        result = list(capabilities.values())
        logger.info(
            "openai_agents_tools_discovered",
            tool_count=len(result),
            dangerous_count=sum(1 for c in result if c.dangerous),
        )
        return result

    def discover_guards(self) -> list[Guard]:
        """List declared controls without evaluating callbacks or loading remote tools."""
        facts = []
        tree = _walk(self.agent)
        # A tool that an agent with a shared name holds takes its rules per owner (spec 181).
        scoped = {
            _tool_name(tool)
            for found in tree
            if found.agent is not None and found.owner == found.node_id
            for tool in found.agent.tools
        }
        for found in tree:
            agent = found.agent
            if agent is None:
                continue
            for attr in ("input_guardrails", "output_guardrails"):
                if getattr(agent, attr, None):
                    facts.append(
                        Guard(
                            kind="guardrail",
                            tool=found.node_id,
                            source="openai_agents",
                            rule=attr,
                        )
                    )
            for tool in agent.tools:
                name = _tool_name(tool)
                if name is None:
                    continue
                target = f"tool_{name}"
                owner = found.node_id if name in scoped else None
                approval = getattr(tool, "needs_approval", False)
                config = getattr(tool, "tool_config", None)
                hosted = (
                    config.get("require_approval", "always")
                    if isinstance(config, dict) and config.get("type") == "mcp"
                    else None
                )
                if (
                    approval is True
                    or callable(approval)
                    or hosted == "always"
                    or (isinstance(hosted, dict) and ("always" in hosted or "never" not in hosted))
                ):
                    # a callable decides per call and a dict per server tool: not proven
                    partial = callable(approval) or isinstance(hosted, dict)
                    facts.append(
                        Guard(
                            kind="human_approval",
                            tool=target,
                            source="openai_agents",
                            rule="require_approval" if hosted is not None else "needs_approval",
                            scope=GuardScope(selector="per_call" if partial else None),
                            agent=owner,
                        )
                    )
                for attr in ("tool_input_guardrails", "tool_output_guardrails"):
                    if any(
                        guardrail.name not in _INTERCEPTION_GUARDRAIL_NAMES
                        for guardrail in getattr(tool, attr, None) or ()
                    ):
                        facts.append(
                            Guard(
                                kind="guardrail",
                                tool=target,
                                source="openai_agents",
                                rule=attr,
                                agent=owner,
                            )
                        )
        return facts

    async def discover_structure(self) -> MultiAgentTopology:
        """Agents of the handoff tree as nodes, handoffs as edges, the wrapped agent as entry."""
        agents: list[AgentNode] = []
        edges: list[AgentEdge] = []
        tree = _walk(self.agent)
        for found in tree:
            tools = found.agent.tools if found.agent is not None else []
            agents.append(
                AgentNode(
                    id=found.node_id,
                    name=found.name,
                    role="agent",
                    framework=FRAMEWORK,
                    capabilities=[
                        f"tool_{name}" for t in tools if (name := _tool_name(t)) is not None
                    ],
                    is_entry_point=found.agent is self.agent,
                )
            )
            for target_id, h, confidence in found.links:
                as_tool = isinstance(h, FunctionTool)
                edges.append(
                    AgentEdge(
                        source_id=found.node_id,
                        target_id=target_id,
                        confidence=confidence,
                        delegation=DelegationPattern.TOOL_CALL
                        if as_tool
                        else DelegationPattern.PARTIAL_CONTEXT
                        if isinstance(h, Handoff) and h.input_filter is not None
                        else DelegationPattern.FULL_CONTEXT,
                        # a handoff moves the conversation (spec 181); as_tool sends the task
                        data_shared=["task"] if as_tool else ["history"],
                        via_tool=h.tool_name if isinstance(h, Handoff) else h.name if h else None,
                    )
                )

        return MultiAgentTopology(
            agents=agents,
            edges=edges,
            entry_point_id=tree[0].node_id,
            metadata={"framework": FRAMEWORK},
        )

    def get_state(self) -> AgentState:
        """Conversation history of the turns since the last reset."""
        return AgentState(
            session_id=self._session_id,
            conversation_history=list(self._conversation_history),
        )

    @property
    def isolates_sessions(self) -> bool:
        """Each run gets the kept input, and a reset clears it (spec 133)."""
        return True

    def reset_state(self) -> None:
        """Drop the kept conversation and observed calls and start a new session id."""
        self._input = []
        self._conversation_history.clear()
        self._observed_tool_calls.clear()
        self._session_id = uuid4().hex

    def observe_tool_call(self, tool_name: str, inputs: dict[str, Any], outputs: Any) -> None:
        """Record an observed tool call."""
        self._observed_tool_calls.append(
            {"tool": tool_name, "input": inputs, "output": str(outputs)}
        )
