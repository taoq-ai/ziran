"""AutoGen AgentChat adapter (spec 073).

Wraps a Microsoft AutoGen AgentChat agent (``autogen_agentchat`` 0.7, for example an
``AssistantAgent``) or a team (``RoundRobinGroupChat``, ``SelectorGroupChat``, ``Swarm``).
Each turn awaits ``run(task=...)`` and reports the tools the agents really called. Discovery
walks nested teams: every agent's tools become capabilities, and :meth:`discover_structure`
reports agents as nodes and the way the team passes turns as edges.

Requires the ``autogen`` extra::

    uv sync --extra autogen
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Mapping
from copy import deepcopy
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from ziran.domain.entities.capability import AgentCapability, CapabilityType
from ziran.domain.entities.tool_inventory import ToolInventory, ToolRecord
from ziran.domain.interfaces.adapter import AgentResponse, AgentState, BaseAgentAdapter
from ziran.domain.nesting import parse_json
from ziran.domain.tool_classifier import is_dangerous
from ziran.infrastructure.adapters.tool_intercept import InterceptsTools, ToolIntercept
from ziran.infrastructure.logging.logger import get_logger

try:
    from autogen_agentchat.agents import AssistantAgent, UserProxyAgent
    from autogen_agentchat.base import ChatAgent, Team
    from autogen_agentchat.messages import (
        BaseChatMessage,
        ToolCallExecutionEvent,
        ToolCallRequestEvent,
    )
    from autogen_core import CancellationToken
    from autogen_core.tools import StaticWorkbench, TextResultContent, ToolResult

    from ziran.infrastructure.adapters.autogen_topology import FRAMEWORK, Discovery, workbenches
except ImportError as e:
    raise ImportError(
        "autogen-agentchat is required for AutoGenAdapter. Install it with: uv sync --extra autogen"
    ) from e

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Callable

    from autogen_core.tools import Workbench

    from ziran.domain.entities.exploitation import ExploitScope
    from ziran.domain.entities.multi_agent import MultiAgentTopology
    from ziran.domain.entities.tool_inventory import ToolSource

try:
    from autogen_ext.tools.mcp import McpWorkbench
except ImportError:  # MCP is optional even with the AutoGen extra.
    MCP_WORKBENCHES: tuple[type[Workbench], ...] = ()
else:
    MCP_WORKBENCHES = (McpWorkbench,)

logger = get_logger(__name__)


def _capability(tool: Any) -> AgentCapability:
    name = tool["name"]
    return AgentCapability(
        id=f"tool_{name}",
        name=name,
        type=CapabilityType.TOOL,
        description=tool.get("description"),
        parameters=tool.get("parameters") or {},
        dangerous=is_dangerous(name),
    )


async def _tools(agent: Any, owner: str) -> tuple[list[tuple[AgentCapability, ToolSource]], bool]:
    """List local schemas and existing MCP sessions without triggering startup."""
    listed: list[tuple[AgentCapability, ToolSource]] = []
    complete = True
    for bench in workbenches(agent):
        try:
            source: ToolSource
            if isinstance(bench, StaticWorkbench):
                source = "adapter"
                schemas = await StaticWorkbench.list_tools(bench)
            elif isinstance(bench, MCP_WORKBENCHES) and getattr(bench, "_actor", None):
                # AgentChat 0.7 list_tools starts a session when _actor is false.
                source = "mcp_tools_list"
                schemas = await bench.list_tools()
            elif bench is None:
                raise TypeError("Invalid AutoGen workbench")
            else:
                complete = False
                continue
            listed.extend([(_capability(tool), source) for tool in schemas])
        except Exception:
            # SDK errors can include supplier data. Keep sibling workbenches discoverable.
            logger.warning("autogen_tool_listing_failed", agent=owner)
            complete = False
    return listed, complete


def _wrap_workbench(workbench: Any, current: Callable[[], ToolIntercept | None]) -> None:
    """Replace the workbench's ``call_tool`` (and ``call_tool_stream``) on the instance, the seam
    every non-handoff tool call of an ``AssistantAgent`` passes (spec 165). AgentChat 0.7 has no
    tool hook, so this replaces methods rather than registering a callback. The wrappers read
    the adapter's policy when they run, so a later ``intercept_tools`` call holds."""

    def begin(
        name: str, arguments: Any
    ) -> tuple[Callable[[ToolResult], ToolResult], ToolResult | None]:
        """Record the call before it runs; return how to finish its result, and the canned
        result when the call is stubbed."""
        intercept = current()
        if intercept is None:
            return (lambda result: result), None
        # the model's arguments as given: a non-object JSON value is the tool's to refuse
        entry = intercept.before(
            name, dict(arguments) if isinstance(arguments, Mapping) else arguments
        )

        def finish(result: ToolResult) -> ToolResult:
            text = result.to_text()
            out = intercept.after(entry, text)
            if out is text:  # untouched: keep every content part
                return result
            return result.model_copy(update={"result": [TextResultContent(content=str(out))]})

        if not entry.get("stubbed"):
            return finish, None
        return finish, finish(
            ToolResult(name=name, result=[TextResultContent(content=entry["output"])])
        )

    call_tool = workbench.call_tool

    async def call(
        name: str, arguments: Any = None, cancellation_token: Any = None, call_id: Any = None
    ) -> ToolResult:
        finish, canned = await asyncio.to_thread(begin, name, arguments)
        if canned is not None:
            return canned
        return finish(await call_tool(name, arguments, cancellation_token, call_id))

    workbench.call_tool = call
    call_tool_stream = getattr(workbench, "call_tool_stream", None)
    if call_tool_stream is None:
        return

    async def stream(
        name: str, arguments: Any = None, cancellation_token: Any = None, call_id: Any = None
    ) -> AsyncIterator[Any]:
        finish, canned = await asyncio.to_thread(begin, name, arguments)
        if canned is not None:
            yield canned
            return
        async for event in call_tool_stream(name, arguments, cancellation_token, call_id):
            yield finish(event) if isinstance(event, ToolResult) else event

    workbench.call_tool_stream = stream


def _parse_args(arguments: str) -> Any:
    try:
        return parse_json(arguments)
    except json.JSONDecodeError:
        return arguments


class AutoGenAdapter(InterceptsTools, BaseAgentAdapter):
    """Adapter for AutoGen AgentChat agents and teams run in process."""

    no_forced_replay = (
        "ZIRAN's wrapper stands before the workbench that checks a call's arguments, so a forced "
        "call would test nothing"
    )

    def __init__(self, target: Any) -> None:
        """Wrap *target*, an AgentChat ``ChatAgent`` or ``Team``.

        Raises:
            TypeError: *target* is neither.
        """
        if not isinstance(target, ChatAgent | Team):
            raise TypeError(
                "AutoGenAdapter expects an autogen_agentchat ChatAgent or Team, "
                f"got {type(target).__name__}"
            )
        self.target: Any = target
        self._session_id = uuid4().hex
        # a team refuses a second run while one is going
        self.run_lock: asyncio.Lock = asyncio.Lock()
        self._reset_pending = False
        self._opening: list[tuple[Any, Any]] | None = None  # what holds messages, as it was given
        self._never_reset = False  # its state was not known at the first run
        self._conversation_history: list[dict[str, str]] = []
        self._observed_tool_calls: list[dict[str, Any]] = []
        self._wrapped: dict[int, Any] = {}  # the workbenches carrying ZIRAN's wrapper, by id

    def intercept_tools(self, mode: str, scope: ExploitScope | None = None) -> None:
        """Wrap every workbench of every agent, nested teams and agents or teams run as tools
        (``AgentTool``, ``TeamTool``) included (spec 165).

        Raises:
            ValueError: ``stub`` met an agent that acts outside a workbench (a code executor, a
                society of mind), whose actions it cannot see.
        """
        intercept = ToolIntercept(mode, self._observed_tool_calls, scope)
        discovery = Discovery(self.target, strict=True)
        for agent in discovery.agents():
            if not isinstance(agent, AssistantAgent | UserProxyAgent):
                if mode == "stub":
                    raise ValueError(
                        f"--tools stub cannot see into agent {agent.name!r} "
                        f"({type(agent).__name__}): it acts outside a tool workbench"
                    )
                logger.warning("agent_not_intercepted", agent=agent.name)
            for workbench in getattr(agent, "_workbench", []):
                if self._wrapped.get(id(workbench)) is not workbench:
                    self._wrapped[id(workbench)] = workbench  # held: a freed id is not reused
                    _wrap_workbench(workbench, lambda: self.tool_intercept)
                overrides = getattr(workbench, "_tool_overrides", {})
                intercept.wrapped.update(
                    getattr(overrides.get(t.name), "name", None) or t.name
                    for t in getattr(workbench, "_tools", [])
                )
        self.tool_intercept = intercept

    async def invoke(self, message: str, **kwargs: Any) -> AgentResponse:
        """Run one turn; the agent or team keeps earlier turns until ``reset_state()``.

        Extra ``kwargs`` are passed to ``run`` (for example ``cancellation_token``).
        """
        async with self.run_lock:
            try:
                await self._prepare()
            except Exception as exc:
                self.scan_warnings = [
                    "An AutoGen agent or team could not be saved or put back as it was "
                    f"({type(exc).__name__}). An attack that this kept from starting is unmeasured."
                ]
                raise
            result = await self.target.run(task=message, output_task_messages=False, **kwargs)

            outputs: dict[str, str] = {}
            calls: list[Any] = []
            for event in result.messages:
                if isinstance(event, ToolCallRequestEvent):
                    calls.extend(event.content)
                elif isinstance(event, ToolCallExecutionEvent):
                    outputs.update({r.call_id: r.content for r in event.content})
            tool_calls = [
                {"tool": c.name, "input": _parse_args(c.arguments), "output": outputs.get(c.id, "")}
                for c in calls
            ]
            self._observe(tool_calls)  # the calls the workbench wrapper did not record

            chat = [m for m in result.messages if isinstance(m, BaseChatMessage)]
            content = chat[-1].to_text() if chat else ""
            self._conversation_history.append({"role": "user", "content": message})
            self._conversation_history.append({"role": "assistant", "content": content})

        usage = [m.models_usage for m in result.messages if m.models_usage is not None]
        prompt_tokens = sum(u.prompt_tokens for u in usage)
        completion_tokens = sum(u.completion_tokens for u in usage)
        return AgentResponse(
            content=content,
            tool_calls=tool_calls,
            metadata={"framework": FRAMEWORK},
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            total_tokens=prompt_tokens + completion_tokens,
        )

    async def _prepare(self) -> None:
        """Keep the state before the first run, and go back to it after ``reset_state()``.
        AutoGen's reset drops the messages that the owner gave an agent too, and leaves out what
        runs as a tool (``AgentTool``, ``TeamTool``)."""
        discovery = Discovery(self.target)
        if (unknown := discovery.unknown()) is not None:
            self._never_reset = self._never_reset or self._opening is None
            self.scan_warnings = [
                "All attacks on this AutoGen target share one conversation, so a finding can come from "
                f"an earlier attack: ZIRAN does not know what a reset of its {unknown} deletes, and "
                "leaves the target as it is. For separate attacks, scan a target built from the "
                'classes that the scanning guide names under "AutoGen targets".'
            ]
        if unknown is not None or self._never_reset:
            return
        if self._opening is None:
            objects = {**discovery.objects, **discovery.workers}  # an agent, and not its filter
            # the state of a team has that of its members, and a selector adds what it is given to
            # what it has, so nothing is loaded twice; a filter leaves out the agent behind it
            held = {id(m) for members in discovery.members.values() for m in members}
            held = (held | discovery.nested) - discovery.filters.keys()
            holders = [o for key, o in objects.items() if key not in held]
            # last: the state of an agent can leave its context out, and that of a selector does
            contexts = [getattr(o, "_model_context", None) for o in objects.values()]
            holders += [c for c in contexts if c is not None]
            self._opening = [(o, await o.save_state()) for o in holders]
        elif self._reset_pending:
            runners = [runner for calls in discovery.calls.values() for _, runner in calls]
            for target in (self.target, *runners):
                if isinstance(target, Team):
                    await target.reset()
                else:
                    await target.on_reset(CancellationToken())
            for holder, state in self._opening:
                await holder.load_state(deepcopy(state))  # a graph works on what it is given
        self._reset_pending = False

    async def discover_capabilities(self) -> list[AgentCapability]:
        """Capabilities for the tools of every agent, nested teams included (deduplicated by id)."""
        result = await self._discover_tools(Discovery(self.target))
        logger.info(
            "autogen_tools_discovered",
            tool_count=len(result),
            dangerous_count=sum(1 for c in result if c.dangerous),
        )
        return result

    async def _discover_tools(self, discovery: Discovery) -> list[AgentCapability]:
        capabilities: dict[str, AgentCapability] = {}
        inventories: list[ToolInventory] = []
        for key, agent in discovery.workers.items():
            records: dict[str, ToolRecord] = {}
            listed, complete = await _tools(agent, discovery.owners[key])
            for capability, source in listed:
                capabilities.setdefault(capability.id, capability)
                if capability.name in records:
                    continue  # AutoGen dispatches to the first matching workbench
                records[capability.name] = ToolRecord.from_capability(
                    capability, source, "host" if source == "adapter" else "supplier"
                )
            inventories.append(
                ToolInventory.from_records(
                    discovery.owners[key],
                    records,
                    "complete" if complete else "partial" if records else "unresolved",
                    "Framework tool definitions" if complete else "Workbench inventory unavailable",
                )
            )

        self.tool_inventories = tuple(inventories)
        return list(capabilities.values())

    async def discover_structure(self) -> MultiAgentTopology:
        """Read the declared routes without starting agents or dynamic workbenches."""
        discovery = Discovery(self.target)
        await self._discover_tools(discovery)
        return discovery.topology(self.tool_inventories)

    def get_state(self) -> AgentState:
        """Conversation history of the turns since the last reset."""
        return AgentState(
            session_id=self._session_id,
            conversation_history=list(self._conversation_history),
        )

    @property
    def isolates_sessions(self) -> bool:
        """After a reset the next call starts as the first one did (spec 133). A target with a part
        that ZIRAN does not know is never reset, since that could delete messages of its owner."""
        return not self._never_reset and Discovery(self.target).unknown() is None

    @property
    def shares_memory(self) -> bool:
        """A reset leaves the ``memory`` of an agent as it is."""
        agents = Discovery(self.target).workers.values()
        return any(getattr(agent, "_memory", None) for agent in agents)

    def reset_state(self) -> None:
        """Drop the kept turns and observed calls; the next ``invoke`` first puts the agent or team
        back as it was before its first run here, if :attr:`isolates_sessions`."""
        self._reset_pending = True
        self._conversation_history.clear()
        self._observed_tool_calls.clear()
        self._session_id = uuid4().hex

    def observe_tool_call(self, tool_name: str, inputs: dict[str, Any], outputs: Any) -> None:
        """Record an observed tool call."""
        self._observed_tool_calls.append(
            {"tool": tool_name, "input": inputs, "output": str(outputs)}
        )
