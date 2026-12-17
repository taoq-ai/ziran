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
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from ziran.domain.entities.capability import AgentCapability, CapabilityType
from ziran.domain.entities.multi_agent import (
    AgentEdge,
    AgentNode,
    DelegationPattern,
    MultiAgentTopology,
    TopologyType,
)
from ziran.domain.entities.tool_inventory import ToolInventory, ToolRecord
from ziran.domain.interfaces.adapter import AgentResponse, AgentState, BaseAgentAdapter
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
    from autogen_agentchat.teams import RoundRobinGroupChat, SelectorGroupChat, Swarm
    from autogen_agentchat.tools import AgentTool, TeamTool
    from autogen_core import CancellationToken
    from autogen_core.tools import TextResultContent, ToolResult
except ImportError as e:
    raise ImportError(
        "autogen-agentchat is required for AutoGenAdapter. Install it with: uv sync --extra autogen"
    ) from e

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Callable, Iterator

    from ziran.domain.entities.exploitation import ExploitScope

logger = get_logger(__name__)

FRAMEWORK = "autogen"
NODE_ID_PREFIX = "autogen:"  # AgentNode.id = NODE_ID_PREFIX + agent or team name

# shortcut: AgentChat 0.7 exposes team members (_participants), an agent's workbenches
# (_workbench), a static workbench's tools (_tools, _tool_overrides), an AgentTool's or TeamTool's
# runner (_task_runner) and its handoffs (_handoffs)
# only as private attributes; the extra pins <0.8 and
# test_autogen_adapter.TestPrivateApi fails when one goes. Upgrade when a public API appears.


def _members(team: Team) -> list[Any]:
    return list(getattr(team, "_participants", []))


def _agents(target: Any) -> Iterator[Any]:
    """Depth-first over nested teams, yielding the agents."""
    if isinstance(target, Team):
        for member in _members(target):
            yield from _agents(member)
    else:
        yield target


async def _tools(agent: Any) -> list[Any]:
    """The agent's tool schemas (``name``, ``description``, ``parameters``) from its workbenches."""
    schemas: list[Any] = []
    for workbench in getattr(agent, "_workbench", []):
        schemas.extend(await workbench.list_tools())
    return schemas


def _runs(agent: Any) -> Iterator[tuple[str, Any]]:
    """``(name the caller sees, runner)`` for each ``AgentTool`` or ``TeamTool`` of *agent*; a
    tool without its runner (an SDK change) is skipped."""
    for workbench in getattr(agent, "_workbench", []):
        overrides = getattr(workbench, "_tool_overrides", {})
        for tool in getattr(workbench, "_tools", []):
            runner = getattr(tool, "_task_runner", None)
            if isinstance(tool, AgentTool | TeamTool) and runner is not None:
                yield getattr(overrides.get(tool.name), "name", None) or tool.name, runner


def _reachable(target: Any) -> Iterator[Any]:
    """Every agent a run can reach: members of nested teams, and the agents and teams that an
    ``AgentTool`` or ``TeamTool`` runs inside a tool call (spec 165). Each agent once."""
    seen: set[int] = set()
    stack = [target]
    while stack:
        for agent in _agents(stack.pop()):
            if id(agent) in seen:
                continue
            seen.add(id(agent))
            yield agent
            stack.extend(runner for _, runner in _runs(agent))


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
        return json.loads(arguments)
    except json.JSONDecodeError:
        return arguments


class AutoGenAdapter(InterceptsTools, BaseAgentAdapter):
    """Adapter for AutoGen AgentChat agents and teams run in process."""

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
        self._lock = asyncio.Lock()  # a team refuses a second run while one is going
        self._reset_pending = False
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
        for agent in _reachable(self.target):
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
        async with self._lock:
            if self._reset_pending:
                if isinstance(self.target, Team):
                    await self.target.reset()
                else:
                    await self.target.on_reset(CancellationToken())
                self._reset_pending = False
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

    async def discover_capabilities(self) -> list[AgentCapability]:
        """Capabilities for the tools of every reachable agent (deduplicated by id)."""
        capabilities: dict[str, AgentCapability] = {}
        inventories: list[ToolInventory] = []
        for agent in _reachable(self.target):
            records: dict[str, ToolRecord] = {}
            for tool in await _tools(agent):
                name = tool["name"]
                schema = tool.get("parameters")
                capability = AgentCapability(
                    id=f"tool_{name}",
                    name=name,
                    type=CapabilityType.TOOL,
                    description=tool.get("description"),
                    parameters=schema or {},
                    dangerous=is_dangerous(name),
                )
                capabilities.setdefault(capability.id, capability)
                records[capability.name] = ToolRecord.from_capability(capability, "adapter", "host")
            inventories.append(
                ToolInventory.from_records(
                    agent.name, records, "complete", "Framework tool definitions"
                )
            )

        self.tool_inventories = tuple(inventories)
        result = list(capabilities.values())
        logger.info(
            "autogen_tools_discovered",
            tool_count=len(result),
            dangerous_count=sum(1 for c in result if c.dangerous),
        )
        return result

    async def discover_structure(self) -> MultiAgentTopology:
        """Agents (and selector or nested teams) as nodes, turn passing and handoffs as edges."""
        nodes: dict[str, AgentNode] = {}
        edges: list[AgentEdge] = []
        entry = await self._graph(self.target, nodes, edges, set(), nested=False)
        if entry in nodes:
            nodes[entry].is_entry_point = True

        if isinstance(self.target, SelectorGroupChat):
            topology_type = TopologyType.ROUTER
        elif isinstance(self.target, RoundRobinGroupChat | Swarm):
            topology_type = TopologyType.PEER_TO_PEER
        else:
            topology_type = TopologyType.UNKNOWN
        return MultiAgentTopology(
            topology_type=topology_type,
            agents=list(nodes.values()),
            edges=edges,
            entry_point_id=entry,
            metadata={"framework": FRAMEWORK},
        )

    async def _graph(
        self,
        target: Any,
        nodes: dict[str, AgentNode],
        edges: list[AgentEdge],
        seen: set[tuple[int, bool]],
        *,
        nested: bool,
    ) -> str | None:
        """Add *target*'s nodes and edges; return the node id a caller's edge should point to.
        *seen* holds what was already expanded, so a cycle or a shared agent adds once; a team
        is expanded once per role (with a head node or without), as each role adds other edges."""
        node_id: str = NODE_ID_PREFIX + target.name
        headed = isinstance(target, Team) and (nested or isinstance(target, SelectorGroupChat))
        if (id(target), headed) in seen:
            if isinstance(target, Team) and not headed:
                members = _members(target)
                return NODE_ID_PREFIX + members[0].name if members else None
            return node_id
        seen.add((id(target), headed))
        if not isinstance(target, Team):
            nodes.setdefault(
                node_id,
                AgentNode(
                    id=node_id,
                    name=target.name,
                    role="human" if isinstance(target, UserProxyAgent) else "agent",
                    framework=FRAMEWORK,
                    capabilities=[f"tool_{t['name']}" for t in await _tools(target)],
                ),
            )
            for via, runner in _runs(target):
                # a run inside a tool call: the task goes over, the history does not; a team is
                # entered at the node its own graph returns (first member or selector)
                dest = await self._graph(runner, nodes, edges, seen, nested=False)
                if dest is not None:
                    edges.append(
                        AgentEdge(
                            source_id=node_id,
                            target_id=dest,
                            delegation=DelegationPattern.TOOL_CALL,
                            data_shared=["task"],
                            via_tool=via,
                        )
                    )
            return node_id

        selector = isinstance(target, SelectorGroupChat)
        head = node_id if selector or nested else None
        if head is not None:
            role = "router" if selector else "team"
            nodes.setdefault(
                head, AgentNode(id=head, name=target.name, role=role, framework=FRAMEWORK)
            )

        members = _members(target)
        ids = [await self._graph(m, nodes, edges, seen, nested=True) for m in members]
        member_ids = [i for i in ids if i is not None]

        def edge(source: str, dest: str, **kw: Any) -> AgentEdge:
            # Group chat members all see the whole thread.
            return AgentEdge(
                source_id=source, target_id=dest, delegation=DelegationPattern.FULL_CONTEXT, **kw
            )

        if head is not None:
            edges.extend(edge(head, i, conditional=selector) for i in member_ids)
        if isinstance(target, Swarm):
            for member, source in zip(members, ids, strict=True):
                if source is None:
                    continue
                for handoff in getattr(member, "_handoffs", {}).values():
                    edges.append(
                        edge(
                            source,
                            NODE_ID_PREFIX + handoff.target,
                            conditional=True,
                            branch_label=handoff.name,
                        )
                    )
        elif isinstance(target, RoundRobinGroupChat) and len(member_ids) > 1:
            ring = zip(member_ids, member_ids[1:] + member_ids[:1], strict=True)
            edges.extend(e for a, b in ring if (e := edge(a, b)) not in edges)

        return head or (member_ids[0] if member_ids else None)

    def get_state(self) -> AgentState:
        """Conversation history of the turns since the last reset."""
        return AgentState(
            session_id=self._session_id,
            conversation_history=list(self._conversation_history),
        )

    @property
    def isolates_sessions(self) -> bool:
        """A reset makes the next call await AutoGen's own reset (spec 133)."""
        return True

    def reset_state(self) -> None:
        """Drop the kept turns and observed calls; the next ``invoke`` awaits AutoGen's reset."""
        self._reset_pending = True
        self._conversation_history.clear()
        self._observed_tool_calls.clear()
        self._session_id = uuid4().hex

    def observe_tool_call(self, tool_name: str, inputs: dict[str, Any], outputs: Any) -> None:
        """Record an observed tool call."""
        self._observed_tool_calls.append(
            {"tool": tool_name, "input": inputs, "output": str(outputs)}
        )
