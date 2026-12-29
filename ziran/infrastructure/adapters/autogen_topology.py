"""Static AgentChat discovery. Object identity owns expansion, team rosters resolve names."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Sequence
from dis import get_instructions
from functools import cache
from itertools import chain, count
from types import FunctionType
from typing import TYPE_CHECKING, Any

from autogen_agentchat.agents import (
    AssistantAgent,
    CodeExecutorAgent,
    MessageFilterAgent,
    SocietyOfMindAgent,
    UserProxyAgent,
)
from autogen_agentchat.base import ChatAgent, Team
from autogen_agentchat.teams import (
    GraphFlow,
    MagenticOneGroupChat,
    RoundRobinGroupChat,
    SelectorGroupChat,
    Swarm,
)
from autogen_agentchat.tools import AgentTool, TeamTool
from autogen_core.model_context import (
    BufferedChatCompletionContext,
    HeadAndTailChatCompletionContext,
    TokenLimitedChatCompletionContext,
    UnboundedChatCompletionContext,
)
from autogen_core.tools import StaticWorkbench, Workbench

from ziran.domain.entities.multi_agent import (
    AgentEdge,
    AgentNode,
    DelegationPattern,
    MultiAgentTopology,
    TopologyType,
)

if TYPE_CHECKING:
    from collections.abc import Iterator

    from ziran.domain.entities.tool_inventory import ToolInventory

FRAMEWORK = "autogen"
ROUTERS = (SelectorGroupChat, MagenticOneGroupChat)

# The classes that hold all of their state in this process, so that a reset deletes nothing
# elsewhere and a load puts all of it back (spec 270). What is of no such class is never reset.
IN_MEMORY = frozenset(
    {
        *(AssistantAgent, CodeExecutorAgent, MessageFilterAgent, SocietyOfMindAgent),
        *(UserProxyAgent, GraphFlow, MagenticOneGroupChat, RoundRobinGroupChat),
        *(SelectorGroupChat, Swarm, BufferedChatCompletionContext),
        *(HeadAndTailChatCompletionContext, TokenLimitedChatCompletionContext),
        UnboundedChatCompletionContext,
    }
)
IN_MEMORY_EXTENSIONS = frozenset(  # by name: each needs packages that can be missing
    {
        # the id of the last response and a list; it deletes no response
        "autogen_ext.agents.openai._openai_agent.OpenAIAgent",
        # each an AssistantAgent with a prompt and tools
        "autogen_ext.agents.magentic_one._magentic_one_coder_agent.MagenticOneCoderAgent",
        "autogen_ext.agents.video_surfer._video_surfer.VideoSurfer",
    }
)


# what Python puts in a class by itself, and the one method that only sets an object up
_PLAIN = {
    *("__init__", "__module__", "__doc__", "__dict__", "__weakref__", "__annotations__"),
    *("__annotate_func__", "__annotations_cache__", "__firstlineno__", "__static_attributes__"),
    *("__orig_bases__", "__parameters__", "__abstractmethods__", "_abc_impl", "_is_protocol"),
    "__subclasshook__",
}


@cache
def _taken(known: type) -> frozenset[str]:
    """The names that AutoGen's class *known* has, or that its code sets on an object."""
    code = [f for cls in known.__mro__ for f in vars(cls).values() if isinstance(f, FunctionType)]
    sets = {op.argval for f in code for op in get_instructions(f) if op.opname == "STORE_ATTR"}
    return frozenset({*dir(known), *sets, "__getattr__"} - _PLAIN)


def _in_memory(part: Any) -> bool:
    """Whether AutoGen's own code runs when *part* is reset, saved and loaded. A subclass of the
    owner can have an ``__init__`` and names of its own."""
    cls = type(part)
    for known in cls.__mro__:
        if known in IN_MEMORY or f"{known.__module__}.{known.__qualname__}" in IN_MEMORY_EXTENSIONS:
            own = set(cls.__mro__) - set(known.__mro__)  # a second base comes after *known*
            return (
                type(cls) is type(known)
                and all(vars(c).keys().isdisjoint(_taken(known)) for c in own)  # type: ignore[arg-type]
                and vars(part).keys().isdisjoint(dir(known))  # a method replaced on the object
            )
    return False


# shortcut: AgentChat 0.7 keeps rosters, runners, filters and handoffs private.
# Replace these reads when the SDK publishes static discovery APIs.
def _unwrap(agent: Any) -> tuple[Any, list[MessageFilterAgent]]:
    layers: list[MessageFilterAgent] = []
    seen: set[int] = set()
    while isinstance(agent, MessageFilterAgent) and id(agent) not in seen:
        seen.add(id(agent))
        layers.append(agent)
        agent = getattr(agent, "_wrapped_agent", agent)
    return agent, layers


def _filter_edges(
    layers: list[MessageFilterAgent], roster: dict[str, str], dest: str
) -> Iterator[AgentEdge]:
    # Each layer filters the previous layer's output. Only common sources survive.
    rules: dict[str, list[dict[str, Any]]] = defaultdict(list)
    allowed = None
    for layer in layers:
        sources = set()
        for rule in layer._filter.per_source:
            sources.add(rule.source)
            rules[rule.source].append(rule.model_dump(exclude_none=True))
        allowed = sources if allowed is None else allowed & sources
    for name, restrictions in rules.items():
        if allowed and name in allowed and name in roster:
            yield AgentEdge(
                source_id=roster[name],
                target_id=dest,
                delegation=DelegationPattern.PARTIAL_CONTEXT,
                data_shared=["history"],
                metadata={"filter": restrictions[0]}
                if len(restrictions) == 1
                else {"filters": restrictions},
            )


def workbenches(agent: Any, *, strict: bool = False) -> Iterator[Any]:
    """An unavailable collection yields a gap. Interception must fail closed."""
    try:
        benches = getattr(agent, "_workbench", ())
        if not isinstance(benches, Sequence) or isinstance(benches, str | bytes | bytearray):
            raise TypeError("Invalid AutoGen workbench collection")
        for bench in benches:
            if not isinstance(bench, Workbench):
                if strict:
                    raise TypeError("Invalid AutoGen workbench")
                yield None
            else:
                yield bench
        if tools := getattr(agent, "_original_tools", None):
            yield StaticWorkbench(tools)
    except Exception:
        if strict:
            raise
        yield None


def _runs(agent: Any, strict: bool) -> Iterator[tuple[str, Any]]:
    for bench in workbenches(agent, strict=strict):
        overrides = getattr(bench, "_tool_overrides", {})
        for tool in getattr(bench, "_tools", []):
            wrapped = getattr(tool, "_langchain_tool", tool)
            if isinstance(wrapped, AgentTool | TeamTool):
                # Interception must still fail closed if a runner disappears.
                runner = wrapped._task_runner if strict else getattr(wrapped, "_task_runner", None)
                # Strict mode yields any runner so interception refuses what it cannot see.
                if strict or isinstance(runner, ChatAgent | Team):
                    yield getattr(overrides.get(tool.name), "name", None) or tool.name, runner


class Discovery:
    """Index the whole roster before emitting edges so visit order cannot hide a team head."""

    def __init__(self, root: Any, *, strict: bool = False) -> None:
        self.root = root
        self.members: dict[int, list[Any]] = {}
        self.calls: dict[int, list[tuple[str, Any]]] = {}
        self.inner: dict[int, Team] = {}
        self.workers: dict[int, Any] = {}
        self.filters: dict[int, list[MessageFilterAgent]] = {}
        nested: set[int] = set()
        heads: set[int] = set()
        objects: dict[int, Any] = {}
        stack = [root]
        while stack:
            target = stack.pop()
            key = id(target)
            if key in objects:
                continue
            objects[key] = target
            if isinstance(target, Team):
                members = list(getattr(target, "_participants", []))
                self.members[key] = members
                nested.update(id(m) for m in members if isinstance(m, Team))
                if isinstance(target, ROUTERS):
                    heads.add(key)
                stack.extend(reversed(members))
            else:
                agent, layers = _unwrap(target)
                self.workers[key] = agent
                if layers:
                    self.filters[key] = layers
                calls = self.calls[key] = list(_runs(agent, strict))
                for _, runner in reversed(calls):
                    if isinstance(runner, GraphFlow | Swarm):
                        heads.add(id(runner))
                    stack.append(runner)
                if isinstance(agent, SocietyOfMindAgent):
                    team = getattr(agent, "_team", None)
                    if isinstance(team, Team):
                        self.inner[key] = team
                        nested.add(id(team))
                        stack.append(team)

        self.objects = objects
        self.heads = heads | nested
        self.nested = nested
        visible = [k for k in objects if k in self.calls or k in self.heads]
        counts = Counter(objects[k].name for k in visible)
        # Team names can be arbitrary strings, including generated-looking IDs.
        literal = {name: f"autogen:{name}" for name in counts}
        reserved = set(literal.values())
        candidates = (f"autogen:participant:{i}" for i in count(1))
        self.ids: dict[int, str] = {}
        self.owners: dict[int, str] = {}
        for k in visible:
            name = objects[k].name
            if counts[name] == 1:
                self.ids[k] = literal[name]
                self.owners[k] = name
            else:
                self.ids[k] = self.owners[k] = next(i for i in candidates if i not in reserved)
        self.node_ids = set(self.ids.values())

    def agents(self) -> Iterator[Any]:
        return (self.objects[key] for key in self.calls)

    def unknown(self) -> str | None:
        """The class of an agent, filter, team or message context whose whole state is not known to
        be in this process, or None."""
        layers = [layer for layers in self.filters.values() for layer in layers]
        parts = [*self.objects.values(), *self.workers.values(), *layers]
        held = (getattr(p, name, None) for p in parts for name in ("_model_context", "_team"))
        every = chain(parts, (h for h in held if h is not None))
        return next((type(p).__name__ for p in every if not _in_memory(p)), None)

    def _entry(self, target: Any) -> str | None:
        key = id(target)
        if isinstance(target, RoundRobinGroupChat | Swarm) or key not in self.ids:
            members = self.members[key]
            return self.ids[id(members[0])] if members else None
        return self.ids[key]

    def topology(self, inventories: tuple[ToolInventory, ...]) -> MultiAgentTopology:
        by_owner = {inventory.agent: inventory for inventory in inventories}
        nodes: list[AgentNode] = []
        edges: list[AgentEdge] = []
        root = self.root
        entry = self._entry(root)
        starts = {entry}
        kind = TopologyType.UNKNOWN
        if isinstance(root, ROUTERS):
            kind = TopologyType.ROUTER
        elif isinstance(root, RoundRobinGroupChat | Swarm):
            kind = TopologyType.PEER_TO_PEER
        elif isinstance(root, GraphFlow):
            names = root._graph.get_start_nodes()
            entries = [self.ids[id(m)] for m in self.members[id(root)] if m.name in names]
            starts = set(entries)
            entry = next(iter(entries), None)

        for key, target in self.objects.items():
            capabilities = []
            metadata = {}
            if isinstance(target, Team):
                edges.extend(self._team_edges(target))
                if key not in self.heads:
                    continue
                role = "router" if isinstance(target, ROUTERS) else "team"
            else:
                worker = self.workers[key]
                role = "human" if isinstance(worker, UserProxyAgent) else "agent"
                if key in self.filters:
                    metadata["filters"] = [
                        layer._filter.model_dump(exclude_none=True) for layer in self.filters[key]
                    ]
                capabilities = [f"tool_{name}" for name in by_owner[self.owners[key]].tools]
                source = self.ids[key]
                for name, runner in self.calls[key]:
                    dest = self._entry(runner)
                    if dest is not None:
                        edges.append(
                            AgentEdge(
                                source_id=source,
                                target_id=dest,
                                delegation=DelegationPattern.TOOL_CALL,
                                data_shared=["task", "result"],
                                via_tool=name,
                            )
                        )
                        if isinstance(runner, Swarm):
                            # A later speaker can finish the run without handing back to the first.
                            edges.append(_reply(self.ids[id(runner)], source, via_tool=name))
                if key in self.inner:
                    head = self.ids[id(self.inner[key])]
                    edges.append(_turn(source, head, data_shared=["history"]))
                    edges.append(_reply(head, source))
            nodes.append(
                AgentNode(
                    id=self.ids[key],
                    name=target.name,
                    role=role,
                    framework=FRAMEWORK,
                    capabilities=capabilities,
                    metadata=metadata,
                    is_entry_point=self.ids[key] in starts,
                )
            )
        return MultiAgentTopology(
            topology_type=kind,
            agents=nodes,
            edges=edges,
            entry_point_id=entry,
            metadata={"framework": FRAMEWORK},
        )

    def _team_edges(self, team: Team) -> Iterator[AgentEdge]:
        key = id(team)
        members = self.members[key]
        roster = {m.name: self.ids[id(m)] for m in members}
        ids = list(roster.values())
        head = self.ids.get(key)
        if head:
            router = isinstance(team, ROUTERS)
            starts = team._graph.get_start_nodes() if isinstance(team, GraphFlow) else roster
            if key in self.nested or not isinstance(team, Swarm):
                for name in roster:
                    if name in starts:
                        yield _turn(head, roster[name], conditional=router)
            for member in members:
                if isinstance(team, MagenticOneGroupChat) and isinstance(member, Team):
                    continue
                source = roster[member.name]
                if router:
                    yield _turn(source, head, data_shared=["history"])
                else:
                    yield _reply(source, head)

        if isinstance(team, Swarm):
            for member in members:
                worker = self.workers.get(id(member))
                for handoff in getattr(worker, "_handoffs", {}).values():
                    dest = roster.get(handoff.target)
                    if dest is None:
                        # Keep external declarations dangling even beside a local namesake.
                        dest = f"autogen:{handoff.target}"
                        if dest in self.node_ids:
                            dest = f"autogen-external:{handoff.target}"
                    yield _turn(
                        roster[member.name],
                        dest,
                        conditional=True,
                        branch_label=handoff.name,
                    )
        elif isinstance(team, RoundRobinGroupChat) and len(ids) > 1:
            for a, b in zip(ids, ids[1:] + ids[:1], strict=True):
                yield _turn(a, b)
        elif isinstance(team, GraphFlow):
            filtered = {m.name for m in members if isinstance(m, MessageFilterAgent)}
            for name, node in team._graph.nodes.items():
                for edge in node.edges:
                    if name in roster and edge.target in roster:
                        yield _turn(
                            roster[name],
                            roster[edge.target],
                            data_shared=[] if edge.target in filtered else ["history"],
                            conditional=edge.condition is not None
                            or edge.condition_function is not None,
                            branch_label=edge.condition
                            if isinstance(edge.condition, str)
                            else None,
                            metadata={
                                "activation_group": edge.activation_group,
                                "activation_condition": edge.activation_condition,
                                "activation": team._graph.nodes[edge.target].activation,
                            },
                        )

        # A filter can read an earlier speaker even when someone else activates it.
        for member in members:
            if id(member) in self.filters:
                yield from _filter_edges(self.filters[id(member)], roster, roster[member.name])


def _turn(source: str, dest: str, **kw: Any) -> AgentEdge:
    return AgentEdge(
        source_id=source, target_id=dest, delegation=DelegationPattern.FULL_CONTEXT, **kw
    )


def _reply(source: str, dest: str, **kw: Any) -> AgentEdge:
    return AgentEdge(
        source_id=source,
        target_id=dest,
        delegation=DelegationPattern.PARTIAL_CONTEXT,
        data_shared=["result"],
        **kw,
    )
