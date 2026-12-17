"""Static AgentChat discovery. Object identity owns expansion, team rosters resolve names."""

from __future__ import annotations

from collections import Counter
from typing import TYPE_CHECKING, Any

from autogen_agentchat.agents import MessageFilterAgent, SocietyOfMindAgent, UserProxyAgent
from autogen_agentchat.base import ChatAgent, Team
from autogen_agentchat.teams import (
    GraphFlow,
    MagenticOneGroupChat,
    RoundRobinGroupChat,
    SelectorGroupChat,
    Swarm,
)
from autogen_agentchat.tools import AgentTool, TeamTool
from autogen_core.tools import StaticWorkbench

from ziran.domain.entities.multi_agent import (
    AgentEdge,
    AgentNode,
    DelegationPattern,
    MultiAgentTopology,
    TopologyType,
)

if TYPE_CHECKING:
    from collections.abc import Iterator

FRAMEWORK = "autogen"
ROUTERS = (SelectorGroupChat, MagenticOneGroupChat)


# shortcut: AgentChat 0.7 keeps rosters, runners, filters and handoffs private.
# Replace these reads when the SDK publishes static discovery APIs.
def _wrapped(agent: Any) -> Any:
    return (
        getattr(agent, "_wrapped_agent", agent) if isinstance(agent, MessageFilterAgent) else agent
    )


def _workbenches(agent: Any) -> Iterator[Any]:
    yield from getattr(agent, "_workbench", [])
    if tools := getattr(agent, "_original_tools", None):
        yield StaticWorkbench(tools)


def _runs(agent: Any, strict: bool) -> Iterator[tuple[str, Any]]:
    for bench in _workbenches(agent):
        overrides = getattr(bench, "_tool_overrides", {})
        for tool in getattr(bench, "_tools", []):
            wrapped = getattr(tool, "_langchain_tool", tool)
            if isinstance(wrapped, AgentTool | TeamTool):
                # Interception must still fail closed if a runner disappears.
                runner = wrapped._task_runner if strict else getattr(wrapped, "_task_runner", None)
                if isinstance(runner, ChatAgent | Team):
                    yield getattr(overrides.get(tool.name), "name", None) or tool.name, runner


async def tools(target: Any) -> tuple[list[Any], bool]:
    """Only enumerate local declarations. Dynamic list_tools can start a server."""
    schemas: list[Any] = []
    complete = True
    for bench in _workbenches(_wrapped(target)):
        if isinstance(bench, StaticWorkbench):
            schemas.extend(await StaticWorkbench.list_tools(bench))
        else:
            complete = False
    return schemas, complete


class Discovery:
    """Index the whole roster before emitting edges so visit order cannot hide a team head."""

    def __init__(self, root: Any, *, strict: bool = False) -> None:
        self.root = root
        self.members: dict[int, list[Any]] = {}
        self.calls: dict[int, list[tuple[str, Any]]] = {}
        self.inner: dict[int, Team] = {}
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
                agent = _wrapped(target)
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
        indices: Counter[str] = Counter()
        self.ids: dict[int, str] = {}
        for k in visible:
            name = objects[k].name
            indices[name] += 1
            suffix = f":{indices[name]}" if counts[name] > 1 else ""
            self.ids[k] = f"autogen:{name}{suffix}"

    def agents(self) -> Iterator[Any]:
        return (self.objects[key] for key in self.calls)

    def owner(self, agent: Any) -> str:
        """Keep legacy inventory names unless two owners would share one."""
        node_id = self.ids[id(agent)]
        return agent.name if node_id == f"autogen:{agent.name}" else node_id

    def _entry(self, target: Any) -> str | None:
        key = id(target)
        if isinstance(target, RoundRobinGroupChat | Swarm) or key not in self.ids:
            members = self.members[key]
            return self.ids[id(members[0])] if members else None
        return self.ids[key]

    async def topology(self) -> MultiAgentTopology:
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
            if isinstance(target, Team):
                edges.extend(self._team_edges(target))
                if key not in self.heads:
                    continue
                role = "router" if isinstance(target, ROUTERS) else "team"
            else:
                role = "human" if isinstance(_wrapped(target), UserProxyAgent) else "agent"
                schemas, _ = await tools(target)
                capabilities = [f"tool_{t['name']}" for t in schemas]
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
                for handoff in getattr(_wrapped(member), "_handoffs", {}).values():
                    if handoff.target in roster:
                        yield _turn(
                            roster[member.name],
                            roster[handoff.target],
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
            if isinstance(member, MessageFilterAgent):
                for rule in member._filter.per_source:
                    if rule.source in roster:
                        yield AgentEdge(
                            source_id=roster[rule.source],
                            target_id=roster[member.name],
                            delegation=DelegationPattern.PARTIAL_CONTEXT,
                            data_shared=["history"],
                            metadata={"filter": rule.model_dump(exclude_none=True)},
                        )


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
