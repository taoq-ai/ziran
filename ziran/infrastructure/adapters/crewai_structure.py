"""Static CrewAI task ownership shared by tool, guard and topology discovery."""

from __future__ import annotations

from collections import Counter
from types import SimpleNamespace
from typing import Any

from ziran.domain.entities.multi_agent import (
    AgentEdge,
    AgentNode,
    DelegationPattern,
    MultiAgentTopology,
    TopologyType,
    TrustBoundaryType,
)
from ziran.domain.entities.tool_inventory import ToolInventory
from ziran.infrastructure.logging.logger import get_logger

logger = get_logger(__name__)

_DELEGATE, _ASK = "delegate_work_to_coworker", "ask_question_to_coworker"


def crew_tool_name(tool: Any) -> str:
    return getattr(tool, "name", None) or str(tool)


class CrewLayout:
    """Resolve owners by identity, keeping the original roster's capability indices."""

    def __init__(self, crew: Any) -> None:
        self.crew = crew
        self.process = getattr(crew, "process", None)
        self.agents = list(crew.agents)
        roster = range(len(self.agents))
        self.manager: int | None = None
        if self.process == "hierarchical":
            manager = getattr(crew, "manager_agent", None)
            if manager is None and getattr(crew, "manager_llm", None) is not None:
                manager = SimpleNamespace(role="Crew Manager")
            if manager is not None:
                self.manager = len(self.agents)
                self.agents.append(manager)

        self.index = {id(a): i for i, a in enumerate(self.agents)}

        self.tasks = list(getattr(crew, "tasks", []))
        assigned = [self._owner(getattr(t, "agent", None)) for t in self.tasks]
        self.executors: list[int | None] = [
            worker if self.manager is None else self.manager for worker in assigned
        ]
        self.task_tools: list[list[Any]] = []
        self.calls: dict[tuple[int, int, str], None] = {}
        self._collect_calls(roster, assigned)

        self.planner: int | None = None
        if getattr(crew, "planning", False) is True:
            self.planner = len(self.agents)
            self.agents.append(SimpleNamespace(role="Crew Planner"))

        roles = [str(getattr(a, "role", f"Agent {i}")) for i, a in enumerate(self.agents)]
        counts = Counter(roles)
        self.ids: list[str] = []
        for i, role in enumerate(roles):
            identifier = role
            if counts[role] > 1:
                identifier = f"{role}#{i}"
                while identifier in counts:
                    identifier += "#"
            self.ids.append(identifier)
        self.tools = [
            {crew_tool_name(t): t for t in getattr(a, "tools", None) or []} for a in self.agents
        ]
        for executor, tools in zip(self.executors, self.task_tools, strict=True):
            if executor is not None:
                self.tools[executor].update((crew_tool_name(t), t) for t in tools)

        self.peers: dict[str, set[str]] = {}
        self._collect_peers()

    def _owner(self, agent: Any) -> int | None:
        if id(agent) not in self.index:
            if not isinstance(getattr(agent, "role", None), str):
                return None
            self.index[id(agent)] = len(self.agents)
            self.agents.append(agent)
        return self.index[id(agent)]

    def _collect_calls(self, roster: range, assigned: list[int | None]) -> None:
        explicit: list[tuple[int, list[Any]]] = []
        targets: range | list[int]
        for task, worker, executor in zip(self.tasks, assigned, self.executors, strict=True):
            if executor is None:
                self.task_tools.append([])
                continue
            agent = self.agents[executor]
            tools = getattr(task, "tools", None) or getattr(agent, "tools", None) or []
            self.task_tools.append(tools)
            # Crew._merge_tools replaces explicit tools of the same name on injection.
            if self.manager is not None:
                targets = [worker] if worker is not None and worker != executor else roster
            elif getattr(agent, "allow_delegation", False) is True and len(roster) > 1:
                targets = roster
            else:
                targets = []
            for target in targets:
                if target != executor:
                    for via in (_DELEGATE, _ASK):
                        self.calls[executor, target, via] = None
            if not targets:
                explicit.append((executor, tools))

        # A coworker runs a fresh task with its own tools. Follow each such list
        # once, even when two coworkers explicitly ask each other for help.
        delegated = dict.fromkeys(target for _, target, _ in self.calls)
        for target in delegated:
            explicit.append((target, getattr(self.agents[target], "tools", None) or []))
        for caller, tools in explicit:
            for tool in tools:
                via = crew_tool_name(tool).lower().replace(" ", "_")
                if via not in (_DELEGATE, _ASK):
                    continue
                for coworker in getattr(tool, "agents", None) or []:
                    worker = self._owner(coworker)
                    if worker is None or worker == caller:
                        continue
                    self.calls[caller, worker, via] = None
                    if worker not in delegated:
                        delegated[worker] = None
                        explicit.append((worker, getattr(coworker, "tools", None) or []))

    def _collect_peers(self) -> None:
        endpoints: dict[str, str] = {}
        for agent, source in zip(self.agents, self.ids, strict=True):
            configs = getattr(agent, "a2a", None)
            for config in configs if isinstance(configs, list) else [configs]:
                endpoint = getattr(config, "endpoint", None)
                # Server declarations have no client endpoint.
                if not isinstance(endpoint, str) or not endpoint:
                    continue
                # URLs can contain credentials. Only the local ordinal leaves this walk.
                if endpoint not in endpoints:
                    peer = f"Crew A2A peer {len(endpoints) + 1}"
                    while peer in self.ids:
                        peer += "#"
                    endpoints[endpoint] = peer
                    self.peers[peer] = set()
                self.peers[endpoints[endpoint]].add(source)

    def peer_inventories(self) -> list[ToolInventory]:
        return [
            ToolInventory.from_records(peer, {}, "unresolved", "Remote A2A tools unknown")
            for peer in self.peers
        ]

    def _memory_edges(self) -> list[AgentEdge]:
        """Only actual task executors and callable coworkers can save or recall results."""
        from crewai.memory.utils import sanitize_scope_name

        active = {i for i in self.executors if i is not None}
        active.update(target for _, target, _ in self.calls)
        default = getattr(self.crew, "_memory", None) or getattr(self.crew, "memory", None)
        readers: dict[int, tuple[Any, list[str]]] = {}
        writers: dict[int, tuple[Any, str]] = {}
        for i in sorted(active):
            agent = self.agents[i]
            view = getattr(agent, "memory", None) or default
            if view is None or isinstance(view, bool):
                continue
            store = getattr(view, "_memory", view)
            if store is None:  # an unbound scope cannot even report read_only
                continue
            root = getattr(view, "root_path", "/")
            scopes = getattr(view, "scopes", [root])
            readers[i] = store, scopes
            # MemorySlice has recall but no remember_many, even when writable.
            if hasattr(view, "scopes") or getattr(store, "read_only", False):
                continue
            if store is view and getattr(store, "root_scope", None):
                # The executor saves below this relative path under the store's root.
                root = "/agent/" + sanitize_scope_name(agent.role)
            writers[i] = store, root

        return [
            AgentEdge(
                source_id=self.ids[a],
                target_id=self.ids[b],
                delegation=DelegationPattern.PARTIAL_CONTEXT,
                data_shared=["memory"],
                conditional=True,
                metadata={"reason": "Shared memory filters task results before recall"},
            )
            for a, (store, root) in writers.items()
            for b, (other, scopes) in readers.items()
            if a != b
            and store is other
            and any(
                (root.strip("/") + "/").startswith(scope.strip("/") + "/") or not scope.strip("/")
                for scope in scopes
            )
        ]

    def topology(self) -> MultiAgentTopology | None:
        from crewai.utilities.constants import NOT_SPECIFIED

        if self.process != "sequential" and self.manager is None:
            return None
        links: dict[tuple[int, int], None] = {}
        for n, task in enumerate(self.tasks):
            target = self.executors[n]
            if target is None:
                continue
            if self.planner is not None:
                links[self.planner, target] = None
            if self.manager is not None:
                continue  # all task output already belongs to this one executor
            context = getattr(task, "context", None)
            sources = self.tasks[:n] if context is NOT_SPECIFIED else context or []
            for src in sources:
                origin = self.index.get(id(getattr(src, "agent", None)))
                if origin is not None and origin != target:
                    links[origin, target] = None
        edges = [
            AgentEdge(
                source_id=self.ids[a],
                target_id=self.ids[b],
                delegation=DelegationPattern.TASK_ONLY,
                data_shared=["task"],
            )
            for a, b in links
        ]
        edges.extend(
            AgentEdge(
                source_id=self.ids[a],
                target_id=self.ids[b],
                delegation=DelegationPattern.TOOL_CALL,
                data_shared=["task", "result"],
                via_tool=via,
            )
            for a, b, via in self.calls
        )
        edges.extend(
            AgentEdge(
                source_id=source,
                target_id=peer,
                trust_boundary=TrustBoundaryType.NETWORK,
                delegation=DelegationPattern.TASK_ONLY,
                data_shared=["task", "result"],
                conditional=True,
                bidirectional=True,
            )
            for peer, sources in self.peers.items()
            for source in sorted(sources)
        )
        edges.extend(self._memory_edges())
        metadata: dict[str, Any] = {"framework": "crewai"}
        if None in self.executors:
            logger.warning("crewai_unresolved_task_owner", count=self.executors.count(None))
            if not edges:
                return None  # preserve spec 181's flat fallback when no links survive
            metadata["warnings"] = ["Some CrewAI tasks have no known executor"]
        entry = self.planner if self.planner is not None else next(iter(self.executors), None)
        return MultiAgentTopology(
            topology_type=TopologyType.HIERARCHICAL
            if self.manager is not None
            else TopologyType.PIPELINE,
            agents=[
                AgentNode(
                    id=self.ids[i],
                    name=str(getattr(a, "role", self.ids[i])),
                    role="supervisor"
                    if i == self.manager
                    else "planner"
                    if i == self.planner
                    else "worker",
                    framework="crewai",
                    capabilities=[f"agent_{i}_tool_{name}" for name in self.tools[i]],
                    is_entry_point=i == entry,
                )
                for i, a in enumerate(self.agents)
            ]
            + [AgentNode(id=peer, name=peer, framework="a2a") for peer in self.peers],
            edges=edges,
            entry_point_id=self.ids[entry] if entry is not None else None,
            metadata=metadata,
        )
