"""Static LangChain composition and tool ownership. Never invoke a runnable."""

from __future__ import annotations

from itertools import count, pairwise
from types import FunctionType, MethodType
from typing import TYPE_CHECKING, Any, NamedTuple

from ziran.domain.entities.multi_agent import (
    AgentEdge,
    AgentNode,
    DelegationPattern,
    MultiAgentTopology,
)
from ziran.infrastructure.adapters.langchain_tools import injected_guards, stored

if TYPE_CHECKING:
    from ziran.domain.entities.guard import Guard
    from ziran.infrastructure.adapters.langgraph_adapter import LangGraphAdapter


def _target(fn: Any) -> Any:
    """Only inspect the runnable cell of LangChain's two conversion factories."""
    if isinstance(fn, MethodType) and fn.__func__.__name__ in {
        "invoke",
        "ainvoke",
        "run",
        "arun",
        "plan",
        "aplan",
        "stream",
        "astream",
        "batch",
        "abatch",
        "__call__",
    }:
        return fn.__self__
    if not isinstance(fn, FunctionType) or fn.__module__ != "langchain_core.tools.convert":
        return None
    factory, _, name = fn.__code__.co_qualname.rpartition(".<locals>.")
    if (
        factory
        in {"convert_runnable_to_tool", "tool.<locals>._create_tool_factory.<locals>._tool_factory"}
        and name in {"invoke_wrapper", "ainvoke_wrapper"}
        and fn.__code__.co_freevars == ("runnable",)
        and fn.__closure__
    ):
        return fn.__closure__[0].cell_contents
    return None


class _Input(NamedTuple):
    owner: str
    label: str | None = None
    retry: bool = False


class _Ports(NamedTuple):
    inputs: list[_Input]
    outputs: list[str]


_EMPTY = _Ports([], [])


class LangChainTopology:
    """Summarize each object once. Use encounter order for stable, local owner IDs."""

    def __init__(self, root: Any) -> None:
        self.topology = MultiAgentTopology(metadata={"framework": "langchain"})
        self.tools: dict[str, list[Any]] = {}
        self.graphs: dict[str, LangGraphAdapter] = {}
        self.nodes: dict[str, dict[str, str]] = {}
        self.parts: dict[int, _Ports] = {}
        self.pending: list[tuple[str, Any, Any]] = []
        self.serial = count()
        self.entries: set[str] = set()
        self.mounted: set[str] = set()
        try:
            from langchain_core.runnables import Runnable
        except ImportError:
            runnable = False
        else:
            runnable = isinstance(root, Runnable)
        if runnable:
            self.entries.update(i.owner for i in self._walk(root).inputs)
            # Tool references start fresh calls. Draining a queue handles cycles without recursion.
            for owner, target, tool in self.pending:
                # Emit the call before the edges inside its newly discovered body.
                edges = self.topology.edges
                offset = len(edges)
                part = self._walk(target)
                body = edges[offset:]
                del edges[offset:]
                self._connect([owner], part, tool)
                edges.extend(body)
        else:
            self.tools[""] = list(stored(root, "tools", []))

        self.flat = not self.graphs and len(self.tools) <= 1 and not self.topology.edges
        self.tool_ids = self._allocate_tools()
        # A standalone graph can keep native discovery unless it would merge distinct owners.
        self.native = None
        if (
            len(self.graphs) == 1
            and not self.topology.agents
            and not self.topology.edges
            and len({name for _, name in self.tool_ids}) == len(self.tool_ids)
        ):
            self.native = next(iter(self.graphs.values()))

    def _allocate_tools(self) -> dict[tuple[str, str], str]:
        # Keep the canonical capability ID on first use. A later literal may look
        # exactly like an allocated ID, so reserve every literal before allocating.
        literals = {
            (owner, stored(tool, "name")): f"tool_{stored(tool, 'name')}"
            for owner, tools in self.tools.items()
            for tool in tools
        }
        reserved = set(literals.values())
        available = (key for i in count() if (key := f"tool_{i}") not in reserved)
        seen: set[str] = set()
        for pair, literal in literals.items():
            if literal in seen:
                literals[pair] = next(available)
            seen.add(literal)
        return literals

    def _walk(self, root: Any) -> _Ports:
        """Iterative postorder. An unfinished back edge has no known output."""
        from langchain_core.runnables import (
            RunnableBranch,
            RunnableParallel,
            RunnableSequence,
            RunnableWithFallbacks,
        )
        from langchain_core.runnables.base import RunnableBindingBase
        from langchain_core.runnables.router import RouterRunnable

        stack: list[tuple[Any, list[tuple[Any, str | None, bool]] | None]] = [(root, None)]
        while stack:
            obj, routes = stack.pop()
            key = id(obj)
            if routes is not None:
                if isinstance(obj, RunnableSequence):
                    steps = [self.parts[id(step)] for step, _, _ in routes]
                    for prev, following in pairwise(steps):
                        self._connect(prev.outputs, following)
                    self.parts[key] = _Ports(steps[0].inputs, steps[-1].outputs)
                else:
                    inputs: dict[_Input, None] = {}
                    outputs: dict[str, None] = {}
                    for arm, label, retry in routes:
                        part = self.parts[id(arm)]
                        for start in part.inputs:
                            inputs[
                                _Input(
                                    start.owner,
                                    start.label if start.label is not None else label,
                                    retry or start.retry,
                                )
                            ] = None
                        outputs.update(dict.fromkeys(part.outputs))
                    self.parts[key] = _Ports(list(inputs), list(outputs))
                continue

            if key in self.parts:
                continue
            self.parts[key] = _EMPTY
            if isinstance(obj, RunnableBindingBase):
                routes = [(stored(obj, "bound"), None, False)]
            elif isinstance(obj, RunnableSequence):
                steps_raw = [stored(obj, "first"), *stored(obj, "middle"), stored(obj, "last")]
                routes = [(step, None, False) for step in steps_raw]
            elif isinstance(obj, RunnableParallel):
                routes = [(arm, None, False) for arm in stored(obj, "steps__").values()]
            elif isinstance(obj, RunnableBranch):
                routes = [
                    (arm, str(i), False) for i, (_, arm) in enumerate(stored(obj, "branches"))
                ]
                routes.append((stored(obj, "default"), "default", False))
            elif isinstance(obj, RouterRunnable):
                routes = [(arm, name, False) for name, arm in stored(obj, "runnables").items()]
            elif isinstance(obj, RunnableWithFallbacks):
                routes = [(stored(obj, "runnable"), None, False)]
                routes.extend((arm, "fallback", True) for arm in stored(obj, "fallbacks"))
            else:
                self.parts[key] = self._agent(obj)
                continue
            stack.append((obj, routes))
            stack.extend((arm, None) for arm, _, _ in reversed(routes))
        return self.parts[id(root)]

    def _connect(self, parents: list[str], part: _Ports, tool: Any = None) -> None:
        returns = tool is not None and not stored(tool, "return_direct")
        via = stored(tool, "name")
        # A TOOL_CALL implies a return from its target. A pipeline instead
        # returns from its terminal owners, which need their own directed edges.
        implicit = returns and {i.owner for i in part.inputs} == set(part.outputs)
        for parent in parents:
            for start in part.inputs:
                shared = "tool_input" if tool is not None else "output"
                self.topology.edges.append(
                    AgentEdge(
                        source_id=parent,
                        target_id=start.owner,
                        delegation=DelegationPattern.TOOL_CALL
                        if implicit
                        else DelegationPattern.TASK_ONLY,
                        via_tool=via,
                        conditional=start.label is not None,
                        branch_label=start.label,
                        data_shared=["fallback_input" if start.retry else shared],
                    )
                )
            if returns and not implicit:
                self.topology.edges.extend(
                    AgentEdge(
                        source_id=end,
                        target_id=parent,
                        delegation=DelegationPattern.TASK_ONLY,
                        via_tool=via,
                        data_shared=["tool_result"],
                    )
                    for end in part.outputs
                )

    def _agent(self, obj: Any) -> _Ports:
        from langgraph.pregel import Pregel

        owner = f"langchain:{next(self.serial)}"
        if isinstance(obj, Pregel):
            from ziran.infrastructure.adapters.langgraph_adapter import LangGraphAdapter

            graph = self.graphs[owner] = LangGraphAdapter(obj)
            ids = self.nodes[owner] = {
                name: f"langchain:{next(self.serial)}"
                for name in stored(obj, "nodes")
                if name != "__start__"
            }
            for name, node in graph._tool_nodes():
                self.tools[ids[name]] = list(stored(node, "_tools_by_name").values())
                self.mounted.add(ids[name])
            return _Ports([_Input(owner)], [owner])

        from langchain_classic.agents.agent import (
            AgentExecutor,
            RunnableAgent,
            RunnableMultiActionAgent,
        )

        if not isinstance(obj, AgentExecutor | RunnableAgent | RunnableMultiActionAgent):
            return _EMPTY
        name = (
            (stored(obj, "name") or "langchain")
            if isinstance(obj, AgentExecutor)
            else type(obj).__name__
        )
        tools = self.tools[owner] = list(stored(obj, "tools", []))
        self.topology.agents.append(AgentNode(id=owner, name=name, framework="langchain"))
        for tool in tools:
            sync = _target(stored(tool, "func"))
            asynchronous = _target(stored(tool, "coroutine"))
            if sync is not None:
                self.pending.append((owner, sync, tool))
            if asynchronous is not None and asynchronous is not sync:
                self.pending.append((owner, asynchronous, tool))
        planner = stored(obj, "agent") if isinstance(obj, AgentExecutor) else obj
        if isinstance(planner, RunnableAgent | RunnableMultiActionAgent):
            self.pending.append((owner, stored(planner, "runnable"), None))
        return _Ports([_Input(owner)], [owner])

    def _capabilities(self, owner: str) -> list[str]:
        return [self.tool_ids[owner, stored(t, "name")] for t in self.tools[owner]]

    def _graph_tools(self, key: str) -> dict[str, list[str]]:
        return {
            name: self._capabilities(owner)
            for name, owner in self.nodes[key].items()
            if owner in self.tools
        }

    def guards(self) -> list[Guard]:
        if self.native:
            return self.native.discover_guards()
        guards = [
            guard
            for owner, tools in self.tools.items()
            for tool in tools
            for guard in injected_guards(
                tool,
                None if self.flat else owner,
                "langgraph" if owner in self.mounted else "adapter",
                self.tool_ids[owner, stored(tool, "name")],
            )
        ]
        for key, adapter in self.graphs.items():
            from ziran.infrastructure.adapters.langgraph_adapter import interrupt_guards

            guards.extend(interrupt_guards(adapter.graph, self.nodes[key], self._graph_tools(key)))
        return guards

    async def structure(self) -> MultiAgentTopology | None:
        if self.native:
            return await self.native.discover_structure()
        if self.flat:
            return None
        topology = self.topology
        for agent in topology.agents:
            agent.is_entry_point = agent.id in self.entries
            agent.capabilities = self._capabilities(agent.id)
        if self.graphs:
            self._mount_graphs()
        topology.entry_point_id = next((a.id for a in topology.agents if a.is_entry_point), None)
        return topology

    def _mount_graphs(self) -> None:
        topology = self.topology
        starts: dict[str, list[str]] = {}
        ends: dict[str, list[str]] = {}
        links = topology.edges
        topology.edges = []
        for key, adapter in self.graphs.items():
            graph, ends[key] = adapter.describe(self.nodes[key], self._graph_tools(key))
            starts[key] = [node.id for node in graph.agents if node.is_entry_point]
            for node in graph.agents:
                node.is_entry_point &= key in self.entries
            topology.agents.extend(graph.agents)
            topology.edges.extend(graph.edges)
            for channel in graph.state_channels:
                channel.name = f"channel:{len(topology.state_channels)}"
                topology.state_channels.append(channel)
        for link in links:
            for source in ends.get(link.source_id, [link.source_id]):
                for target in starts.get(link.target_id, [link.target_id]):
                    topology.edges.append(
                        link.model_copy(update={"source_id": source, "target_id": target})
                    )
