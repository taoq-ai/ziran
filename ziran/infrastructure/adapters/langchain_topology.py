"""Static LangChain composition and tool ownership. Never invoke a runnable."""

from __future__ import annotations

from types import FunctionType, MethodType
from typing import TYPE_CHECKING, Any

from ziran.domain.entities.multi_agent import (
    AgentEdge,
    AgentNode,
    DelegationPattern,
    MultiAgentTopology,
)

if TYPE_CHECKING:
    from ziran.infrastructure.adapters.langgraph_adapter import LangGraphAdapter


def _target(fn: Any) -> Any:
    """Only inspect the runnable cell of LangChain's two conversion factories."""
    if isinstance(fn, MethodType):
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


class LangChainTopology:
    """A fresh walk per discovery so changes to the executor's tools remain visible."""

    def __init__(self, root: Any) -> None:
        self.topology = MultiAgentTopology(metadata={"framework": "langchain"})
        self.active: set[int] = set()
        self.entries: set[str] = set()
        self.ids: dict[int, str] = {}
        self.graphs: dict[str, LangGraphAdapter] = {}
        self.tools: list[tuple[str, list[Any]]] = []
        try:
            from langchain_core.runnables import Runnable
        except ImportError:
            pass
        else:
            if isinstance(root, Runnable):
                self._walk(root, [])
                return
        self.tools.append(
            (str(getattr(root, "name", None) or "langchain"), list(getattr(root, "tools", [])))
        )

    def _walk(
        self,
        obj: Any,
        parents: list[str],
        tool: Any = None,
        label: str | None = None,
        retry: bool = False,
    ) -> list[str]:
        """Return the agents whose outputs reach the next step on this path."""
        from langchain_core.runnables import (
            RunnableBranch,
            RunnableParallel,
            RunnableSequence,
            RunnableWithFallbacks,
        )
        from langchain_core.runnables.base import RunnableBindingBase
        from langchain_core.runnables.router import RouterRunnable
        from langgraph.pregel import Pregel

        if isinstance(obj, Pregel) or id(obj) in self.ids:
            return self._agent(obj, parents, tool, label, retry)
        if id(obj) in self.active:
            return []
        self.active.add(id(obj))
        try:
            if isinstance(obj, RunnableBindingBase):
                return self._walk(obj.bound, parents, tool, label, retry)
            if isinstance(obj, RunnableSequence):
                for step in obj.steps:
                    parents = self._walk(step, parents, tool, label, retry)
                    tool = label = None
                    retry = False
                return parents
            routes: list[tuple[str | None, Any, bool]]
            if isinstance(obj, RunnableParallel):
                routes = [(label, step, retry) for step in obj.steps__.values()]
            elif isinstance(obj, RunnableBranch):
                routes = [(str(i), arm, retry) for i, (_, arm) in enumerate(obj.branches)]
                routes.append(("default", obj.default, retry))
            elif isinstance(obj, RouterRunnable):
                routes = [(key, arm, retry) for key, arm in obj.runnables.items()]
            elif isinstance(obj, RunnableWithFallbacks):
                routes = [
                    (label, obj.runnable, retry),
                    *(("fallback", arm, True) for arm in obj.fallbacks),
                ]
            else:
                from langchain_classic.agents.agent import (
                    AgentExecutor,
                    RunnableAgent,
                    RunnableMultiActionAgent,
                )

                if isinstance(obj, AgentExecutor | RunnableAgent | RunnableMultiActionAgent):
                    return self._agent(obj, parents, tool, label, retry)
                return []
            ends = [
                end
                for route, arm, fallback in routes
                for end in self._walk(arm, parents, tool, route, fallback)
            ]
            return list(dict.fromkeys(ends))
        finally:
            self.active.remove(id(obj))

    def _agent(
        self, obj: Any, parents: list[str], tool: Any, label: str | None, retry: bool
    ) -> list[str]:
        from langgraph.pregel import Pregel

        new = id(obj) not in self.ids
        key = self.ids.setdefault(id(obj), f"langchain:{len(self.ids)}")
        if not parents:
            self.entries.add(key)
        for parent in parents:
            returns = tool is not None and not tool.return_direct
            shared = "tool_input" if tool is not None else "output"
            self.topology.edges.append(
                AgentEdge(
                    source_id=parent,
                    target_id=key,
                    # Spec 181 synthesizes a return to the model for every TOOL_CALL.
                    delegation=DelegationPattern.TOOL_CALL
                    if returns
                    else DelegationPattern.TASK_ONLY,
                    via_tool=tool.name if tool is not None else None,
                    conditional=label is not None,
                    branch_label=label,
                    data_shared=["fallback_input" if retry else shared],
                )
            )
        if new and isinstance(obj, Pregel):
            from ziran.infrastructure.adapters.langgraph_adapter import LangGraphAdapter

            self.graphs[key] = LangGraphAdapter(obj)
        elif new:
            from langchain_classic.agents.agent import (
                AgentExecutor,
                RunnableAgent,
                RunnableMultiActionAgent,
            )

            name = (
                (obj.name or "langchain") if isinstance(obj, AgentExecutor) else type(obj).__name__
            )
            tools = list(obj.tools) if isinstance(obj, AgentExecutor) else []
            self.tools.append((name, tools))
            self.topology.agents.append(
                AgentNode(
                    id=key,
                    name=name,
                    framework="langchain",
                    capabilities=[f"tool_{t.name}" for t in tools],
                )
            )
            for child in tools:
                sync = _target(vars(child).get("func"))
                asynchronous = _target(vars(child).get("coroutine"))
                if sync is not None:
                    self._walk(sync, [key], child)
                if asynchronous is not None and asynchronous is not sync:
                    self._walk(asynchronous, [key], child)
            planner = obj.agent if isinstance(obj, AgentExecutor) else obj
            if isinstance(planner, RunnableAgent | RunnableMultiActionAgent):
                self._walk(planner.runnable, [key])
        return [key]

    async def structure(self) -> MultiAgentTopology | None:
        topology = self.topology
        if self.graphs and len(self.ids) == 1 and not topology.edges:
            return await next(iter(self.graphs.values())).discover_structure()
        for agent in topology.agents:
            agent.is_entry_point = agent.id in self.entries
        if self.graphs:
            await self._mount_graphs()
        topology.entry_point_id = next((a.id for a in topology.agents if a.is_entry_point), None)
        return topology if self.graphs or topology.edges or len(topology.agents) > 1 else None

    async def _mount_graphs(self) -> None:
        from ziran.infrastructure.adapters.langgraph_adapter import NODE_ID_PREFIX

        topology = self.topology
        starts: dict[str, list[str]] = {}
        ends: dict[str, list[str]] = {}
        links = topology.edges
        topology.edges = []
        for key, adapter in self.graphs.items():
            graph = await adapter.discover_structure()
            # Keep each mount's local node and channel names distinct.
            prefix = key + "/"
            starts[key] = []
            for node in graph.agents:
                node.id = prefix + node.id
                if node.is_entry_point:
                    starts[key].append(node.id)
                    node.is_entry_point = key in self.entries
                topology.agents.append(node)
            if any(e.source_id == key for e in links):
                ends[key] = [
                    prefix + NODE_ID_PREFIX + e.source
                    for e in adapter.graph.get_graph().edges
                    if e.target == "__end__"
                ]
            for edge in graph.edges:
                edge.source_id = prefix + edge.source_id
                edge.target_id = prefix + edge.target_id
                topology.edges.append(edge)
            for channel in graph.state_channels:
                channel.name = prefix + channel.name
                topology.state_channels.append(channel)
        for link in links:
            for source in ends.get(link.source_id, [link.source_id]):
                for target in starts.get(link.target_id, [link.target_id]):
                    topology.edges.append(
                        link.model_copy(update={"source_id": source, "target_id": target})
                    )
