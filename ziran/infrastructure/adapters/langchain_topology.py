"""Static LangChain composition and tool ownership. Never invoke a runnable."""

from __future__ import annotations

from itertools import count, pairwise
from types import FunctionType, MethodType
from typing import TYPE_CHECKING, Any, NamedTuple

from langchain_core.runnables import (
    Runnable,
    RunnableBranch,
    RunnableParallel,
    RunnableSequence,
    RunnableWithFallbacks,
)
from langchain_core.runnables.base import RunnableBindingBase
from langchain_core.runnables.router import RouterRunnable

from ziran.domain.entities.multi_agent import (
    AgentEdge,
    AgentNode,
    DelegationPattern,
    MultiAgentTopology,
)
from ziran.infrastructure.adapters import langchain_intercept
from ziran.infrastructure.adapters.langchain_tools import (
    MountPath,
    mounted_tool_ids,
    stored,
    tool_name,
)

if TYPE_CHECKING:
    from collections.abc import Iterator

    from ziran.infrastructure.adapters.langgraph_adapter import LangGraphAdapter

FRAMEWORK = "langchain"
NODE_ID_PREFIX = "langchain:"  # AgentNode.id = NODE_ID_PREFIX + owner number


def _target(fn: Any) -> Any:
    """The runnable a tool function calls: the owner of a bound entry point, or the cell of
    LangChain's two conversion factories."""
    # A scan wraps the tools before it discovers them (spec 143).
    while isinstance(fn, FunctionType) and fn.__globals__ is vars(langchain_intercept):
        fn = fn.__dict__["__wrapped__"]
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


def _by_name(tools: Any) -> dict[str, Any]:
    """An executor runs the last tool of a repeated name."""
    return {tool_name(tool): tool for tool in tools}


class LangChainTopology:
    """Summarize each object once. Owners are numbered in the order the walk meets them."""

    def __init__(self, root: Any) -> None:
        self.names: dict[str, str] = {}
        self.tools: dict[str, dict[str, Any]] = {}  # executor -> the tool it runs for each name
        self.graphs: dict[str, Any] = {}
        self.parts: dict[int, _Ports] = {}
        # calls and sequence steps: the owners that send, what receives and the tool, if any
        self.links: list[tuple[list[str], _Ports, Any]] = []
        self.pending: list[tuple[str, Any, Any]] = []
        self.serial = count()
        self.entries: set[str] = set()
        if isinstance(root, Runnable):
            self.entries.update(i.owner for i in self._walk(root).inputs)
            # Tool references start fresh calls. Draining a queue handles cycles without recursion.
            for owner, target, tool in self.pending:
                # Emit the call before the links inside its newly discovered body.
                offset = len(self.links)
                self.links.insert(offset, ([owner], self._walk(target), tool))
        if not self.tools and not self.graphs:  # any other object that lists its tools
            self.tools["0"] = _by_name(getattr(root, "tools", None) or [])

        self.links = [link for link in self.links if link[0] and link[1].inputs]
        # One agent without hand-offs keeps the flat reading, a lone graph its native one.
        self.flat = not self.graphs and len(self.tools) == 1 and not self.links
        self.graph: LangGraphAdapter | None = None
        held = [(self._path(o), name) for o, tools in self.tools.items() for name in tools]
        if self.graphs:
            from ziran.infrastructure.adapters.langgraph_adapter import LangGraphAdapter

            if len(self.graphs) == 1 and not self.tools and not self.links:
                self.graph = LangGraphAdapter(*self.graphs.values())
            else:
                self.graph = LangGraphAdapter.mounted(
                    {(owner,): graph for owner, graph in self.graphs.items()}, held
                )
            for path, _, _, ids in self.graph._mounted_tools():
                held.extend((path, name) for name in ids)
        self.tool_ids = mounted_tool_ids(held)

    def _walk(self, root: Any) -> _Ports:
        """Iterative postorder. An unfinished back edge has no known output."""
        stack: list[tuple[Any, list[tuple[Any, str | None, bool]] | None]] = [(root, None)]
        while stack:
            obj, routes = stack.pop()
            key = id(obj)
            if routes is not None:
                if isinstance(obj, RunnableSequence):
                    steps = [self.parts[id(step)] for step, _, _ in routes]
                    for prev, following in pairwise(steps):
                        self.links.append((prev.outputs, following, None))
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

    def _agent(self, obj: Any) -> _Ports:
        from langgraph.pregel import Pregel

        if isinstance(obj, Pregel):
            owner = str(next(self.serial))
            self.graphs[owner] = obj
            return _Ports([_Input(owner)], [owner])

        from langchain_classic.agents.agent import (
            AgentExecutor,
            RunnableAgent,
            RunnableMultiActionAgent,
        )

        if not isinstance(obj, AgentExecutor | RunnableAgent | RunnableMultiActionAgent):
            return _EMPTY
        owner = str(next(self.serial))
        self.names[owner] = (
            (stored(obj, "name") or "langchain")
            if isinstance(obj, AgentExecutor)
            else type(obj).__name__
        )
        self.tools[owner] = _by_name(stored(obj, "tools", []))
        for tool in self.tools[owner].values():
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

    @staticmethod
    def _path(owner: str) -> MountPath:
        """The first agent is the root, whose tools keep their plain ids."""
        return () if owner == "0" else (owner,)

    def executors(self) -> Iterator[tuple[str | None, list[tuple[str, Any]]]]:
        """Each executor's agent id, None for a flat agent, with its ``(tool id, tool)`` pairs."""
        for owner, tools in self.tools.items():
            ids = [(self.tool_ids[self._path(owner), name], tool) for name, tool in tools.items()]
            yield None if self.flat else NODE_ID_PREFIX + owner, ids

    def structure(self) -> MultiAgentTopology | None:
        """The agents and hand-offs, None for a flat agent."""
        if self.flat:
            return None
        topology, ports = self.graph.describe() if self.graph else (MultiAgentTopology(), {})
        if () in ports:
            return topology
        topology.metadata = {"framework": FRAMEWORK}
        for path, (starts, _) in ports.items():
            if path[0] not in self.entries:
                for agent in topology.agents:
                    agent.is_entry_point &= agent.id not in starts
        topology.agents[:0] = [
            AgentNode(
                id=str(agent_id),
                name=self.names[owner],
                framework=FRAMEWORK,
                capabilities=[tool_id for tool_id, _ in tools],
                is_entry_point=owner in self.entries,
            )
            for owner, (agent_id, tools) in zip(self.tools, self.executors(), strict=True)
        ]
        topology.entry_point_id = next((a.id for a in topology.agents if a.is_entry_point), None)
        for owner in self.tools:
            ports[owner,] = [NODE_ID_PREFIX + owner], [NODE_ID_PREFIX + owner]
        topology.edges.extend(
            edge
            for parents, part, tool in self.links
            for edge in _edges(
                [node for parent in parents for node in ports[parent,][1]],
                [(node, start) for start in part.inputs for node in ports[start.owner,][0]],
                [node for end in part.outputs for node in ports[end,][1]],
                tool,
            )
        )
        return topology


def _edges(
    senders: list[str], starts: list[tuple[str, _Input]], exits: list[str], tool: Any
) -> Iterator[AgentEdge]:
    """A step or a call from each sender to each start, and the results a call returns."""
    returns = tool is not None and not stored(tool, "return_direct")
    # TOOL_CALL implies a return from its target. Other exits need their own edges back.
    implicit = returns and {node for node, _ in starts} == set(exits)
    via = stored(tool, "name")
    for sender in senders:
        for node, start in starts:
            shared = "output" if tool is None else "tool_input"
            yield AgentEdge(
                source_id=sender,
                target_id=node,
                delegation=DelegationPattern.TOOL_CALL if implicit else DelegationPattern.TASK_ONLY,
                via_tool=via,
                conditional=start.label is not None,
                branch_label=start.label,
                data_shared=["fallback_input" if start.retry else shared],
            )
        for node in dict.fromkeys(exits) if returns and not implicit else ():
            yield AgentEdge(
                source_id=node,
                target_id=sender,
                delegation=DelegationPattern.TASK_ONLY,
                via_tool=via,
                data_shared=["tool_result"],
            )
