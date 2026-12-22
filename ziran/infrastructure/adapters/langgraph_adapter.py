"""LangGraph adapter (spec 050).

Wraps a compiled LangGraph graph (``StateGraph(...).compile()``). Besides invoking the graph
and discovering the tools of its ``ToolNode``s, it reports the graph's structure (nodes,
edges, conditional routes, shared state channels) through
:meth:`BaseAgentAdapter.discover_structure`, so the scanner can find tool chains that cross
graph nodes through shared state.

Requires the ``langchain`` extra (LangGraph rides with it)::

    uv sync --extra langchain
"""

from __future__ import annotations

from glob import escape
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from ziran.domain.entities.guard import Guard, GuardScope
from ziran.domain.entities.multi_agent import (
    AgentEdge,
    AgentNode,
    DelegationPattern,
    MultiAgentTopology,
    StateChannel,
)
from ziran.domain.entities.tool_inventory import ToolInventory, ToolRecord
from ziran.domain.interfaces.adapter import AgentResponse, AgentState, BaseAgentAdapter
from ziran.infrastructure.adapters.langchain_intercept import InterceptsLangChainTools
from ziran.infrastructure.adapters.langchain_tools import (
    MountPath as _Path,
)
from ziran.infrastructure.adapters.langchain_tools import (
    mounted_tool_ids,
    nested_id,
    tool_guards,
    tool_record,
    tool_to_capability,
)
from ziran.infrastructure.logging.logger import get_logger

if TYPE_CHECKING:
    from collections.abc import Callable

    from ziran.domain.entities.capability import AgentCapability
    from ziran.domain.entities.exploitation import ExploitScope

try:
    from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
    from langgraph.prebuilt import ToolNode
    from langgraph.pregel import Pregel
except ImportError as e:
    raise ImportError(
        "LangGraph is required for LangGraphAdapter. Install it with: uv sync --extra langchain"
    ) from e

try:
    from langgraph.pregel._write import ChannelWrite, ChannelWriteEntry
except ImportError as e:  # ponytail: no public API lists a node's literal channel writes
    raise ImportError(
        "This LangGraph release moved langgraph.pregel._write, which LangGraphAdapter reads to "
        "find literal channel writes; use a supported release (langgraph>=1.0,<2)"
    ) from e

logger = get_logger(__name__)

FRAMEWORK = "langgraph"
NODE_ID_PREFIX = "langgraph:"  # AgentNode.id = NODE_ID_PREFIX + graph node name
_START, _END = "__start__", "__end__"
FAILURE_INPUT = "failure_input"  # branch label of an error-handler edge


class LangGraphAdapter(InterceptsLangChainTools, BaseAgentAdapter):
    """Adapter for compiled LangGraph graphs whose state has a ``messages`` key."""

    def __init__(self, graph: Any) -> None:
        """Wrap *graph*, a compiled LangGraph graph (``StateGraph(...).compile()``).

        Raises:
            TypeError: *graph* is not a compiled graph (a langgraph ``Pregel``).
        """
        if not isinstance(graph, Pregel):
            raise TypeError(
                "LangGraphAdapter expects a compiled graph (a langgraph Pregel); "
                f"call .compile() on the StateGraph builder, got {type(graph).__name__}"
            )
        self.graph = graph
        self._roots: dict[_Path, Pregel[Any, Any, Any, Any]] = {(): graph}
        self._held: list[tuple[_Path, str]] = []
        self._thread_id: str = uuid4().hex
        self._conversation_history: list[dict[str, str]] = []
        self._observed_tool_calls: list[dict[str, Any]] = []

    @classmethod
    def mounted(cls, graphs: dict[_Path, Any], held: list[tuple[_Path, str]]) -> LangGraphAdapter:
        """Discovery over several graphs of one LangChain agent, each under its own mount path.
        *held* lists the tools outside the graphs, which take part in the tool ids."""
        adapter = cls(next(iter(graphs.values())))
        adapter._roots, adapter._held = graphs, held
        return adapter

    def intercept_tools(self, mode: str, scope: ExploitScope | None = None) -> None:
        """Wrap the tools of every ``ToolNode``, subgraphs included, so calls are recorded or
        stubbed (spec 143). A tool reached any other way is refused under ``stub``."""
        subgraphs = (g for _, g in self.graph.get_subgraphs(recurse=True))
        graphs = [self.graph, *(g for g in subgraphs if isinstance(g, Pregel))]
        self._wrap_tools(
            (
                tool
                for g in graphs
                for node in g.nodes.values()
                if isinstance(node.bound, ToolNode)
                for tool in node.bound.tools_by_name.values()
            ),
            mode,
            scope,
        )

    async def invoke(self, message: str, **kwargs: Any) -> AgentResponse:
        """Run one turn of the graph and report its tool calls, answer and token usage.

        Extra ``kwargs`` are merged into the graph's input state next to ``messages``.
        All turns until ``reset_state()`` share one checkpointer thread, so with a
        checkpointer, attacks run in the same phase see each other's history.
        """
        human = HumanMessage(message, id=uuid4().hex)
        out = await self.graph.ainvoke(
            {"messages": [human], **kwargs},
            # spec 143: under --tools stub, a guard refuses any tool the wrapper did not wrap
            config={
                "configurable": {"thread_id": self._thread_id},
                **({"callbacks": cb} if (cb := self._callbacks()) else {}),
            },
        )
        msgs: list[Any] = list(out["messages"])
        start = next((i + 1 for i, m in enumerate(msgs) if m.id == human.id), 0)
        turn = msgs[start:]

        outputs = {m.tool_call_id: str(m.content) for m in turn if isinstance(m, ToolMessage)}
        ai_messages = [m for m in turn if isinstance(m, AIMessage)]
        tool_calls = [
            {"tool": tc["name"], "input": tc["args"], "output": outputs.get(tc["id"] or "", "")}
            for m in ai_messages
            for tc in m.tool_calls
        ]
        self._observe(tool_calls)  # the calls the wrapper did not record

        content = str(ai_messages[-1].text) if ai_messages else ""
        usage: list[Any] = [m.usage_metadata or {} for m in ai_messages]
        self._conversation_history.append({"role": "user", "content": message})
        self._conversation_history.append({"role": "assistant", "content": content})

        return AgentResponse(
            content=content,
            tool_calls=tool_calls,
            metadata={"framework": FRAMEWORK, "turn_messages": len(turn)},
            prompt_tokens=sum(u.get("input_tokens", 0) for u in usage),
            completion_tokens=sum(u.get("output_tokens", 0) for u in usage),
            total_tokens=sum(u.get("total_tokens", 0) for u in usage),
        )

    def _mounts(self) -> list[tuple[_Path, Pregel[Any, Any, Any, Any]]]:
        """The graph and every graph mounted under it, each with its mount path. A graph that
        mounts one of its own ancestors is not entered again."""
        found: list[tuple[_Path, Pregel[Any, Any, Any, Any]]] = []

        def walk(graph: Pregel[Any, Any, Any, Any], path: _Path, ancestors: frozenset[int]) -> None:
            found.append((path, graph))
            for name, sub in Pregel.get_subgraphs(graph):
                if isinstance(sub, Pregel) and id(sub) not in ancestors:
                    walk(sub, (*path, name), ancestors | {id(sub)})

        for path, root in self._roots.items():
            walk(root, path, frozenset({id(root)}))
        return found

    def _node_ids(self) -> Callable[[_Path, str], str]:
        """``(mount path, node name) -> agent id``: ``langgraph:<name>`` at the root, unchanged."""
        taken = {NODE_ID_PREFIX + n for n in self.graph.nodes}

        def ident(path: _Path, name: str) -> str:
            if not path:
                return NODE_ID_PREFIX + name
            return nested_id(NODE_ID_PREFIX, path, name, taken)

        return ident

    def _mounted_tools(
        self, mounts: list[tuple[_Path, Pregel[Any, Any, Any, Any]]] | None = None
    ) -> list[tuple[_Path, str, Any, dict[str, str]]]:
        """``(mount path, node name, ToolNode, {tool name: tool id})`` for every ``ToolNode``."""
        nodes = [
            (path, name, node.bound)
            for path, graph in mounts or self._mounts()
            for name, node in graph.nodes.items()
            if isinstance(node.bound, ToolNode)
        ]
        held = ((path, tool) for path, _, node in nodes for tool in node.tools_by_name)
        ids = mounted_tool_ids([*self._held, *held])
        return [
            (path, name, tool_node, {t: ids[path, t] for t in tool_node.tools_by_name})
            for path, name, tool_node in nodes
        ]

    async def discover_capabilities(self) -> list[AgentCapability]:
        """Capabilities for the tools of every ``ToolNode`` (deduplicated by id)."""
        capabilities: dict[str, AgentCapability] = {}
        records: dict[str, ToolRecord] = {}
        ident = self._node_ids()
        owned: dict[str, dict[str, ToolRecord]] = {}
        # an inventory named like a node would belong to that node alone
        shared = () in self._roots and FRAMEWORK not in self.graph.nodes
        for path, name, tool_node, ids in self._mounted_tools():
            # the root tools share one record per name; a nested ToolNode's are its own
            own = records if shared and not path else owned.setdefault(ident(path, name), {})
            for tool_name, tool in tool_node.tools_by_name.items():
                cap = tool_to_capability(tool, ids[tool_name], ident(path, name) if path else None)
                own.setdefault(tool_name, tool_record(tool, cap))
                capabilities.setdefault(cap.id, cap)

        result = list(capabilities.values())
        logger.info(
            "langgraph_tools_discovered",
            tool_count=len(result),
            dangerous_count=sum(1 for c in result if c.dangerous),
        )
        self.tool_inventories = tuple(
            ToolInventory.from_records(agent, recs, "complete", "ToolNode definitions")
            for agent, recs in [*([(FRAMEWORK, records)] if shared else []), *owned.items()]
        )
        return result

    def discover_guards(self) -> list[Guard]:
        """Static interrupt points declared on compiled Pregel graphs."""
        found = self._mounted_tools()
        ident = self._node_ids()
        # A guard on a nested tool names its ToolNode as the agent: the flow view then applies it
        # to that owner only, whatever other tool id the pattern would also match.
        facts: list[Guard] = [
            guard
            for path, node, tool_node, ids in found
            for name, tool in tool_node.tools_by_name.items()
            for guard in tool_guards(
                tool, ids[name], ident(path, node) if path else None, "langgraph"
            )
        ]
        mounted = {(path, name): ids for path, name, _, ids in found}
        for path, graph in self._mounts():
            for when, nodes in (
                ("before", graph.interrupt_before_nodes),
                ("after", graph.interrupt_after_nodes),
            ):
                for name in graph.nodes if nodes == "*" else nodes or ():
                    if name in {_START, _END}:
                        continue
                    targets = (
                        list(mounted[path, name].values())
                        if (path, name) in mounted
                        else [ident(path, name)]
                    )
                    facts.extend(
                        Guard(
                            kind="human_approval",
                            source="langgraph",
                            tool=escape(target),
                            agent=ident(path, name) if path and (path, name) in mounted else None,
                            rule=f"interrupt_{when}: {name}",
                            # the node has already run when an interrupt_after pauses
                            scope=GuardScope(selector="after_call" if when == "after" else None),
                        )
                        for target in targets
                    )
        return facts

    async def discover_structure(self) -> MultiAgentTopology:
        """The graph as a topology, see :meth:`describe`."""
        return self.describe()[0]

    def describe(self) -> tuple[MultiAgentTopology, dict[_Path, tuple[list[str], list[str]]]]:
        """The graph's nodes, edges and shared state channels as a topology, and the entry
        and exit nodes of each root.

        A graph mounted as a node stays one node, with the edges it has. Its internals are added
        beside it under the mount path (``worker|tools``): the mount node routes to the child's
        entries and each child exit routes to the mount's successors. A node's error handler is a
        conditional ``failure_input`` edge, and a concrete write to a channel another node reads
        without being triggered by it is a ``channel:<name>`` partial edge.

        State channels are coarse: every ``ToolNode`` reads its inputs from and writes its
        results to its messages key, so tools of one graph sharing a key may pass data to each
        other ("possible via shared state"). Per-key read/write sets of other nodes are not used.
        """
        mounts = self._mounts()
        mounted = self._mounted_tools(mounts)
        tool_ids = {(path, name): ids for path, name, _, ids in mounted}
        drawn = {path: Pregel.get_graph(graph).edges for path, graph in mounts}

        ident = self._node_ids()
        root_keys = {getattr(n, "_messages_key", "messages") for p, _, n, _ in mounted if not p}

        # a mounted graph's exits, deepest mounts first so a nested mount resolves through
        exits: dict[_Path, list[str]] = {}
        for path, _ in reversed(mounts):
            exits[path] = [
                x
                for e in drawn[path]
                if e.target == _END and e.source != _START
                for x in exits.get((*path, e.source), [ident(path, e.source)])
            ]

        agents: list[AgentNode] = []
        edges: list[AgentEdge] = []
        for path, graph in mounts:
            pairs = [e for e in drawn[path] if e.source != _START and e.target != _END]
            entry_names = {e.target for e in drawn[path] if e.source == _START}
            routers = {e.source for e in pairs if e.conditional}
            for name, node in graph.nodes.items():
                if name == _START:
                    continue
                if (path, name) in tool_ids:
                    role = "tool_node"
                elif isinstance(node.bound, Pregel):
                    role = "subgraph"
                elif name in routers:
                    role = "router"
                else:
                    role = "worker"
                agents.append(
                    AgentNode(
                        id=ident(path, name),
                        name=ident(path, name).removeprefix(NODE_ID_PREFIX),
                        role=role,
                        framework=FRAMEWORK,
                        capabilities=sorted(tool_ids.get((path, name), {}).values()),
                        is_entry_point=path in self._roots and name in entry_names,
                    )
                )
            edges.extend(
                self._edge(ident(path, e.source), ident(path, e.target), e.conditional, e.data)
                for e in pairs
            )
            for name in graph.nodes:
                child = (*path, name)
                if child not in exits:
                    continue
                edges.extend(
                    self._edge(ident(path, name), ident(child, e.target), e.conditional, e.data)
                    for e in drawn[child]
                    if e.source == _START and e.target != _END
                )
                edges.extend(
                    self._edge(x, ident(path, e.target), e.conditional, e.data)
                    for e in pairs
                    if e.source == name
                    for x in exits[child]
                )
        seen = {(e.source_id, e.target_id) for e in edges}
        for path, graph in mounts:
            edges.extend(self._failure_and_reader_edges(path, graph, exits, seen, ident))

        channel_tools: dict[str, set[str]] = {}
        for path, _, tool_node, ids in mounted:
            # ponytail: private attribute behind ToolNode(messages_key=...); "messages" default.
            key = getattr(tool_node, "_messages_key", "messages")
            if path:
                key = nested_id("", path, key, root_keys)
            channel_tools.setdefault(key, set()).update(ids.values())

        topology = MultiAgentTopology(
            agents=agents,
            edges=edges,
            state_channels=[
                StateChannel(name=key, writers=sorted(ids), readers=sorted(ids))
                for key, ids in sorted(channel_tools.items())
            ],
            entry_point_id=next((a.id for a in agents if a.is_entry_point), None),
            metadata={"framework": FRAMEWORK},
        )
        return topology, {
            path: (
                [
                    ident(path, e.target)
                    for e in drawn[path]
                    if e.source == _START and e.target != _END
                ],
                exits[path],
            )
            for path in self._roots
        }

    @staticmethod
    def _edge(
        source: str,
        target: str,
        conditional: bool = False,
        label: Any = None,
        delegation: DelegationPattern = DelegationPattern.FULL_CONTEXT,
        data_shared: list[str] | None = None,
    ) -> AgentEdge:
        return AgentEdge(
            source_id=source,
            target_id=target,
            delegation=delegation,
            conditional=conditional,
            branch_label=None if label is None else str(label),
            data_shared=data_shared or [],
        )

    def _failure_and_reader_edges(
        self,
        path: _Path,
        graph: Pregel[Any, Any, Any, Any],
        exits: dict[_Path, list[str]],
        seen: set[tuple[str, str]],
        node_id: Callable[[_Path, str], str],
    ) -> list[AgentEdge]:
        """Edges the drawn graph lacks: a node to its error handler (the handler gets the failed
        input, no success output and no way back), and a node with a concrete write to a channel
        to the nodes that read it without being triggered by it. A mounted writer writes through
        its child's exits. A pair already in *seen* is not added again."""

        def ident(name: str) -> str:
            return node_id(path, name)

        new: list[AgentEdge] = []

        def add(edge: AgentEdge) -> None:
            if (edge.source_id, edge.target_id) not in seen:
                seen.add((edge.source_id, edge.target_id))
                new.append(edge)

        for failing, handler in (getattr(graph, "node_error_handler_map", None) or {}).items():
            add(self._edge(ident(failing), ident(handler), True, FAILURE_INPUT))

        writers: dict[str, list[str]] = {}
        for name, node in graph.nodes.items():
            for runnable in node.writers:
                for entry in runnable.writes if isinstance(runnable, ChannelWrite) else ():
                    if isinstance(entry, ChannelWriteEntry):
                        writers.setdefault(entry.channel, []).append(name)
        for name, node in graph.nodes.items():
            reads = [node.channels] if isinstance(node.channels, str) else list(node.channels)
            for channel in dict.fromkeys(reads):
                if channel in node.triggers:
                    continue
                for writer in writers.get(channel, ()):
                    if writer == name:
                        continue
                    for source in exits.get((*path, writer), [ident(writer)]):
                        add(
                            self._edge(
                                source,
                                ident(name),
                                label=f"channel:{channel}",
                                delegation=DelegationPattern.PARTIAL_CONTEXT,
                                data_shared=[channel],
                            )
                        )
        return new

    def get_state(self) -> AgentState:
        """Conversation history; the session id is the graph's checkpointer thread id."""
        return AgentState(
            session_id=self._thread_id,
            conversation_history=list(self._conversation_history),
        )

    @property
    def isolates_sessions(self) -> bool:
        """A reset starts a new checkpointer thread (spec 133)."""
        return True

    def reset_state(self) -> None:
        """Clear history and observed calls and start a new checkpointer thread."""
        self._conversation_history.clear()
        self._observed_tool_calls.clear()
        self._thread_id = uuid4().hex

    def observe_tool_call(self, tool_name: str, inputs: dict[str, Any], outputs: Any) -> None:
        """Record an observed tool call."""
        self._observed_tool_calls.append(
            {"tool": tool_name, "input": inputs, "output": str(outputs)}
        )
