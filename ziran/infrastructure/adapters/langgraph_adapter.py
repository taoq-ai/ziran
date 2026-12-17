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
    injected_guards,
    stored,
    tool_record,
    tool_to_capability,
)
from ziran.infrastructure.logging.logger import get_logger

if TYPE_CHECKING:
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

logger = get_logger(__name__)

FRAMEWORK = "langgraph"
NODE_ID_PREFIX = "langgraph:"  # AgentNode.id = NODE_ID_PREFIX + graph node name
_START, _END = "__start__", "__end__"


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
        self._thread_id: str = uuid4().hex
        self._conversation_history: list[dict[str, str]] = []
        self._observed_tool_calls: list[dict[str, Any]] = []

    def intercept_tools(self, mode: str, scope: ExploitScope | None = None) -> None:
        """Wrap the tools of every ``ToolNode``, subgraphs included, so calls are recorded or
        stubbed (spec 143). A tool reached any other way is refused under ``stub``."""
        subgraphs = (g for _, g in Pregel.get_subgraphs(self.graph, recurse=True))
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

    def _tool_nodes(self) -> list[tuple[str, Any]]:
        """``(name, ToolNode)`` for every graph node whose runnable is a ``ToolNode``."""
        return [
            (name, bound)
            for name, node in stored(self.graph, "nodes").items()
            if isinstance(bound := stored(node, "bound"), ToolNode)
        ]

    async def discover_capabilities(self) -> list[AgentCapability]:
        """Capabilities for the tools of every ``ToolNode`` (deduplicated by id)."""
        capabilities: dict[str, AgentCapability] = {}
        records: dict[str, ToolRecord] = {}
        for _, tool_node in self._tool_nodes():
            for tool in stored(tool_node, "_tools_by_name").values():
                cap = tool_to_capability(tool)
                capabilities.setdefault(cap.id, cap)
                records.setdefault(cap.name, tool_record(tool, cap))

        result = list(capabilities.values())
        logger.info(
            "langgraph_tools_discovered",
            tool_count=len(result),
            dangerous_count=sum(1 for c in result if c.dangerous),
        )
        self.tool_inventories = (
            ToolInventory.from_records("langgraph", records, "complete", "ToolNode definitions"),
        )
        return result

    def discover_guards(self) -> list[Guard]:
        """Static interrupt points declared on compiled Pregel graphs."""
        facts: list[Guard] = [
            g
            for _, tool_node in self._tool_nodes()
            for tool in stored(tool_node, "_tools_by_name").values()
            for g in injected_guards(tool, source="langgraph")
        ]
        subgraphs = (g for _, g in Pregel.get_subgraphs(self.graph, recurse=True))
        graphs = [self.graph, *(g for g in subgraphs if isinstance(g, Pregel))]
        for graph in graphs:
            facts.extend(interrupt_guards(graph))
        return facts

    async def discover_structure(self) -> MultiAgentTopology:
        """The graph's nodes, edges and shared state channels as a topology.

        State channels are coarse: every ``ToolNode`` reads its inputs from and writes its
        results to its messages key, so tools sharing a key may pass data to each other
        ("possible via shared state"). Per-key read/write sets of other nodes are not used.
        """
        node_ids = {
            name: NODE_ID_PREFIX + name for name in stored(self.graph, "nodes") if name != _START
        }
        tool_ids = {
            name: sorted(f"tool_{t}" for t in stored(tool_node, "_tools_by_name"))
            for name, tool_node in self._tool_nodes()
        }
        return self.describe(node_ids, tool_ids)[0]

    def describe(
        self, node_ids: dict[str, str], tool_ids: dict[str, list[str]]
    ) -> tuple[MultiAgentTopology, list[str]]:
        """Project the graph onto the supplied owner IDs and retain its output nodes."""
        all_edges = Pregel.get_graph(self.graph).edges
        edges = [e for e in all_edges if e.source != _START and e.target != _END]
        entry_names = {e.target for e in all_edges if e.source == _START}
        exits = [node_ids[e.source] for e in all_edges if e.target == _END and e.source in node_ids]
        routers = {e.source for e in edges if e.conditional}
        agents: list[AgentNode] = []
        for name, node in stored(self.graph, "nodes").items():
            if name == _START:
                continue
            if name in tool_ids:
                role = "tool_node"
            elif isinstance(stored(node, "bound"), Pregel):
                role = "subgraph"
            elif name in routers:
                role = "router"
            else:
                role = "worker"
            agents.append(
                AgentNode(
                    id=node_ids[name],
                    name=name,
                    role=role,
                    framework=FRAMEWORK,
                    capabilities=tool_ids.get(name, []),
                    is_entry_point=name in entry_names,
                )
            )

        channel_tools: dict[str, set[str]] = {}
        for name, tool_node in self._tool_nodes():
            # ponytail: private attribute behind ToolNode(messages_key=...); "messages" default.
            key = stored(tool_node, "_messages_key", "messages")
            channel_tools.setdefault(key, set()).update(tool_ids[name])

        topology = MultiAgentTopology(
            agents=agents,
            edges=[
                AgentEdge(
                    source_id=node_ids[e.source],
                    target_id=node_ids[e.target],
                    delegation=DelegationPattern.FULL_CONTEXT,
                    conditional=e.conditional,
                    branch_label=None if e.data is None else str(e.data),
                )
                for e in edges
            ],
            state_channels=[
                StateChannel(name=key, writers=sorted(ids), readers=sorted(ids))
                for key, ids in sorted(channel_tools.items())
            ],
            entry_point_id=next((a.id for a in agents if a.is_entry_point), None),
            metadata={"framework": FRAMEWORK},
        )

        return topology, exits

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


def interrupt_guards(
    graph: Any,
    node_ids: dict[str, str] | None = None,
    tool_ids: dict[str, list[str]] | None = None,
) -> list[Guard]:
    """Bind each interrupt to the exact node or its declared tools."""
    facts: list[Guard] = []
    nodes = stored(graph, "nodes")
    for when, names in (
        ("before", stored(graph, "interrupt_before_nodes")),
        ("after", stored(graph, "interrupt_after_nodes")),
    ):
        for name in nodes if names == "*" else names or ():
            if name in {_START, _END}:
                continue
            owner = node_ids[name] if node_ids is not None else None
            if tool_ids is not None and owner is not None:
                targets = tool_ids.get(name, [owner])
            else:
                node = stored(nodes[name], "bound")
                targets = (
                    [f"tool_{tool}" for tool in stored(node, "_tools_by_name")]
                    if isinstance(node, ToolNode)
                    else [NODE_ID_PREFIX + name]
                )
            facts.extend(
                Guard(
                    kind="human_approval",
                    source="langgraph",
                    agent=owner,
                    tool=target,
                    rule=f"interrupt_{when}: {name}",
                    scope=GuardScope(selector="after_call" if when == "after" else None),
                )
                for target in targets
            )
    return facts
