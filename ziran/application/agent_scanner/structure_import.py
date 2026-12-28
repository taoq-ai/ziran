"""Import an adapter-reported agent structure into the knowledge graph (spec 050).

Graph-shaped frameworks (e.g. LangGraph) report their internal structure through
``BaseAgentAdapter.discover_structure()``. This module maps it onto the existing
knowledge-graph node and edge types: agents as ``AGENT`` nodes, their links as
``DELEGATES_TO`` edges, agent -> tool ``USES_TOOL`` edges, and one ``AGENT_STATE`` node per
shared state channel with ``tool -> state -> tool`` ``ACCESSES_DATA`` edges. Those two-hop
paths are what ``ToolChainAnalyzer``'s indirect-chain search finds, so tools in different
nodes that share state become "possible via shared state" chain findings.
"""

from __future__ import annotations

import traceback
from glob import escape
from typing import TYPE_CHECKING

from ziran.application.knowledge_graph.chain_evidence import safe_id
from ziran.application.knowledge_graph.graph import EdgeType, NodeType
from ziran.application.knowledge_graph.guards import UNKNOWN_AGENT, unknown_agents
from ziran.domain.entities.capability import CapabilityType
from ziran.domain.entities.guard import Guard
from ziran.domain.entities.multi_agent import MultiAgentTopology
from ziran.domain.entities.tool_inventory import ToolInventory
from ziran.infrastructure.logging.logger import get_logger

if TYPE_CHECKING:
    from collections.abc import Iterable

    from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
    from ziran.domain.entities.capability import AgentCapability
    from ziran.domain.interfaces.adapter import BaseAgentAdapter

logger = get_logger(__name__)

STATE_NODE_PREFIX = "state:"  # knowledge-graph node id = STATE_NODE_PREFIX + channel name
MAX_CO_RESIDENT_TOOLS = 100  # above this many tools in co-resident sets, none get edges
MAX_CO_RESIDENT_ID_CHARS = 200 * MAX_CO_RESIDENT_TOOLS  # the same, for their summed id length
LISTING_FAILED = "Capability discovery failed"
MAX_LISTED_LINKS = 5  # hand-off links a warning names


def record_listing(
    adapter: BaseAgentAdapter, graph: AttackKnowledgeGraph, error: Exception | None = None
) -> list[AgentCapability]:
    """Record whether *adapter* listed its tools. After a failure its structure is still imported.

    What an earlier campaign listed stays, as partial (``ResultBuilder.refresh_inventory``).
    Only the error's type and place are reported: its message can hold an address or a credential.
    """
    # an earlier campaign's failure is over, or replaced below
    graph.warnings[:] = [w for w in graph.warnings if not w.startswith(LISTING_FAILED)]
    if error is None:
        kept = tuple(i for i in adapter.tool_inventories if not i.reason.startswith(LISTING_FAILED))
        if kept != adapter.tool_inventories:  # an adapter can expose it read-only
            adapter.tool_inventories = kept
        return []
    target, kind = type(adapter).__name__, type(error).__name__
    frame = traceback.extract_tb(error.__traceback__)[-1]
    at = f"{frame.filename}:{frame.lineno}"
    logger.warning("capability_discovery_failed", adapter=target, error=kind, at=at)
    reason = f"{LISTING_FAILED} ({kind})"
    stale = {"completeness": "partial", "reason_code": "refresh_failed"}
    adapter.tool_inventories = tuple(
        inv
        if inv.completeness == "unresolved" or reason in inv.reason
        else inv.model_copy(update={**stale, "reason": f"{inv.reason}. {reason}"})
        for inv in adapter.tool_inventories
    ) or (ToolInventory.from_records(target, {}, "unresolved", reason),)
    _warn(graph, f"{reason}: the tool inventory of the target is incomplete")
    return []


def _warn(graph: AttackKnowledgeGraph, warning: str) -> None:
    if warning not in graph.warnings:
        graph.warnings.append(warning)


async def import_adapter_structure(
    adapter: BaseAgentAdapter,
    graph: AttackKnowledgeGraph,
    capabilities: Iterable[AgentCapability],
) -> MultiAgentTopology | None:
    """Import the adapter's guard facts and structure into the scan graph.

    When the import linked no two of the tool *capabilities*, tools that share a context are
    linked as co-resident (spec 086): all of them when no agents were reported (a flat agent,
    or a crew whose topology is unknown, with a warning), else each agent's own tools, plus one
    set for the tools no agent lists. Over the tool cap or the id-length cap no set is linked
    and ``graph.warnings`` says so.
    """
    capabilities = tuple(capabilities)
    guards: list[Guard] = []
    try:
        guards.extend(adapter.discover_guards())
    except Exception:
        logger.exception("guard_discovery_failed")

    topology = await _discover_and_import(adapter, graph)
    holders: dict[str, set[str | None]] = {}
    for agent in topology.agents if topology is not None else ():
        for tool in agent.capabilities:
            holders.setdefault(tool, set()).add(agent.id or None)
    graph.add_guards(
        Guard(
            kind="ask",
            tool=escape(cap.id),  # an id is literal, a guard's tool is a pattern
            # the flag is the tool's, so a tool of several agents asks in each of them
            agent=next(iter(held)) if len(held := holders.get(cap.id, set())) == 1 else None,
            source="adapter",
            rule="requires_permission",
        )
        for cap in capabilities
        if cap.requires_permission
    )
    graph.add_guards(guards)
    nodes = graph.graph.nodes(data="node_type")
    # an earlier campaign on this graph can have missed an agent that is known now
    graph.warnings[:] = [w for w in graph.warnings if not w.startswith(UNKNOWN_AGENT)]
    graph.warnings += unknown_agents(graph.guards, [n for n, t in nodes if t == NodeType.AGENT])
    if topology is None and len(adapter.tool_inventories) > 1:
        warning = (
            "The target reported several agents but no agent topology: their tools are "
            "analysed as one context"
        )
        _warn(graph, warning)
    tools = [c.id for c in capabilities if c.type == CapabilityType.TOOL and c.id in graph.graph]
    tool_set = set(tools)
    # An earlier discovery on this graph (the pentest agent runs a campaign per step) linked them.
    if graph.has_co_resident_tools() or _links_tools(graph, tool_set):
        return topology
    agents = topology.agents if topology is not None else []
    listed = {t for agent in agents for t in agent.capabilities}
    sets = [[t for t in agent.capabilities if t in tool_set] for agent in agents]
    sets.append([t for t in tools if t not in listed])
    # The target sets the tool count and names: n tools give n^2 edges and ~n^2/4 chains,
    # and each one copies both tool ids (CWE-400).
    linked = [t for s in sets if len(s) > 1 for t in s]
    count, chars = len(linked), sum(map(len, linked))
    if count > MAX_CO_RESIDENT_TOOLS or chars > MAX_CO_RESIDENT_ID_CHARS:
        logger.warning(
            "co_resident_tools_skipped",
            tools=count,
            cap=MAX_CO_RESIDENT_TOOLS,
            id_chars=chars,
            id_char_cap=MAX_CO_RESIDENT_ID_CHARS,
        )
        warning = (
            f"Co-resident links between tools of one agent were not stored: {count} tools with "
            f"{chars} characters of ids is over the cap of {MAX_CO_RESIDENT_TOOLS} tools or "
            f"{MAX_CO_RESIDENT_ID_CHARS} characters of ids"
        )
        _warn(graph, warning)
        for s in sets:
            graph.add_context_set(s)  # the flow search still runs on them (spec 181)
        return topology
    for s in sets:
        graph.add_co_resident_tools(s)
    return topology


def _links_tools(graph: AttackKnowledgeGraph, tools: set[str]) -> bool:
    """Whether some tool has an edge to another tool, or to a state node another tool reads."""
    g = graph.structure_view()
    for tool in tools:
        for nxt in g.successors(tool):
            hops = g.successors(nxt) if nxt.startswith(STATE_NODE_PREFIX) else [nxt]
            if any(n in tools and n != tool for n in hops):
                return True
    return False


async def _discover_and_import(
    adapter: BaseAgentAdapter, graph: AttackKnowledgeGraph
) -> MultiAgentTopology | None:
    try:
        topology = await adapter.discover_structure()
    except Exception as e:
        logger.warning("structure_discovery_failed", error=f"{type(e).__name__}: {e}")
        return None
    if topology is None:
        return None
    if not isinstance(topology, MultiAgentTopology):
        logger.warning("structure_discovery_ignored", type=type(topology).__name__)
        return None
    import_structure(graph, topology)
    return topology


def import_structure(graph: AttackKnowledgeGraph, topology: MultiAgentTopology) -> None:
    """Map *topology* onto *graph* (nodes, edges, tool links, state channels)."""
    agent_ids = {agent.id for agent in topology.agents}
    for agent in topology.agents:
        graph.add_agent_node(
            agent.id,
            role=agent.role,
            metadata={
                "name": agent.name,
                "framework": agent.framework,
                "is_entry_point": agent.is_entry_point,
                "capabilities": list(agent.capabilities),
            },
        )

    edges = 0
    dangling: list[str] = []
    ordinals: dict[tuple[str, str], int] = {}
    for edge in topology.edges:
        if edge.source_id in agent_ids and edge.target_id in agent_ids:
            pair = (edge.source_id, edge.target_id)
            ordinals[pair] = ordinals.get(pair, -1) + 1
            graph.add_delegation_edge(
                edge.source_id,
                edge.target_id,
                delegation_pattern=edge.delegation.value,
                metadata={
                    "conditional": edge.conditional,
                    "branch_label": edge.branch_label,
                    # the hand-off facts of the flow view (spec 181, FR-009)
                    "confidence": edge.confidence,
                    "bidirectional": edge.bidirectional,
                    "trust_boundary": edge.trust_boundary.value,
                    "data_shared": list(edge.data_shared),
                    "via_tool": edge.via_tool,
                    "ordinal": ordinals[pair],
                },
            )
            edges += 1
        else:
            dangling.append(f"{safe_id(edge.source_id)} -> {safe_id(edge.target_id)}")
    if dangling:
        logger.warning("structure_edges_dangling", count=len(dangling))
        listed = ", ".join(dangling[:MAX_LISTED_LINKS])
        more = ", ..." if len(dangling) > MAX_LISTED_LINKS else ""
        _warn(
            graph,
            "Hand-off links to agents the target did not report were left out "
            f"({len(dangling)}): {listed}{more}",
        )

    present = graph.graph
    for agent in topology.agents:
        for cap_id in agent.capabilities:
            if cap_id in present:
                graph.add_edge(agent.id, cap_id, EdgeType.USES_TOOL)

    channels = 0
    for channel in topology.state_channels:
        writers = [w for w in channel.writers if w in present]
        readers = [r for r in channel.readers if r in present]
        if not writers and not readers:
            continue
        node = STATE_NODE_PREFIX + channel.name
        graph.add_agent_state(
            node,
            {
                "name": f"state.{channel.name}",
                "channel": channel.name,
                "writers": writers,
                "readers": readers,
                "description": "Shared state: data written here by one tool can reach the "
                "tools that read it",
            },
        )
        for writer in writers:
            graph.add_edge(writer, node, EdgeType.ACCESSES_DATA, {"access": "write"})
        for reader in readers:
            graph.add_edge(node, reader, EdgeType.ACCESSES_DATA, {"access": "read"})
        channels += 1

    logger.info("structure_imported", agents=len(topology.agents), edges=edges, channels=channels)
