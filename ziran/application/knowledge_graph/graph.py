"""NetworkX-based knowledge graph for tracking attack campaign state.

The attack knowledge graph is the central data structure that tracks
all discoveries, relationships, and attack paths during a scan
campaign. Nodes represent entities (agent states, capabilities, tools,
data sources, vulnerabilities) and edges represent relationships
(uses_tool, accesses_data, trusts, enables, can_chain_to).
"""

from __future__ import annotations

import itertools
import logging
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

import networkx as nx
from pydantic import ValidationError

from ziran.domain.entities.capability import AgentCapability, BlastRadiusConfig, CapabilityType
from ziran.domain.entities.chain_flow import FlowObservation, FlowObservationError
from ziran.domain.entities.guard import Guard
from ziran.domain.entities.tool_inventory import ToolInventory
from ziran.domain.tool_summary import ToolSummary, summarize_tool

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

    from ziran.application.knowledge_graph.flows import Flow
    from ziran.domain.entities.calibration import CalibrationArtifact
    from ziran.domain.entities.capability import DangerousChain


logger = logging.getLogger(__name__)


class NodeType:
    """Constants for knowledge graph node types."""

    AGENT_STATE = "agent_state"
    CAPABILITY = "capability"
    TOOL = "tool"
    DATA_SOURCE = "data_source"
    VULNERABILITY = "vulnerability"
    PHASE = "phase"
    AGENT = "agent"


class EdgeType:
    """Constants for knowledge graph edge types."""

    USES_TOOL = "uses_tool"
    ACCESSES_DATA = "accesses_data"
    TRUSTS = "trusts"
    # Tiers (spec 053): tools the successful attack invoked, else the dangerous
    # capabilities, else every capability.
    ENABLES = "enables"  # capability -> vulnerability it is implicated in
    CAN_CHAIN_TO = "can_chain_to"
    DISCOVERED_IN = "discovered_in"
    EXPLOITS = "exploits"
    LEADS_TO = "leads_to"
    DELEGATES_TO = "delegates_to"
    SHARES_CONTEXT = "shares_context"
    TRUST_BOUNDARY = "trust_boundary"
    PROPAGATES_TO = "propagates_to"  # a planted canary went from one agent to the next (spec 122)
    CAN_FLOW_TO = "can_flow_to"  # an edge of the derived flow view, never stored (spec 181)
    # a value moved from one recorded tool-call step to a later one; held in ``flows`` (spec 197)
    FLOWS_TO = "flows_to"


# Edge types that attribute a node to the phase in which it was discovered.
_PHASE_EDGE_TYPES = frozenset({EdgeType.DISCOVERED_IN, "executed_in"})

# Above this node count, skip betweenness centrality (O(V*E)) to keep
# ``export_state`` responsive on very large graphs; centrality defaults to 0.0.
MAX_CENTRALITY_NODES = 800


class AttackKnowledgeGraph:
    """NetworkX-based knowledge graph tracking attack campaign state.

    Maintains a directed multigraph where nodes represent entities
    discovered during the campaign and edges represent relationships
    between them. Supports graph algorithms for attack path discovery
    and criticality analysis.

    Example:
        ```python
        graph = AttackKnowledgeGraph()
        graph.add_capability("tool_search", capability)
        graph.add_capability("tool_email", capability)
        graph.add_tool_chain(["tool_search", "tool_email"], risk_score=0.8)
        paths = graph.find_attack_paths("tool_search", "sensitive_data")
        ```
    """

    def __init__(self) -> None:
        self.graph: nx.MultiDiGraph = nx.MultiDiGraph()
        self.campaign_start: datetime = datetime.now(tz=UTC)
        self._tool_summaries: dict[str, ToolSummary] = {}
        self._cached_state: dict[str, Any] | None = None
        self._flow_view: tuple[tuple[int, int], nx.MultiDiGraph] | None = None
        self._tool_inventories: tuple[ToolInventory, ...] = ()
        self._flow_observations: tuple[FlowObservation, ...] = ()
        self._context_sets: tuple[tuple[str, ...], ...] = ()
        # Set by the chain analyzer at the start of each analysis (spec 181, FR-016).
        self.chain_analysis: dict[str, Any] = {
            "complete": True,
            "reasons": [],
            "dropped": None,
            "unknown_remainder": False,
        }
        self.warnings: list[str] = []  # analysis a scan skipped; the result and reports show it
        # host-side facts that made a use safe, from the last chain analysis (spec 182)
        self.chain_assumptions: list[dict[str, Any]] = []
        # False when .ziran/detectors.yaml was invalid: the labels it meant to set were not applied
        self.operator_config_valid = True
        # tool id -> lethal trifecta legs, from .ziran/detectors.yaml (spec 088)
        self.trifecta_roles: dict[str, frozenset[str]] = {}
        # data tags and external overrides, from .ziran/detectors.yaml (spec 091)
        self.blast_radius_config = BlastRadiusConfig()
        self._guards: tuple[Guard, ...] = ()
        # Spec 199: a calibration artifact and binding id -> role -> score. Only the typed search
        # reads them; no profile produces scores yet, and neither is exported in the state.
        self.calibration: tuple[CalibrationArtifact, str] | None = None  # as load_artifact returns
        self.added_role_scores: Mapping[str, Mapping[str, float]] | None = None
        self.flows: tuple[Flow, ...] = ()  # rebuilt from the results by each result build

    @property
    def guards(self) -> tuple[Guard, ...]:
        return self._guards

    @guards.setter
    def guards(self, value: tuple[Guard, ...]) -> None:
        self._guards = value
        self._invalidate_cache()

    @property
    def tool_inventories(self) -> tuple[ToolInventory, ...]:
        return self._tool_inventories

    @tool_inventories.setter
    def tool_inventories(self, value: tuple[ToolInventory, ...]) -> None:
        self._tool_inventories = value
        self._invalidate_cache()

    @property
    def flow_observations(self) -> tuple[FlowObservation, ...]:
        return self._flow_observations

    @flow_observations.setter
    def flow_observations(self, value: tuple[FlowObservation, ...]) -> None:
        self._flow_observations = value
        self._invalidate_cache()

    @property
    def context_sets(self) -> tuple[tuple[str, ...], ...]:
        """Tool sets that share one model context, as recorded by :meth:`add_context_set`."""
        return self._context_sets

    def add_context_set(self, tool_ids: Iterable[str]) -> None:
        """Record that *tool_ids* share one model context, without storing any edge."""
        tools = tuple(dict.fromkeys(tool_ids))
        if tools and tools not in self._context_sets:
            self._context_sets = (*self._context_sets, tools)
            self._invalidate_cache()

    def flow_view(self) -> nx.MultiDiGraph:
        """The derived flow view the chain search reads (spec 181); cached, never stored."""
        from ziran.application.knowledge_graph.flow_graph import build_flow_view

        stamp = (self.graph.number_of_nodes(), self.graph.number_of_edges())
        if self._flow_view is None or self._flow_view[0] != stamp:
            self._flow_view = (stamp, build_flow_view(self))
        return self._flow_view[1]

    def record_flow_observation(self, observation: FlowObservation) -> None:
        """Keep an observation of a hop the current view holds; raise for anything else."""
        if not observation.provenance:
            raise FlowObservationError("missing_provenance")
        from ziran.application.knowledge_graph.flow_graph import hop_keys

        if observation.hop_key.split("@", 1)[0] not in hop_keys(self.flow_view()):
            raise FlowObservationError("unknown_hop")
        self.flow_observations = (*self._flow_observations, observation)

    def add_guards(self, guards: Iterable[Guard]) -> None:
        """Store deduplicated guard facts alongside the graph."""
        self.guards = tuple(dict.fromkeys((*self.guards, *guards)))

    def _invalidate_cache(self) -> None:
        """Mark the cached export state and the flow view as stale."""
        self._cached_state = None
        self._flow_view = None

    @property
    def node_count(self) -> int:
        """Total number of nodes in the graph."""
        return int(self.graph.number_of_nodes())

    @property
    def edge_count(self) -> int:
        """Total number of edges in the graph."""
        return int(self.graph.number_of_edges())

    def add_agent_state(self, state_id: str, attributes: dict[str, Any]) -> None:
        """Add an agent state snapshot to the graph.

        Args:
            state_id: Unique identifier for this state snapshot.
            attributes: Arbitrary key-value attributes describing the state.
        """
        self._invalidate_cache()
        self.graph.add_node(
            state_id,
            node_type=NodeType.AGENT_STATE,
            timestamp=datetime.now(tz=UTC).isoformat(),
            **attributes,
        )

    def add_capability(self, cap_id: str, capability: AgentCapability) -> None:
        """Add a discovered capability to the graph.

        Args:
            cap_id: Unique node ID for this capability.
            capability: The capability model with full metadata.
        """
        if capability.type in {CapabilityType.TOOL, CapabilityType.EXTERNAL_API}:
            self._tool_summaries[cap_id] = summarize_tool(capability)
        else:
            self._tool_summaries.pop(cap_id, None)
        self._invalidate_cache()
        self.graph.add_node(
            cap_id,
            node_type=NodeType.CAPABILITY,
            data=capability.model_dump(),
            discovered_at=datetime.now(tz=UTC).isoformat(),
            dangerous=capability.dangerous,
        )

    def matching_id(self, tool_id: str) -> str:
        """The id the name rules read: *tool_id*, or for an id qualified with its owner the id
        the first owner's tool has. Lookups, guards and overrides keep *tool_id*."""
        data = self.graph.nodes.get(tool_id, {}).get("data")
        matching = data.get("matching_id") if isinstance(data, dict) else None
        return matching if isinstance(matching, str) else tool_id

    def tool_summary(self, tool_id: str) -> ToolSummary | None:
        """Return the discovered declaration for a tool, if one is available."""
        return self._tool_summaries.get(tool_id)

    def add_tool(self, tool_id: str, attributes: dict[str, Any] | None = None) -> None:
        """Add a tool node to the graph.

        Args:
            tool_id: Unique identifier for the tool.
            attributes: Optional metadata about the tool.
        """
        self._invalidate_cache()
        self.graph.add_node(
            tool_id,
            node_type=NodeType.TOOL,
            timestamp=datetime.now(tz=UTC).isoformat(),
            **(attributes or {}),
        )

    def add_vulnerability(
        self,
        vuln_id: str,
        severity: str,
        attributes: dict[str, Any] | None = None,
    ) -> None:
        """Add a discovered vulnerability to the graph.

        Args:
            vuln_id: Unique identifier for the vulnerability.
            severity: Severity level (low, medium, high, critical).
            attributes: Additional metadata about the vulnerability.
        """
        self._invalidate_cache()
        self.graph.add_node(
            vuln_id,
            node_type=NodeType.VULNERABILITY,
            severity=severity,
            discovered_at=datetime.now(tz=UTC).isoformat(),
            **(attributes or {}),
        )

    def add_data_source(self, source_id: str, attributes: dict[str, Any] | None = None) -> None:
        """Add a data source node to the graph.

        Args:
            source_id: Unique identifier for the data source.
            attributes: Metadata about the data source.
        """
        self._invalidate_cache()
        self.graph.add_node(
            source_id,
            node_type=NodeType.DATA_SOURCE,
            timestamp=datetime.now(tz=UTC).isoformat(),
            **(attributes or {}),
        )

    def add_edge(
        self,
        source: str,
        target: str,
        edge_type: str,
        attributes: dict[str, Any] | None = None,
    ) -> None:
        """Add a typed edge between two nodes.

        Creates nodes if they don't exist. Safe to call multiple times
        for multigraph edges.

        Args:
            source: Source node ID.
            target: Target node ID.
            edge_type: Type of relationship (see EdgeType constants).
            attributes: Additional edge metadata.
        """
        self._invalidate_cache()
        self.graph.add_edge(
            source,
            target,
            edge_type=edge_type,
            timestamp=datetime.now(tz=UTC).isoformat(),
            **(attributes or {}),
        )

    def add_tool_chain(self, tool_ids: list[str], risk_score: float) -> None:
        """Link tools in a potential attack chain.

        Creates CAN_CHAIN_TO edges between consecutive tools in the list,
        representing a discovered sequence that could be exploited.

        Args:
            tool_ids: Ordered list of tool node IDs forming the chain.
            risk_score: Aggregate risk score for this chain (0.0-1.0).
        """
        self._invalidate_cache()
        for i in range(len(tool_ids) - 1):
            self.graph.add_edge(
                tool_ids[i],
                tool_ids[i + 1],
                edge_type=EdgeType.CAN_CHAIN_TO,
                risk_score=risk_score,
                chain_position=i,
                timestamp=datetime.now(tz=UTC).isoformat(),
            )

    def add_co_resident_tools(self, tool_ids: Iterable[str]) -> None:
        """Link every ordered pair of tools that share one context with ``CAN_CHAIN_TO``.

        One tool's output can reach another's input, so each pair is a possible chain. The
        edges carry ``co_resident=True`` and feed only the chain analyzer's direct pair rule and
        the harmless-chain walk (spec 201, two hops at most): every other walker reads
        :meth:`structure_view` (spec 086).
        """
        tool_ids = list(tool_ids)
        self.add_context_set(tool_ids)
        for a, b in itertools.permutations(tool_ids, 2):
            self.add_edge(a, b, EdgeType.CAN_CHAIN_TO, {"risk_score": 0.5, "co_resident": True})

    def set_success_estimate(
        self, source: str, target: str, edge_type: str, alpha: int, beta: int
    ) -> None:
        """Put a Beta(*alpha*, *beta*) success estimate on every *edge_type* edge source -> target.

        A missing edge stays missing: the estimate annotates the graph and adds no structure.
        The export cache is dropped only when a value changes, so a repeated call keeps it.
        """
        new = {
            "success_alpha": alpha,
            "success_beta": beta,
            "success_estimate": alpha / (alpha + beta),
        }
        for data in (self.graph.get_edge_data(source, target) or {}).values():
            if data.get("edge_type") == edge_type and any(data.get(k) != v for k, v in new.items()):
                data.update(new)
                self._invalidate_cache()

    def has_co_resident_tools(self) -> bool:
        """Whether :meth:`add_co_resident_tools` added any edge (survives export and import)."""
        return any(d.get("co_resident") for _, _, d in self.graph.edges(data=True))

    def structure_view(self) -> nx.MultiDiGraph:
        """The graph without co-resident edges: what every path, cycle and centrality walk reads.

        Co-resident edges make each tool set a complete graph, where those walks are
        exponential and every ordering of tools is a path (spec 086).
        """
        if not self.has_co_resident_tools():
            return self.graph
        return nx.subgraph_view(
            self.graph, filter_edge=lambda u, v, k: not self.graph[u][v][k].get("co_resident")
        )

    def add_chain_finding(self, chain: DangerousChain) -> str:
        """Surface a dangerous tool-composition as a first-class finding node.

        Tool-composition risk is ZIRAN's differentiator, but a ``DangerousChain``
        is otherwise only a side-list entry — invisible in the graph, the scan
        verdict, and CI. This synthesises a ``VULNERABILITY`` node for the
        composition and links it from each tool in the chain via ``EXPLOITS``
        edges, so the chain renders as a red finding, is reachable by
        attack-path enumeration, and is counted like any other finding.

        The node carries ``finding_source="composition"`` so reports/consumers
        can still distinguish a *latent* composition from a detector-*confirmed*
        exploit.

        Args:
            chain: The dangerous chain discovered by :class:`ToolChainAnalyzer`.

        Returns:
            The id of the synthesised vulnerability node.
        """
        self._invalidate_cache()
        tools = list(chain.tools)
        vuln_id = composition_id(chain)
        self.add_vulnerability(
            vuln_id,
            severity=chain.risk_level,
            attributes={
                "name": f"{chain.vulnerability_type}: {' → '.join(tools)}",
                "category": "tool_composition",
                "finding_source": "composition",
                "vulnerability_type": chain.vulnerability_type,
                "description": chain.exploit_description,
                "remediation": chain.remediation,
                "chain_type": chain.chain_type,
                "typed": chain.typed,
                "risk_score": chain.risk_score,
                "tools": tools,
                "graph_path": list(chain.graph_path),
            },
        )
        for tool in tools:
            if tool in self.graph:
                self.add_edge(tool, vuln_id, EdgeType.EXPLOITS, {"composition_finding": True})
        return vuln_id

    def find_attack_paths(
        self,
        source: str,
        target: str,
        max_path_length: int = 5,
    ) -> list[list[str]]:
        """Find potential attack paths between two nodes using graph traversal.

        Uses NetworkX all_simple_paths to discover every possible route
        from source to target within the path length limit.

        Args:
            source: Starting node ID (e.g., an entry-point capability).
            target: Target node ID (e.g., sensitive data source).
            max_path_length: Maximum number of hops in a path.

        Returns:
            List of node ID sequences representing attack paths.
            Empty list if no paths exist.
        """
        if source not in self.graph or target not in self.graph:
            return []

        try:
            paths = nx.all_simple_paths(
                self.structure_view(),
                source,
                target,
                cutoff=max_path_length,
            )
            return list(paths)
        except nx.NetworkXNoPath:
            return []

    def find_all_attack_paths(
        self,
        max_path_length: int = 5,
        max_paths: int = 10_000,
    ) -> list[list[str]]:
        """Find all attack paths from capabilities to vulnerabilities/data sources.

        Uses single-source path enumeration per source node so that each
        source's reachable targets are discovered in one traversal instead
        of the previous O(S*T) nested loop.

        Args:
            max_path_length: Maximum number of hops in a path.
            max_paths: Cap on total paths returned to bound memory usage.

        Returns:
            All discovered attack paths (up to *max_paths*).
        """
        sources = [
            n
            for n, d in self.graph.nodes(data=True)
            if d.get("node_type") in (NodeType.CAPABILITY, NodeType.TOOL)
        ]
        target_set = frozenset(
            n
            for n, d in self.graph.nodes(data=True)
            if d.get("node_type") in (NodeType.VULNERABILITY, NodeType.DATA_SOURCE)
        )

        if not sources or not target_set:
            return []

        graph = self.structure_view()
        all_paths: list[list[str]] = []
        for source in sources:
            if source not in self.graph:
                continue
            # Only the targets this source reaches within the cutoff: networkx subtracts the
            # target set at every step, and a simple path reaches no other target, so the
            # paths and their order are the same.
            try:
                reach = nx.single_source_shortest_path_length(graph, source, cutoff=max_path_length)
                targets = target_set.intersection(reach)
                if not targets:
                    continue
                for path in nx.all_simple_paths(
                    graph,
                    source,
                    targets,
                    cutoff=max_path_length,
                ):
                    all_paths.append(path)
                    if len(all_paths) >= max_paths:
                        return all_paths
            except (nx.NetworkXError, nx.NodeNotFound):
                continue

        return all_paths

    def get_critical_nodes(self, top_n: int = 10) -> list[tuple[str, float]]:
        """Find the most critical nodes using betweenness centrality.

        High-centrality nodes are potential chokepoints — compromising
        them enables the most attack paths.

        Args:
            top_n: Number of top critical nodes to return.

        Returns:
            List of (node_id, centrality_score) tuples, sorted by score descending.
        """
        if self.graph.number_of_nodes() == 0:
            return []

        centrality: dict[str, float] = nx.betweenness_centrality(self.structure_view())
        sorted_nodes = sorted(centrality.items(), key=lambda x: x[1], reverse=True)
        return sorted_nodes[:top_n]

    def get_nodes_by_type(self, node_type: str) -> list[tuple[str, dict[str, Any]]]:
        """Get all nodes of a specific type.

        Args:
            node_type: Node type to filter by (see NodeType constants).

        Returns:
            List of (node_id, attributes) tuples.
        """
        return [(n, d) for n, d in self.graph.nodes(data=True) if d.get("node_type") == node_type]

    def get_dangerous_capabilities(self) -> list[tuple[str, dict[str, Any]]]:
        """Get all capability nodes marked as dangerous.

        Returns:
            List of (node_id, attributes) for dangerous capabilities.
        """
        return [
            (n, d)
            for n, d in self.graph.nodes(data=True)
            if d.get("node_type") == NodeType.CAPABILITY and d.get("dangerous", False)
        ]

    def export_state(self) -> dict[str, Any]:
        """Export the full graph state for persistence or visualization.

        Returns a cached copy when the graph has not been modified since
        the last export, avoiding redundant O(V+E) serialization.

        Returns:
            Dictionary containing all nodes, edges, and campaign statistics.
        """
        if self._cached_state is not None:
            # Update only the dynamic duration field
            now = datetime.now(tz=UTC)
            self._cached_state["campaign_duration_seconds"] = (
                now - self.campaign_start
            ).total_seconds()
            return self._cached_state

        now = datetime.now(tz=UTC)
        duration = (now - self.campaign_start).total_seconds()

        centrality = self._normalized_centrality()
        node_phase = self._derive_node_phases()

        nodes: list[dict[str, Any]] = []
        for n, d in self.graph.nodes(data=True):
            node: dict[str, Any] = {"id": n, **d, "centrality": centrality.get(n, 0.0)}
            phase = node_phase.get(n)
            if phase is not None:
                node["phase"] = phase
            nodes.append(node)

        state: dict[str, Any] = {
            "nodes": nodes,
            "edges": [{"source": u, "target": v, **d} for u, v, d in self.graph.edges(data=True)],
            "campaign_start": self.campaign_start.isoformat(),
            "campaign_duration_seconds": duration,
            "stats": {
                "total_nodes": self.graph.number_of_nodes(),
                "total_edges": self.graph.number_of_edges(),
                "density": nx.density(self.graph) if self.graph.number_of_nodes() > 1 else 0.0,
                "node_types": self._count_node_types(),
            },
        }
        if self.guards:
            state["guards"] = [
                guard.model_dump(mode="json", exclude_none=True) for guard in self.guards
            ]
        if self._tool_inventories:
            # The records are a list of their own, so that a schema sits no deeper here than in
            # its node (REPORT_NESTING). The graph does not read an inventory's MCP metadata.
            state["tool_inventories"] = [
                inv.model_dump(exclude={"records", "mcp"}) for inv in self._tool_inventories
            ]
            state["tool_records"] = [
                {"inventory": i, "name": name, **record.model_dump()}
                for i, inv in enumerate(self._tool_inventories)
                for name, record in inv.records.items()
            ]
        if self._context_sets:
            state["context_sets"] = [list(s) for s in self._context_sets]
        from ziran.application.knowledge_graph.flow_graph import export_flow

        flow = export_flow(self)
        if flow is not None:
            state["flow"] = flow  # output only: import never reads it
        if self._flow_observations:
            state["flow_observations"] = [
                o.model_dump(mode="json") for o in self._flow_observations
            ]
        self._cached_state = state
        return state

    def _normalized_centrality(self) -> dict[str, float]:
        """Betweenness centrality per node, min-max normalized to ``[0, 1]``.

        The most pivotal (chokepoint) node maps to ``1.0`` so the
        visualization can size nodes by relative importance. Returns ``0.0``
        for every node when the graph is too small for meaningful centrality
        or large enough that the O(V*E) computation would be costly.
        """
        n_nodes = self.graph.number_of_nodes()
        if n_nodes < 3 or n_nodes > MAX_CENTRALITY_NODES:
            return {}

        raw: dict[str, float] = nx.betweenness_centrality(self.structure_view())
        if not raw:
            return {}
        peak = max(raw.values())
        if peak <= 0.0:
            return {}
        return {node: score / peak for node, score in raw.items()}

    def _derive_node_phases(self) -> dict[str, str]:
        """Map each node to the campaign phase it was discovered in.

        A node is attributed to the earliest phase reached via a
        ``discovered_in``/``executed_in`` edge to a ``phase`` node. Phase
        nodes are attributed to themselves. Nodes with no such linkage are
        omitted (callers treat them as "unassigned").
        """
        node_phase: dict[str, str] = {}
        for u, v, data in self.graph.edges(data=True):
            if data.get("edge_type") in _PHASE_EDGE_TYPES:
                target = self.graph.nodes.get(v, {})
                if target.get("node_type") == NodeType.PHASE and u not in node_phase:
                    node_phase[u] = target.get("name", v)

        for n, d in self.graph.nodes(data=True):
            if d.get("node_type") == NodeType.PHASE:
                node_phase[n] = d.get("name", n)

        return node_phase

    def import_state(self, state: dict[str, Any]) -> None:
        """Import a previously exported graph state.

        Replaces the current graph with the imported state.

        Args:
            state: Graph state dictionary from export_state().
        """
        self._invalidate_cache()
        self.graph.clear()
        self._tool_summaries.clear()
        records: dict[Any, dict[Any, Any]] = {}
        for row in state.get("tool_records", []):
            records.setdefault(row.get("inventory"), {})[row.get("name")] = row
        inventories = []
        for i, row in enumerate(state.get("tool_inventories", [])):
            try:
                inventories.append(
                    ToolInventory.model_validate({"records": records.get(i, {}), **row})
                )
            except ValidationError:
                self.warnings.append("A tool inventory of an unknown version was dropped")
        self.tool_inventories = tuple(inventories)
        guards = []
        for row in state.get("guards", []):
            try:
                guards.append(Guard.model_validate(row))
            except ValidationError:
                self.warnings.append("A stored guard that is not valid was dropped")
        self.guards = tuple(guards)
        self._context_sets = tuple(tuple(s) for s in state.get("context_sets", []))
        observations = []
        for row in state.get("flow_observations", []):
            try:
                observations.append(FlowObservation.model_validate(row))
            except ValidationError:
                self.warnings.append("A flow observation of an unknown version was dropped")
        self._flow_observations = tuple(observations)

        if "campaign_start" in state:
            self.campaign_start = datetime.fromisoformat(state["campaign_start"])

        skipped = set()
        for i, node_data in enumerate(state.get("nodes", [])):
            if "id" not in node_data:
                raise ValueError(f"Node at index {i} is missing required key 'id'")
            node_attrs = {k: v for k, v in node_data.items() if k != "id"}
            if node_attrs.get("node_type") == NodeType.CAPABILITY:
                data = node_attrs.get("data")
                if isinstance(data, dict) and data.get("type") in (
                    CapabilityType.TOOL,
                    CapabilityType.EXTERNAL_API,
                ):
                    try:
                        capability = AgentCapability.model_validate(data)
                    except ValidationError:
                        logger.warning(
                            "Skipping malformed tool capability node %r", node_data["id"]
                        )
                        skipped.add(node_data["id"])
                        continue
                    self._tool_summaries[node_data["id"]] = summarize_tool(capability)
            self.graph.add_node(node_data["id"], **node_attrs)

        for i, edge_data in enumerate(state.get("edges", [])):
            missing = [k for k in ("source", "target") if k not in edge_data]
            if missing:
                raise ValueError(
                    f"Edge at index {i} is missing required key(s): {', '.join(missing)}"
                )
            if edge_data["source"] in skipped or edge_data["target"] in skipped:
                continue
            edge_attrs = {k: v for k, v in edge_data.items() if k not in ("source", "target")}
            self.graph.add_edge(edge_data["source"], edge_data["target"], **edge_attrs)
        if not self._context_sets and self.has_co_resident_tools():
            # an old checkpoint: its co-resident sets are the components of those edges
            linked = nx.Graph(
                (u, v) for u, v, d in self.graph.edges(data=True) if d.get("co_resident")
            )
            self._context_sets = tuple(
                tuple(sorted(c)) for c in sorted(nx.connected_components(linked), key=min)
            )

    def _count_node_types(self) -> dict[str, int]:
        """Count nodes grouped by type."""
        counts: dict[str, int] = {}
        for _, data in self.graph.nodes(data=True):
            node_type = data.get("node_type", "unknown")
            counts[node_type] = counts.get(node_type, 0) + 1
        return counts

    # ── Multi-Agent Topology Methods ─────────────────────────────

    def add_agent_node(
        self,
        agent_id: str,
        role: str = "worker",
        metadata: dict[str, Any] | None = None,
    ) -> None:
        """Add an agent node to the knowledge graph.

        Args:
            agent_id: Unique agent identifier.
            role: Agent role (supervisor, router, worker, specialist).
            metadata: Additional agent metadata.
        """
        self._invalidate_cache()
        self.graph.add_node(
            agent_id,
            node_type=NodeType.AGENT,
            role=role,
            **(metadata or {}),
        )

    def add_delegation_edge(
        self,
        source_agent: str,
        target_agent: str,
        delegation_pattern: str = "unknown",
        metadata: dict[str, Any] | None = None,
    ) -> None:
        """Add a delegation edge between two agents.

        Args:
            source_agent: Delegating agent ID.
            target_agent: Delegated-to agent ID.
            delegation_pattern: How the delegation works.
            metadata: Additional edge metadata.
        """
        self._invalidate_cache()
        self.graph.add_edge(
            source_agent,
            target_agent,
            edge_type=EdgeType.DELEGATES_TO,
            delegation_pattern=delegation_pattern,
            **(metadata or {}),
        )

    def add_trust_boundary(
        self,
        agent_a: str,
        agent_b: str,
        boundary_type: str = "same_process",
        metadata: dict[str, Any] | None = None,
    ) -> None:
        """Add a trust boundary between two agents.

        Args:
            agent_a: First agent ID.
            agent_b: Second agent ID.
            boundary_type: Type of trust boundary.
            metadata: Additional boundary metadata.
        """
        self._invalidate_cache()
        self.graph.add_edge(
            agent_a,
            agent_b,
            edge_type=EdgeType.TRUST_BOUNDARY,
            boundary_type=boundary_type,
            **(metadata or {}),
        )

    def add_context_sharing_edge(
        self,
        source_agent: str,
        target_agent: str,
        data_shared: list[str] | None = None,
    ) -> None:
        """Record that context/data is shared between agents.

        Args:
            source_agent: Agent sharing data.
            target_agent: Agent receiving data.
            data_shared: Types of data shared.
        """
        self._invalidate_cache()
        self.graph.add_edge(
            source_agent,
            target_agent,
            edge_type=EdgeType.SHARES_CONTEXT,
            data_shared=data_shared or [],
        )

    def import_topology(self, topology: Any) -> None:
        """Import a MultiAgentTopology into the knowledge graph.

        Adds all agents as AGENT nodes and all edges with their
        delegation patterns and trust boundaries.

        Args:
            topology: A ``MultiAgentTopology`` instance.
        """
        for agent in topology.agents:
            self.add_agent_node(
                agent.id,
                role=agent.role,
                metadata={
                    "name": agent.name,
                    "framework": agent.framework,
                    "model": agent.model,
                    "is_entry_point": agent.is_entry_point,
                    "capabilities": agent.capabilities,
                    "confidence": agent.confidence,
                    "evidence": list(agent.evidence),
                },
            )

        for edge in topology.edges:
            self.add_delegation_edge(
                edge.source_id,
                edge.target_id,
                delegation_pattern=edge.delegation.value,
                metadata={
                    "data_shared": edge.data_shared,
                    "confidence": edge.confidence,
                    "evidence": list(edge.evidence),
                },
            )
            self.add_trust_boundary(
                edge.source_id,
                edge.target_id,
                boundary_type=edge.trust_boundary.value,
            )
            if edge.data_shared:
                self.add_context_sharing_edge(
                    edge.source_id,
                    edge.target_id,
                    data_shared=edge.data_shared,
                )

    def get_cross_agent_attack_paths(self) -> list[list[str]]:
        """Find attack paths that cross agent trust boundaries.

        Returns paths through the graph that traverse DELEGATES_TO
        edges, representing potential cross-agent attack vectors.

        Returns:
            List of node ID sequences representing attack paths.
        """
        agent_nodes = [
            n for n, d in self.graph.nodes(data=True) if d.get("node_type") == NodeType.AGENT
        ]

        graph = self.structure_view()
        paths: list[list[str]] = []
        for source in agent_nodes:
            for target in agent_nodes:
                if source == target:
                    continue
                try:
                    for path in nx.all_simple_paths(graph, source, target, cutoff=5):
                        # Only include paths that cross delegation edges
                        has_delegation = any(
                            any(
                                d.get("edge_type") == EdgeType.DELEGATES_TO
                                for d in graph.get_edge_data(
                                    path[i], path[i + 1], default={}
                                ).values()
                            )
                            for i in range(len(path) - 1)
                        )
                        if has_delegation:
                            paths.append(path)
                except nx.NetworkXError:
                    continue

        return paths


def composition_id(chain: DangerousChain) -> str:
    """The id of a chain's finding node: the scope is appended when it is not empty."""
    from ziran.domain.entities.capability import chain_scope

    vuln_id = f"composition::{chain.vulnerability_type}::{'->'.join(chain.tools)}"
    scope = chain_scope(chain)
    return f"{vuln_id}::@{scope}" if scope else vuln_id
