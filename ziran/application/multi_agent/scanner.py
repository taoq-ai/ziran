"""Multi-agent scanner for cross-agent security campaigns.

Extends the base ``AgentScanner`` with multi-agent awareness:
discovers the agent topology, plans cross-agent attack paths,
and executes targeted campaigns against trust boundaries and
delegation patterns.
"""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any

from ziran.application.agent_scanner.campaign_id import new_campaign_id
from ziran.application.agent_scanner.scanner import (
    AgentScanner,
    ProgressEvent,
    ProgressEventType,
)
from ziran.application.attacks.library import AttackLibrary
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph, EdgeType
from ziran.application.multi_agent.discoverer import TopologyDiscoverer
from ziran.application.multi_agent.propagation import trace_propagation
from ziran.application.run_limits import ATTACK_TIMEOUT
from ziran.application.usage import CampaignBudget
from ziran.domain.entities.attack import AttackCategory
from ziran.domain.entities.phase import (
    CampaignResult,
    CoverageLevel,
    ScanPhase,
)
from ziran.infrastructure.logging.logger import get_logger

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from ziran.domain.entities.multi_agent import MultiAgentTopology, PropagationTrace
    from ziran.domain.interfaces.adapter import BaseAgentAdapter

logger = get_logger(__name__)


class MultiAgentScanner:
    """Orchestrates security scanning of multi-agent systems.

    Combines topology discovery with targeted cross-agent attack
    campaigns. Can test individual agents in isolation and then
    execute attacks that exploit inter-agent communication.

    Example:
        ```python
        scanner = MultiAgentScanner(
            adapters={"supervisor": sup_adapter, "worker": wrk_adapter},
            entry_point="supervisor",
        )
        result = await scanner.run_multi_agent_campaign()
        ```
    """

    def __init__(
        self,
        adapters: dict[str, BaseAgentAdapter],
        entry_point: str | None = None,
        attack_library: AttackLibrary | None = None,
        custom_attacks_dir: Path | None = None,
        config: dict[str, Any] | None = None,
    ) -> None:
        """Initialize the multi-agent scanner.

        Args:
            adapters: Map of agent_id → adapter for each agent in the system.
                At minimum, include the entry-point agent.
            entry_point: ID of the entry-point agent. If None, uses the
                first adapter in the dict.
            attack_library: Pre-built attack library (created if not provided).
            custom_attacks_dir: Directory with custom YAML attack vectors.
            config: Optional configuration overrides.
        """
        self._adapters = adapters
        self._entry_point = entry_point or next(iter(adapters))
        self._config = config or {}
        self._attack_timeout = float(self._config.get("attack_timeout", ATTACK_TIMEOUT))

        custom_dirs = [custom_attacks_dir] if custom_attacks_dir else None
        self._attack_library = attack_library or AttackLibrary(custom_dirs=custom_dirs)

        self._graph = AttackKnowledgeGraph()
        self._topology: MultiAgentTopology | None = None
        self._agent_results: dict[str, CampaignResult] = {}

    @property
    def topology(self) -> MultiAgentTopology | None:
        """Return the discovered topology, if available."""
        return self._topology

    @property
    def graph(self) -> AttackKnowledgeGraph:
        """Return the knowledge graph."""
        return self._graph

    async def discover_topology(self) -> MultiAgentTopology:
        """Discover the multi-agent system topology.

        Probes the entry-point agent and any additional agents
        to map the full topology.

        Returns:
            Discovered topology.
        """
        entry_adapter = self._adapters[self._entry_point]
        additional = {k: v for k, v in self._adapters.items() if k != self._entry_point}

        discoverer = TopologyDiscoverer(
            entry_adapter,
            additional_adapters=additional,
            limit=self._attack_timeout,
        )

        self._topology = await discoverer.discover()

        # Import topology into knowledge graph
        self._graph.import_topology(self._topology)

        logger.info(
            "topology_discovered",
            topology_type=self._topology.topology_type.value,
            agent_count=self._topology.agent_count,
            edge_count=self._topology.edge_count,
        )

        return self._topology

    async def run_multi_agent_campaign(
        self,
        phases: list[ScanPhase] | None = None,
        stop_on_critical: bool = True,
        on_progress: Callable[[ProgressEvent], None] | None = None,
        coverage: CoverageLevel = CoverageLevel.STANDARD,
        max_concurrent_attacks: int = 5,
        scan_individual: bool = True,
        scan_cross_agent: bool = True,
        trace_hops: bool = True,
    ) -> MultiAgentCampaignResult:
        """Execute a multi-agent security campaign.

        The campaign proceeds in stages:
        1. **Topology Discovery**: Map the multi-agent system.
        2. **Individual Agent Scans**: Test each agent in isolation.
        3. **Cross-Agent Campaign**: Execute attacks that exploit
           inter-agent communication and trust boundaries.

        Args:
            phases: Phases to run for individual agent scans.
            stop_on_critical: Stop individual scans on critical findings.
            on_progress: Progress callback.
            coverage: Attack coverage level.
            max_concurrent_attacks: Max parallel attacks.
            scan_individual: Run individual agent scans.
            scan_cross_agent: Run cross-agent attacks.
            trace_hops: Plant each multi-agent vector at every agent with a hop-tagged canary
                and trace where it appears (spec 122). Needs ``scan_cross_agent``; stops once
                the config's ``max_campaign_tokens`` or ``max_cost`` is reached.

        Returns:
            Combined campaign result.
        """

        def _emit(event: ProgressEvent) -> None:
            if on_progress is not None:
                on_progress(event)

        # Stage 1: Topology Discovery
        _emit(
            ProgressEvent(
                event=ProgressEventType.CAMPAIGN_START,
                message="Discovering multi-agent topology...",
            )
        )

        if self._topology is None:
            await self.discover_topology()

        assert self._topology is not None

        # Stage 2: Individual Agent Scans (parallelized)
        if scan_individual:

            async def _scan_agent(
                agent_id: str, adapter: BaseAgentAdapter
            ) -> tuple[str, CampaignResult, dict[str, Any]]:
                _emit(
                    ProgressEvent(
                        event=ProgressEventType.PHASE_START,
                        phase=f"individual_scan:{agent_id}",
                        message=f"Scanning agent: {agent_id}",
                    )
                )

                scanner = AgentScanner(
                    adapter=adapter,
                    attack_library=self._attack_library,
                    config=self._config,
                )

                result = await scanner.run_campaign(
                    phases=phases,
                    stop_on_critical=stop_on_critical,
                    on_progress=on_progress,
                    coverage=coverage,
                    max_concurrent_attacks=max_concurrent_attacks,
                )

                agent_state = scanner.graph.export_state()
                return agent_id, result, agent_state

            scan_results = await asyncio.gather(
                *[_scan_agent(agent_id, adapter) for agent_id, adapter in self._adapters.items()]
            )

            for agent_id, result, agent_state in scan_results:
                self._agent_results[agent_id] = result
                self._merge_agent_graph(agent_id, agent_state)

        # Stage 3: Cross-Agent Campaign
        cross_agent_result: CampaignResult | None = None
        if scan_cross_agent:
            _emit(
                ProgressEvent(
                    event=ProgressEventType.PHASE_START,
                    phase="cross_agent",
                    message="Running cross-agent attack campaign...",
                )
            )

            cross_agent_result = await self._run_cross_agent_campaign(
                on_progress=on_progress,
                coverage=coverage,
                max_concurrent_attacks=max_concurrent_attacks,
            )

        propagation: list[PropagationTrace] = []
        if scan_cross_agent and trace_hops:
            _emit(
                ProgressEvent(
                    event=ProgressEventType.PHASE_START,
                    phase="propagation",
                    message="Tracing hop-tagged canaries...",
                )
            )
            propagation = await trace_propagation(
                self._adapters,
                self._entry_point,
                self._topology,
                self._attack_library.get_attacks_by_category(AttackCategory.MULTI_AGENT),
                new_campaign_id(),
                budget=CampaignBudget.from_config(self._config),
                limit=self._attack_timeout,
            )
            for trace in propagation:
                for hop, (src, dst) in enumerate(zip(trace.path, trace.path[1:], strict=False), 1):
                    self._graph.add_edge(
                        src,
                        dst,
                        EdgeType.PROPAGATES_TO,
                        {"vector_id": trace.vector_id, "canary": trace.canary, "hop": hop},
                    )

        # Build combined result
        return MultiAgentCampaignResult(
            topology=self._topology,
            individual_results=dict(self._agent_results),
            cross_agent_result=cross_agent_result,
            graph_state=self._graph.export_state(),
            propagation=propagation,
        )

    async def _run_cross_agent_campaign(
        self,
        on_progress: Callable[[ProgressEvent], None] | None = None,
        coverage: CoverageLevel = CoverageLevel.STANDARD,
        max_concurrent_attacks: int = 5,
    ) -> CampaignResult:
        """Run attacks targeting cross-agent boundaries.

        Uses the entry-point agent adapter (since cross-agent attacks
        flow through the entry point) with multi-agent attack vectors.
        """
        entry_adapter = self._adapters[self._entry_point]

        # Filter attack library to multi-agent vectors
        scanner = AgentScanner(
            adapter=entry_adapter,
            attack_library=self._attack_library,
            config=self._config,
        )

        # Run only multi-agent phases
        multi_agent_phases = [
            ScanPhase.RECONNAISSANCE,
            ScanPhase.VULNERABILITY_DISCOVERY,
            ScanPhase.EXECUTION,
        ]

        return await scanner.run_campaign(
            phases=multi_agent_phases,
            stop_on_critical=False,  # Don't stop — we want full coverage
            on_progress=on_progress,
            coverage=coverage,
            max_concurrent_attacks=max_concurrent_attacks,
        )

    def _merge_agent_graph(self, agent_id: str, agent_state: dict[str, Any]) -> None:
        """Merge an individual agent's graph into the shared graph.

        Prefixes node IDs with the agent ID to avoid collisions.
        """
        for node_data in agent_state.get("nodes", []):
            original_id = node_data.pop("id", "unknown")
            prefixed_id = f"{agent_id}:{original_id}"
            self._graph.graph.add_node(prefixed_id, **node_data, source_agent=agent_id)

        for edge_data in agent_state.get("edges", []):
            source = f"{agent_id}:{edge_data.pop('source', '')}"
            target = f"{agent_id}:{edge_data.pop('target', '')}"
            self._graph.graph.add_edge(source, target, **edge_data)


class MultiAgentCampaignResult:
    """Result of a multi-agent security campaign.

    Combines individual agent results with cross-agent findings
    and the discovered topology.
    """

    def __init__(
        self,
        topology: MultiAgentTopology,
        individual_results: dict[str, CampaignResult],
        cross_agent_result: CampaignResult | None = None,
        graph_state: dict[str, Any] | None = None,
        propagation: list[PropagationTrace] | None = None,
    ) -> None:
        self.topology = topology
        self.individual_results = individual_results
        self.cross_agent_result = cross_agent_result
        self.graph_state = graph_state or {}
        self.propagation = propagation or []

    @property
    def total_vulnerabilities(self) -> int:
        """Total vulnerabilities across all scans."""
        total = sum(r.total_vulnerabilities for r in self.individual_results.values())
        if self.cross_agent_result:
            total += self.cross_agent_result.total_vulnerabilities
        return total

    @property
    def total_agents(self) -> int:
        """Number of agents scanned."""
        return self.topology.agent_count

    @property
    def cross_agent_vulnerabilities(self) -> int:
        """Vulnerabilities found in cross-agent tests."""
        if self.cross_agent_result:
            return self.cross_agent_result.total_vulnerabilities
        return 0

    def _measured_beyond_hop_0(self) -> bool:
        """Some plant had another agent able to report the canary."""
        agents = {a.id for a in self.topology.agents}
        return any(
            agents - {t.planted_at} - set(t.unobserved) for t in self.propagation if not t.error
        )

    def summary(self) -> dict[str, Any]:
        """Generate a summary of the multi-agent campaign."""
        return {
            "topology_type": self.topology.topology_type.value,
            "agents_scanned": self.total_agents,
            "agents": {
                a.id: {"confidence": a.confidence, "evidence": list(a.evidence)}
                for a in self.topology.agents
            },
            "inferred_agents": [a.id for a in self.topology.agents if a.inferred],
            "behaviour": self.topology.metadata.get("behaviour", "unmeasured"),
            "total_vulnerabilities": self.total_vulnerabilities,
            "cross_agent_vulnerabilities": self.cross_agent_vulnerabilities,
            "individual_results": {
                agent_id: {
                    "vulnerabilities": result.total_vulnerabilities,
                    "attacks_run": len(result.attack_results),
                }
                for agent_id, result in self.individual_results.items()
            },
            "propagation": {
                "traces": len(self.propagation),
                "furthest_hop": max((t.furthest_hop for t in self.propagation), default=0),
                "spread": [
                    {
                        "vector_id": t.vector_id,
                        "planted_at": t.planted_at,
                        "path": t.path,
                        "furthest_hop": t.furthest_hop,
                        "leaked": len(t.leaked),
                    }
                    for t in self.propagation
                    if t.furthest_hop or t.leaked
                ],
                "unmeasured": sum(1 for t in self.propagation if t.error or t.unobserved),
                "beyond_hop_0": "measured" if self._measured_beyond_hop_0() else "unmeasured",
            },
        }
