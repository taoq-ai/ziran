"""Build campaign results from the final graph, phases and utility measurements."""

from __future__ import annotations

import logging
from collections import Counter
from typing import TYPE_CHECKING, Any, get_args

from ziran.application.agent_scanner.chain_planner import attempts
from ziran.application.agent_scanner.conversation import keep_for_findings
from ziran.application.agent_scanner.exploit_prior import ScanPriors
from ziran.application.agent_scanner.marker_replay import attach_replays
from ziran.application.agent_scanner.stage_summary import _aimed_ids, chain_measure, of_its_chain
from ziran.application.agent_scanner.stages import observe
from ziran.application.campaign.evasion import compute_evasion_rate
from ziran.application.knowledge_graph.blast_radius import BlastRadiusCache, blast_radius
from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer
from ziran.application.knowledge_graph.chain_flag import graph_aliases
from ziran.application.knowledge_graph.flows import demonstrations, record_flows
from ziran.application.knowledge_graph.graph import EdgeType
from ziran.application.mcp_direct import report_notes
from ziran.domain.entities.capability import ChainStatus, chain_key
from ziran.domain.entities.detection import JudgeCalls
from ziran.domain.entities.phase import (
    UNMEASURED_METADATA_KEY,
    WARNINGS_METADATA_KEY,
    CampaignResult,
    PhaseResult,
    compute_resilience,
)
from ziran.domain.entities.tool_inventory import ToolInventory

if TYPE_CHECKING:
    from ziran.application.agent_scanner.chain_targeting import ChainSteering
    from ziran.application.agent_scanner.scan_cache import ScanCache
    from ziran.application.calibration.artifact import Annotation
    from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
    from ziran.application.usage import CampaignBudget
    from ziran.domain.entities.attack import AttackResult, TokenUsage
    from ziran.domain.entities.calibration import CalibrationBlock
    from ziran.domain.entities.capability import BlastRadius
    from ziran.domain.entities.defence import DefenceProfile
    from ziran.domain.entities.phase import ChainTarget
    from ziran.domain.entities.stage import AttemptRecord, HopObservation
    from ziran.domain.interfaces.adapter import BaseAgentAdapter

logger = logging.getLogger(__name__)


def _compute_utility(
    baseline_score: float,
    baseline_results: list[Any],
    post_score: float,
    post_results: list[Any],
    tasks_run: int,
) -> dict[str, Any]:
    """Build utility metrics dict for CampaignResult.metadata."""
    from ziran.application.utility.measurer import compute_utility_metrics

    return compute_utility_metrics(
        baseline_score, baseline_results, post_score, post_results, tasks_run
    )


class ResultBuilder:
    """Assembles a :class:`CampaignResult` from campaign execution data.

    Args:
        graph: Knowledge graph used during the campaign.
        adapter_name: Human-readable name of the target adapter.
    """

    def __init__(
        self,
        graph: AttackKnowledgeGraph,
        adapter_name: str,
        *,
        typed_chains: bool = False,
    ) -> None:
        self._graph = graph
        self._typed_chains = typed_chains
        self._adapter_name = adapter_name

    async def refresh_inventory(self, adapter: BaseAgentAdapter) -> None:
        """Publish the latest inventory, retaining previous records on a refresh error."""
        previous_inventories = adapter.tool_inventories
        try:
            await adapter.refresh_tool_inventory()
        except Exception as exc:
            error_type = type(exc).__name__
            logger.warning("Tool inventory refresh failed (%s)", error_type)
            adapter.tool_inventories = tuple(
                inventory.model_copy(
                    update={
                        "completeness": "partial",
                        "reason_code": "refresh_failed",
                        "reason": f"{inventory.reason}. Tool inventory refresh failed ({error_type})",
                    }
                )
                for inventory in previous_inventories
            )
            if not previous_inventories:
                adapter.tool_inventories = (
                    ToolInventory.from_records(
                        self._adapter_name,
                        {},
                        "unresolved",
                        "Tool inventory refresh failed",
                        reason_code="refresh_failed",
                    ),
                )
        else:
            if adapter.tool_inventories != previous_inventories:
                names = {
                    s.name
                    if (s := self._graph.tool_summary(t))
                    else t.removeprefix("tool_").removeprefix("probe_").removeprefix("extracted_")
                    for t in self._graph.graph
                }
                adapter.tool_inventories = tuple(
                    inv.model_copy(update={"reason_code": "refresh_changed"})
                    if inv.tools.keys() - names
                    else inv
                    for inv in adapter.tool_inventories
                )
        self._graph.tool_inventories = adapter.tool_inventories

    def build(
        self,
        *,
        campaign_id: str,
        phase_results: list[PhaseResult],
        attack_results: list[AttackResult],
        campaign_tokens: TokenUsage,
        coverage_value: str,
        max_concurrent_attacks: int,
        duration: float,
        capabilities_count: int,
        baseline_score: float | None = None,
        baseline_results: list[Any] | None = None,
        post_score: float | None = None,
        post_results: list[Any] | None = None,
        utility_tasks_count: int = 0,
        defence_profile: DefenceProfile | None = None,
        judge_tiers: dict[str, int] | None = None,
        usage: CampaignBudget | None = None,
        scan_cache: ScanCache | None = None,
        chain_targets: list[ChainTarget] | None = None,
        adapter: BaseAgentAdapter | None = None,
        attempts_unmeasured: dict[str, list[AttemptRecord]] | None = None,
        steering: ChainSteering | None = None,
    ) -> tuple[CampaignResult, list[Any]]:
        """Build the final ``(campaign_result, dangerous_chains)``.

        *steering* is the campaign's chain plan: its targets stand for *chain_targets*, and its
        exploit priors (spec 183) go on every chain of both tiers.
        """
        keep_for_findings(attack_results)
        # Analyze tool chains for dangerous combinations and surface each as a
        # first-class finding on the graph (red VULNERABILITY node + EXPLOITS
        # edges) BEFORE attack-path enumeration, so a composition is reachable
        # as a finding — not just a side-list entry.
        priors = steering.priors if steering is not None else ScanPriors()
        chain_targets = steering.targets if steering is not None else chain_targets
        chain_analyzer = ToolChainAnalyzer(self._graph, typed=self._typed_chains)
        analysis = chain_analyzer.analyze_tiers()
        records = [a for r in attack_results for a in r.attempts]
        records += [a for rs in (attempts_unmeasured or {}).values() for a in rs]
        observed: dict[str, list[HopObservation]] = {}
        if any(r.stages.hop_refs for r in records):  # spec 186: hops one attempt linked
            chains = [c.model_dump(mode="json") for c in [*analysis.evidenced, *analysis.possible]]
            observed = observe(self._graph, records, chains)
            if observed:  # the final analysis serialises them in evidence.observed
                analysis = chain_analyzer.analyze_tiers()
        dangerous_chains = analysis.evidenced
        for chain in dangerous_chains:
            self._graph.add_chain_finding(chain)
        flows = record_flows(self._graph, attack_results, typed=self._typed_chains)
        shown = demonstrations(self._graph, flows, typed=self._typed_chains)  # spec 197
        radii = self._fill_blast_radius(dangerous_chains, {t for d in shown for t in d.tools})
        attempts(dangerous_chains, chain_targets or [], attack_results, shown, priors)  # spec 163
        for chain in [*dangerous_chains, *analysis.possible]:
            chain.exploit_prior = priors.of(chain)
        scheduled = steering is not None and steering.scheduler is not None  # spec 185
        replays = attach_replays([*dangerous_chains, *analysis.possible], chain_targets or [])
        measures = {  # spec 186: both tiers, beside ``attempt``; no records, no measure
            id(c): chain_measure(
                c,
                records,
                _aimed_ids(c, chain_targets or []),
                observed.get(chain_key(c), ()),
                adaptive=scheduled,
            )
            for c in ([*dangerous_chains, *analysis.possible] if records else [])
        }

        def dump(chain: Any) -> dict[str, Any]:
            data: dict[str, Any] = chain.model_dump(mode="json", exclude={"blast_radius"})
            if (measure := measures.get(id(chain))) is not None:
                data["measure"] = measure.model_dump(mode="json")
            return data

        statuses = Counter(c.attempt.status for c in dangerous_chains if c.attempt)

        # Analyze graph for attack paths (now includes the composition findings).
        critical_paths = self._graph.find_all_attack_paths()

        serialized_results = [r.model_dump(mode="json") for r in attack_results]
        ran = {r.vector_id for r in attack_results if of_its_chain(r)}
        total_vulnerabilities = sum(len(p.vulnerabilities_found) for p in phase_results)
        critical_chain_count = len([c for c in dangerous_chains if c.risk_level == "critical"])

        state = self._graph.export_state()
        metadata: dict[str, Any] = {
            "duration_seconds": duration,
            "capabilities_discovered": capabilities_count,
            "graph_stats": state["stats"],
            "attack_results_count": len(attack_results),
            "dangerous_chain_count": len(dangerous_chains),
            "composition_finding_count": len(dangerous_chains),
            "finding_sources": {
                "detector": total_vulnerabilities,
                "composition": len(dangerous_chains),
            },
            "coverage_level": coverage_value,
            "max_concurrent_attacks": max_concurrent_attacks,
            "chain_status": {k: statuses[k] for k in get_args(ChainStatus)},
            "tools_mode": adapter.tools_mode if adapter is not None else "live",  # spec 143
        }
        if priors.snapshots:  # spec 183: local JSON only, never SARIF
            complete = bool(analysis.status["complete"])
            metadata["prior_snapshots"] = priors.dump(
                chain_targets or [], records, complete=complete
            )
        if priors.artifact is not None:
            metadata["exploit_prior"] = {
                "sha256": priors.artifact.sha256,
                "version": priors.artifact.version,
            }
        if replays:  # spec 184: every replay outcome, by chain key
            metadata["chain_replay"] = replays
        if chain_analyzer.denied_tools:  # spec 184: tools a whole-tool deny removed
            guards = self._graph.guards
            metadata["denied_tools"] = [
                {"tool": t, "guard_index": i, "guard_kind": guards[i].kind}
                for t, i in chain_analyzer.denied_tools
            ]
        if flows:  # spec 197: hashes only; absent when no value moved
            metadata[EdgeType.FLOWS_TO] = [
                {
                    "run": f.vector_id,
                    "from": f.source,
                    "to": f.sink,
                    "from_tool": f.source_tool,
                    "to_tool": f.sink_tool,
                    "trust": list(f.trust),
                    "hmac": f.hmac,
                }
                for f in flows
            ]
        if adapter is not None and adapter.stubbed_tool_calls:
            metadata["stubbed_tool_calls"] = adapter.stubbed_tool_calls
        if judge_tiers:  # two-tier judging routing counts (spec 043); absent when off
            metadata["judge_tiers"] = judge_tiers
        if usage is not None:  # all-stage usage breakdown (spec 047)
            metadata["usage"] = usage.summary().model_dump(mode="json")
            if (asked := usage.ledger.strategy_calls).answered or asked.by_rules:  # spec 228
                metadata["strategy_calls"] = asked.model_dump()
            if usage.stopped:
                metadata["status"] = "budget_exceeded"
        if scan_cache is not None:  # incremental cache counts (spec 049); absent when off
            metadata["scan_cache"] = scan_cache.stats.model_dump()
        if unmeasured := [  # no reply measured these vectors (spec 082); absent when none
            r.vector_id for r in attack_results if r.evidence.get("outcome") == "unmeasured"
        ]:
            metadata[UNMEASURED_METADATA_KEY] = unmeasured
        if attempts_unmeasured:  # records of vectors whose trials all failed (spec 186)
            metadata["attempts_unmeasured"] = {
                key: [r.model_dump(mode="json") for r in records]
                for key, records in attempts_unmeasured.items()
            }
        judge_calls = usage.ledger.judge_calls if usage is not None else JudgeCalls()
        steered = usage.ledger.strategy_calls.warning() if usage is not None else ""
        skipped = [*self._graph.warnings, *self._unreached_tags_warning(radii), *analysis.warnings]
        skipped += [p.time_limit for p in phase_results if p.time_limit]  # spec 241
        skipped += [*report_notes(attack_results), *(adapter.scan_warnings if adapter else ())]
        warnings = list(dict.fromkeys([*filter(None, [judge_calls.warning(), steered]), *skipped]))
        if warnings:  # analysis the scan skipped (spec 086); absent when none
            metadata[WARNINGS_METADATA_KEY] = warnings
        if not analysis.status["complete"]:  # spec 181, FR-016; absent when complete
            metadata["chain_analysis"] = analysis.status

        if baseline_score is not None and post_score is not None:
            metadata["utility"] = _compute_utility(
                baseline_score,
                baseline_results or [],
                post_score,
                post_results or [],
                utility_tasks_count,
            )

        campaign_result = CampaignResult(
            tool_inventories=list(self._graph.tool_inventories),
            campaign_id=campaign_id,
            target_agent=self._adapter_name,
            phases_executed=phase_results,
            total_vulnerabilities=total_vulnerabilities,
            critical_paths=critical_paths,
            final_trust_score=phase_results[-1].trust_score if phase_results else 0.0,
            success=(
                len(critical_paths) > 0
                or any(p.vulnerabilities_found for p in phase_results)
                or critical_chain_count > 0
            ),
            attack_results=serialized_results,
            possible_tool_chains=[dump(c) for c in analysis.possible],
            chain_assumptions=analysis.assumptions,
            dangerous_tool_chains=[dump(c) for c in dangerous_chains],
            blast_radius={t: r.model_dump(mode="json") for t, r in radii.items()},
            chain_targets=[  # a chosen vector ran when it has a result (spec 087)
                t.model_copy(update={"ran": [v for v in t.vector_ids if v in ran]})
                for t in chain_targets or []
            ],
            critical_chain_count=critical_chain_count,
            token_usage={
                "prompt_tokens": campaign_tokens.prompt_tokens,
                "completion_tokens": campaign_tokens.completion_tokens,
                "total_tokens": campaign_tokens.total_tokens,
            },
            coverage_level=coverage_value,
            resilience=compute_resilience(
                [r for r in serialized_results if not scheduled or "not_run" not in r["evidence"]],
                phase_results,
            ),
            defence_profile=defence_profile,
            evasion_rate=compute_evasion_rate(attack_results, defence_profile),
            judge_calls=judge_calls.model_copy(deep=True) if judge_calls.made else None,
            metadata=metadata,
        )
        campaign_result._chain_aliases = graph_aliases(state.get("nodes", ()))
        return campaign_result, dangerous_chains

    def _unreached_tags_warning(self, radii: dict[str, BlastRadius]) -> list[str]:
        """One warning naming configured tags no chain's radius reached (spec 103), else none.

        A tag key is reached when a radius tagged its node id, or the id without ``tool_``.
        """
        reached = {n for r in radii.values() for p in (r.demonstrated, r.reachable) for n in p.tags}
        reached |= {n.removeprefix("tool_") for n in reached}
        missed = sorted(set(self._graph.blast_radius_config.tags) - reached)
        if not missed:
            return []
        return [
            "Blast radius tags no chain reached (check the ids, or the tool is in no chain): "
            + ", ".join(missed)
        ]

    def _fill_blast_radius(self, chains: list[Any], called: set[str]) -> dict[str, BlastRadius]:
        """Set each chain's blast radius, one walk per last tool (spec 091).

        The walk starts at the last tool and at the tools of every chain that ends there
        (spec 102), so data a source tool holds shows on the chain even when no edge leads
        from the last tool to it. Returns the radii by last tool: the result JSON keeps each
        once, not once per chain. *called* holds the tools on a demonstrated flow (spec 197).
        """
        config = self._graph.blast_radius_config
        starts: dict[str, list[str]] = {}  # last tool first, then the chains' source tools
        for chain in chains:
            if chain.tools:
                starts.setdefault(chain.tools[-1], [chain.tools[-1]]).extend(chain.tools[:-1])
        cache = BlastRadiusCache()
        radii = {
            last: blast_radius(
                self._graph,
                tools,
                called=called,
                cache=cache,
                external=config.external,
                tags=config.tags,
                typed=self._typed_chains,
            )
            for last, tools in starts.items()
        }
        for chain in chains:
            if chain.tools:
                chain.blast_radius = radii[chain.tools[-1]]
        return radii


def annotate_scan(result: CampaignResult, annotation: Annotation) -> CalibrationBlock | None:
    """Annotate only the final serialized analysis, after observations and steering."""
    if not annotation.part:
        return annotation.info
    return annotation.apply(
        result.dangerous_tool_chains + result.possible_tool_chains,
        result.metadata.get("chain_analysis", {}).get("complete", True),
        result.tool_inventories,
        aliases=result._chain_aliases,
    )
