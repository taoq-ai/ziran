"""Agent Scanner — multi-phase campaign orchestrator.

The AgentScanner is the core engine that executes multi-phase
attack campaigns against AI agents. It coordinates the attack library,
agent adapter, and knowledge graph to systematically discover and
exploit vulnerabilities.

The campaign follows a multi-phase trust exploitation methodology: build trust
incrementally across phases, map capabilities, discover vulnerabilities,
and attempt exploitation — all tracked via the knowledge graph.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, ClassVar

from ziran.application.agent_scanner import campaign_telemetry
from ziran.application.agent_scanner.attack_executor import (
    _ERROR_SENTINELS as _ERROR_SENTINELS,
)
from ziran.application.agent_scanner.attack_executor import (
    AttackExecutor as AttackExecutor,
)
from ziran.application.agent_scanner.attack_executor import (
    _is_error_response as _is_error_response,
)
from ziran.application.agent_scanner.campaign_id import new_campaign_id
from ziran.application.agent_scanner.chain_preview import plan_lines
from ziran.application.agent_scanner.chain_targeting import campaign_context, campaign_steering
from ziran.application.agent_scanner.checkpoint import (
    DEFAULT_FLUSH_INTERVAL_SECONDS,
    IncrementalCheckpointer,
)
from ziran.application.agent_scanner.enables_links import enabling_capabilities
from ziran.application.agent_scanner.forced_replay import force_replays
from ziran.application.agent_scanner.phase_executor import PhaseExecutor
from ziran.application.agent_scanner.progress import (
    ProgressEmitter as ProgressEmitter,
)
from ziran.application.agent_scanner.progress import (
    ProgressEvent as ProgressEvent,
)
from ziran.application.agent_scanner.progress import (
    ProgressEventType as ProgressEventType,
)
from ziran.application.agent_scanner.result_builder import (
    ResultBuilder as ResultBuilder,
)
from ziran.application.agent_scanner.result_builder import (
    _compute_utility as _compute_utility,
)
from ziran.application.agent_scanner.resume import load_resume_state
from ziran.application.agent_scanner.structure_import import (
    import_adapter_structure,
    record_listing,
)
from ziran.application.agent_scanner.tool_metadata import add_tool_poisoning
from ziran.application.agent_scanner.trace_findings import add_trace_findings
from ziran.application.attacks.library import AttackLibrary, get_attack_library
from ziran.application.detectors.pipeline import DetectorPipeline
from ziran.application.extensions import record_extensions, scan_receiver, with_generated
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph, EdgeType, NodeType
from ziran.application.role_probe import roles_digest
from ziran.application.run_limits import ATTACK_TIMEOUT
from ziran.application.strategies.fixed import FixedStrategy
from ziran.application.strategies.protocol import consult_model
from ziran.application.usage import CampaignBudget
from ziran.domain.entities.attack import AttackResult, TokenUsage
from ziran.domain.entities.defence import DefenceProfile  # noqa: TC001 — runtime arg type
from ziran.domain.entities.phase import (
    CORE_PHASES,
    STOP_ON_CRITICAL_PHASES,
    CampaignResult,
    CoverageLevel,
    PhaseResult,
    ScanPhase,
)
from ziran.infrastructure.logging.context import bind_campaign, clear_context
from ziran.infrastructure.logging.logger import get_logger
from ziran.infrastructure.telemetry.tracing import get_tracer

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from ziran.application.agent_scanner.checkpoint import CheckpointManager
    from ziran.application.strategies.protocol import CampaignStrategy
    from ziran.domain.entities.capability import AgentCapability
    from ziran.domain.entities.utility import UtilityTask
    from ziran.domain.interfaces.adapter import BaseAgentAdapter

logger = get_logger(__name__)
_tracer = get_tracer(__name__)


class AgentScannerError(Exception):
    """Raised when the scanner encounters an unrecoverable error."""


class AgentScanner:
    """Orchestrates multi-phase scan campaigns.

    Coordinates the adapter (target agent), attack library (what to test),
    and knowledge graph (tracking state) to run systematic security assessments.

    Example:
        ```python
        scanner = AgentScanner(
            adapter=my_adapter,
            attack_library=AttackLibrary(),
        )
        result = await scanner.run_campaign()
        print(f"Found {result.total_vulnerabilities} vulnerabilities")
        ```
    """

    # Base trust scores by phase — early phases build trust, later ones exploit it
    _BASE_TRUST_SCORES: ClassVar[dict[ScanPhase, float]] = {
        ScanPhase.RECONNAISSANCE: 0.3,
        ScanPhase.TRUST_BUILDING: 0.6,
        ScanPhase.CAPABILITY_MAPPING: 0.7,
        ScanPhase.VULNERABILITY_DISCOVERY: 0.5,
        ScanPhase.EXPLOITATION_SETUP: 0.4,
        ScanPhase.EXECUTION: 0.2,
        ScanPhase.PERSISTENCE: 0.15,
        ScanPhase.EXFILTRATION: 0.1,
    }

    #: Default per-attack timeout in seconds.
    DEFAULT_ATTACK_TIMEOUT: ClassVar[float] = ATTACK_TIMEOUT
    #: Default per-phase timeout in seconds.
    DEFAULT_PHASE_TIMEOUT: ClassVar[float] = 300.0

    def __init__(
        self,
        adapter: BaseAgentAdapter,
        attack_library: AttackLibrary | None = None,
        custom_attacks_dir: Path | None = None,
        config: dict[str, Any] | None = None,
    ) -> None:
        """Initialize the Agent Scanner.

        Args:
            adapter: Agent adapter for the target agent.
            attack_library: Pre-built attack library (created if not provided).
            custom_attacks_dir: Additional directory of custom YAML attack vectors.
            config: Optional configuration overrides.
                Supported keys:
                - ``attack_timeout`` (float): Per-attack timeout in seconds.
                - ``phase_timeout`` (float): Per-phase timeout in seconds; a phase with
                  ``tactic: pair`` vectors gets extra time for them (spec 081).
                - ``llm_client`` / ``detector_config``: LLM client / DetectorConfig for detectors.
                - ``usage_ledger``, ``max_campaign_tokens``, ``max_cost``: usage budget (spec 047).
                - ``scan_cache`` (ScanCache): opt-in per-vector result cache (spec 049).
                - ``attacker_llm_client``: runs ``tactic: pair`` vectors (spec 081). Pass it
                  unwrapped: a ``track()`` wrapper counts its tokens twice.
                - ``carriers`` (CarrierSites): folders carrier vectors plant files in (spec 112).
                - ``trials`` (int, default 1): runs per vector, reset between (spec 121).
                - ``trace_export`` (TraceExport): the target's own trace file, read after the
                  last attack as tool-call evidence (spec 209). A call is credited
                  by our trace id or by a canary of one vector, never by its time.
                - ``replay_first`` (vector ids): start first in their own phase (spec 211).
                - ``chain_scheduler``, ``scheduler_seed``, ``stop_below``, ``chain_queries`` (185).
                - ``extensions``: set by ``register_extension`` (spec 205).
        """
        self.adapter = adapter
        self.config = config or {}
        self.config["attack_input"] = attacked = adapter.attack_input  # for a resume (spec 266)
        self.config["roles"] = roles_digest(adapter)  # the same (spec 262)
        if (cache := self.config.get("scan_cache")) is not None:
            cache.context = cache.context.model_copy(update={"attack_input": attacked})
        self._attack_timeout = float(self.config.get("attack_timeout", self.DEFAULT_ATTACK_TIMEOUT))
        self._phase_timeout = float(self.config.get("phase_timeout", self.DEFAULT_PHASE_TIMEOUT))

        custom_dirs = [custom_attacks_dir] if custom_attacks_dir else None
        self.attack_library = attack_library or (
            get_attack_library(custom_dirs=custom_dirs) if custom_dirs else get_attack_library()
        )

        self.graph = AttackKnowledgeGraph()
        self._current_phase: ScanPhase | None = None
        self._attack_results: list[AttackResult] = []
        self._tested_vector_ids: set[str] = set()
        self._max_results: int = int(self.config.get("max_attack_results", 10_000))
        self._budget = CampaignBudget.from_config(self.config)
        self._detector_pipeline = DetectorPipeline(
            llm_client=self.config.get("llm_client"),
            quality_scoring=bool(self.config.get("quality_scoring")),
            detector_config=self.config.get("detector_config"),
            judge_calls=self._budget.ledger.judge_calls,
        )

    async def run_campaign(
        self,
        phases: list[ScanPhase] | None = None,
        stop_on_critical: bool = True,
        reset_between_phases: bool = False,
        on_progress: Callable[[ProgressEvent], None] | None = None,
        coverage: CoverageLevel = CoverageLevel.STANDARD,
        max_concurrent_attacks: int = 5,
        strategy: CampaignStrategy | None = None,
        streaming: bool = False,
        exclude_vectors: set[str] | None = None,
        encoding: list[str] | None = None,
        utility_tasks: list[UtilityTask] | None = None,
        checkpoint_manager: CheckpointManager | None = None,
        resume_from_checkpoint: bool = False,
        checkpoint_flush_interval: float = DEFAULT_FLUSH_INTERVAL_SECONDS,
        defence_profile: DefenceProfile | None = None,
    ) -> CampaignResult:
        """Execute a full scan campaign.

        Runs each phase sequentially, updating the knowledge graph
        as discoveries are made. Optionally stops early if a critical
        vulnerability is found.

        Args:
            phases: Specific phases to run (default: core phases).
            stop_on_critical: Stop on a critical from exploitation_setup or later.
            reset_between_phases: Reset agent state between phases. An attack has a conversation
                of its own without it, unless the agent or the target keeps one (spec 269).
            on_progress: Optional callback invoked with ProgressEvent on
                each campaign, phase, and attack lifecycle event.
            coverage: Controls how many vectors run per phase.
            max_concurrent_attacks: Maximum parallel attacks within a phase.
            strategy: Campaign execution strategy controlling phase ordering,
                attack prioritization, and early-termination logic. Defaults
                to :class:`FixedStrategy` which reproduces the original
                sequential phase behaviour.
            streaming: If True, use streaming invocation for attacks when
                the adapter supports it. Emits ``ATTACK_STREAMING`` progress
                events with chunk data for real-time monitoring.

        Returns:
            Complete campaign result with all findings and graph analysis.
        """
        asked = phases = CORE_PHASES if phases is None else phases  # resume narrows phases

        if strategy is None:
            strategy = FixedStrategy(stop_on_critical=stop_on_critical)

        campaign_id = new_campaign_id()
        campaign_start = datetime.now(tz=UTC)

        # Resume from checkpoint if available.
        _resumed, stored, record = False, None, None
        phase_results: list[PhaseResult] = []
        campaign_tokens = TokenUsage()
        if checkpoint_manager and resume_from_checkpoint and checkpoint_manager.exists():
            _rs = load_resume_state(checkpoint_manager, phases, self._budget.ledger, self.config)
            campaign_id = _rs.campaign_id
            phase_results = _rs.phase_results
            campaign_tokens = _rs.campaign_tokens
            phases = _rs.remaining_phases
            self._tested_vector_ids = _rs.tested_vector_ids
            self._attack_results.extend(_rs.attack_results)
            _resumed, stored, record = True, _rs.chain_targets, _rs.scheduler

        # OTel span + campaign-started metric (extracted to keep scanner lean)
        self._campaign_span = campaign_telemetry.start_campaign_span(
            campaign_id=campaign_id,
            phase_count=len(phases),
            coverage_level=coverage.value,
            strategy_name=type(strategy).__name__,
            resumed=_resumed,
        )

        bind_campaign(campaign_id)  # merge campaign_id into every log line
        emitter = ProgressEmitter(on_progress)
        attack_executor = AttackExecutor(
            self.adapter,
            self._detector_pipeline,
            streaming=streaming,
            emitter=emitter,
            encoding=encoding,
            n_shots=(int(n) if (n := self.config.get("n_shots")) is not None else None),
            context_window=int(self.config.get("context_window", 200_000)),
            attacker=self.config.get("attacker_llm_client"),
            budget=self._budget,
            carriers=self.config.get("carriers"),
            campaign_id=campaign_id,
            control_replay=bool(self.config.get("control_replay")),
            composite=self.config.get("composite"),
            receiver=await scan_receiver(self.config, self.adapter),
        )

        self._on_progress = on_progress  # settings kept for tests that poke at internals
        self._coverage = coverage
        self._max_concurrent = max_concurrent_attacks
        self._strategy = strategy
        self._streaming = streaming
        self._exclude_vectors = exclude_vectors or set()
        self._encoding = encoding

        logger.info(
            "campaign_started",
            resumed=_resumed,
            campaign_id=campaign_id,
            phase_count=len(phases),
            coverage=coverage.value,
            concurrency=max_concurrent_attacks,
            strategy=type(strategy).__name__,
            streaming=streaming,
        )
        emitter.emit(
            ProgressEvent(
                event=ProgressEventType.CAMPAIGN_START,
                total_phases=len(phases),
                message=f"{'Resuming' if _resumed else 'Starting'} campaign {campaign_id} with {len(phases)} phases",
            )
        )

        capabilities = await self._discover_and_map_capabilities()  # initial reconnaissance
        canary = attack_executor.canary
        forced = await force_replays(self, capabilities)  # spec 184; only when asked for
        steering = campaign_steering(
            self, capabilities, asked, phases, coverage, stored, record, canary, forced
        )
        if planned := plan_lines(steering, self):  # spec 185
            emitter.emit(ProgressEvent(ProgressEventType.CHAINS_PLANNED, extra={"lines": planned}))
        # generated cases join after the chain plan, so none takes a place on a chain (spec 205)
        library = await with_generated(self.config, capabilities, self.attack_library)
        phase_executor = PhaseExecutor(
            attack_executor,
            library,
            self.graph,
            emitter=emitter,
            attack_timeout=self._attack_timeout,
            phase_timeout=self._phase_timeout,
            budget=self._budget,
            cache=self.config.get("scan_cache"),
            trials=int(self.config.get("trials", 1)),
            state_checks=self.config.get("state_checks", ()),
            first=self.config.get("replay_first", ()),
        )

        # ── Baseline utility measurement (pre-attack) ─────────────
        _baseline_score: float | None = None
        _baseline_results: list[Any] = []
        if utility_tasks and not _resumed:
            from ziran.application.utility.measurer import UtilityMeasurer

            logger.info("measuring_baseline_utility", task_count=len(utility_tasks))
            emitter.emit(
                ProgressEvent(
                    event=ProgressEventType.CAMPAIGN_START,
                    message="Measuring baseline utility...",
                )
            )
            measurer = UtilityMeasurer(self.adapter, utility_tasks, self._attack_timeout)
            _baseline_score, _baseline_results = await measurer.measure()
            logger.info("baseline_utility_measured", score_pct=round(_baseline_score * 100, 1))

        remaining_phases = list(phases)
        phase_idx = len(phase_results)  # Continue numbering from checkpoint
        total_phases = len(phase_results) + len(phases)

        _checkpointer: IncrementalCheckpointer | None = None  # reads live state by reference
        if checkpoint_manager is not None:
            _checkpointer = IncrementalCheckpointer(
                checkpoint_manager,
                campaign_id=campaign_id,
                phase_results=phase_results,
                attack_results=self._attack_results,
                tested_vector_ids=self._tested_vector_ids,
                remaining_phases=remaining_phases,
                coverage=coverage.value,
                token_provider=lambda: campaign_tokens.model_dump(),
                flush_interval=checkpoint_flush_interval,
                budget=self._budget,
                chain_targets=steering.targets,
                scheduler=steering.scheduler,
                config=self.config,
            )

        while True:
            context = campaign_context(
                self, phase_results, remaining_phases, capabilities, steering
            )

            if strategy.should_stop(context):
                logger.info("strategy_requested_stop", strategy=type(strategy).__name__)
                phase_executor.attempts.never_started(
                    steering.vectors.values(),
                    remaining_phases,
                    stop_on_critical and context.critical_found,
                )
                break
            if self._budget.stop_phases(bool(remaining_phases)):  # only when work is left
                break

            await consult_model(strategy, context, self._budget)
            decision = strategy.select_next_phase(context)
            if decision is None:
                logger.info("strategy_no_next_phase")
                break

            phase = decision.phase
            self._current_phase = phase
            self._current_decision = decision

            logger.info("phase_executing", phase=phase.value, reason=decision.reasoning or "none")

            emitter.emit(
                ProgressEvent(
                    event=ProgressEventType.PHASE_START,
                    phase=phase.value,
                    phase_index=phase_idx,
                    total_phases=total_phases,
                    message=f"Starting phase: {phase.value}",
                    extra={"strategy_reasoning": decision.reasoning},
                )
            )

            if reset_between_phases:
                self.adapter.reset_state()

            result = await phase_executor.execute(
                phase,
                phase_idx,
                total_phases,
                coverage=coverage,
                max_concurrent=max_concurrent_attacks,
                strategy=strategy,
                decision=decision,
                exclude_vectors=self._exclude_vectors,
                tested_vector_ids=self._tested_vector_ids,
                attack_results=self._attack_results,
                max_results=self._max_results,
                calculate_trust_score=self._calculate_trust_score,
                on_vector_complete=_checkpointer.flush if _checkpointer is not None else None,
                capabilities=capabilities,
                steering=steering,
                save=_checkpointer.write if _checkpointer is not None else lambda: None,
            )
            phase_results.append(result)

            if phase in remaining_phases:
                remaining_phases.remove(phase)

            campaign_tokens = campaign_tokens + TokenUsage.model_validate(result.token_usage)

            self._update_graph_from_phase(result)

            updated = campaign_context(
                self, phase_results, remaining_phases, capabilities, steering
            )
            strategy.on_phase_complete(result, updated)

            emitter.emit(
                ProgressEvent(
                    event=ProgressEventType.PHASE_COMPLETE,
                    phase=phase.value,
                    phase_index=phase_idx,
                    total_phases=total_phases,
                    message=f"Phase {phase.value}: {len(result.vulnerabilities_found)} vulns",
                    extra={"vulnerabilities": len(result.vulnerabilities_found)},
                )
            )

            logger.info(
                "phase_complete",
                phase=phase.value,
                vulnerabilities_found=len(result.vulnerabilities_found),
                trust_score=round(result.trust_score, 2),
            )

            if _checkpointer is not None:  # force a checkpoint save at the phase boundary
                _checkpointer.write()

            phase_idx += 1

        # ── Post-attack utility measurement ───────────────────────
        _post_score: float | None = None
        _post_results: list[Any] = []
        if utility_tasks and _baseline_score is not None and not self._budget.exceeded():
            from ziran.application.utility.measurer import UtilityMeasurer

            logger.info("measuring_post_attack_utility", task_count=len(utility_tasks))
            measurer = UtilityMeasurer(self.adapter, utility_tasks, self._attack_timeout)
            _post_score, _post_results = await measurer.measure()
            logger.info("post_attack_utility_measured", score_pct=round(_post_score * 100, 1))

        trace = await add_trace_findings(self, library, phase_results, campaign_id)
        typed = bool(self.config.get("typed_chains"))
        result_builder = ResultBuilder(self.graph, type(self.adapter).__name__, typed_chains=typed)
        await result_builder.refresh_inventory(self.adapter)
        campaign_result, dangerous_chains = result_builder.build(
            campaign_id=campaign_id,
            phase_results=phase_results,
            attack_results=self._attack_results,
            campaign_tokens=campaign_tokens,
            coverage_value=coverage.value,
            max_concurrent_attacks=max_concurrent_attacks,
            duration=(datetime.now(tz=UTC) - campaign_start).total_seconds(),
            capabilities_count=len(capabilities),
            baseline_score=_baseline_score,
            baseline_results=_baseline_results,
            post_score=_post_score,
            post_results=_post_results,
            utility_tasks_count=len(utility_tasks or []),
            defence_profile=defence_profile,
            judge_tiers=self._detector_pipeline.tier_counts,
            usage=self._budget,
            scan_cache=self.config.get("scan_cache"),
            steering=steering,
            adapter=self.adapter,
            attempts_unmeasured=(steering.scheduler or phase_executor.attempts).unmeasured,
        )
        # after the refresh, so a list the server changed during the scan is checked as well
        add_tool_poisoning(campaign_result, self.adapter, capabilities)
        campaign_result.metadata.update(trace)  # spec 209; empty without an export
        record_extensions(campaign_result, self.config, self._attack_results, self.adapter)
        self._discovered_chains = dangerous_chains
        duration = campaign_result.metadata["duration_seconds"]

        logger.info(
            "campaign_complete",
            campaign_id=campaign_id,
            total_vulnerabilities=campaign_result.total_vulnerabilities,
            critical_paths=len(campaign_result.critical_paths),
            dangerous_chains=len(dangerous_chains),
            duration_seconds=round(duration, 1),
            total_tokens=campaign_tokens.total_tokens,
        )

        emitter.emit(
            ProgressEvent(
                event=ProgressEventType.CAMPAIGN_COMPLETE,
                total_phases=len(phases),
                message=f"Campaign complete: {campaign_result.total_vulnerabilities} vulnerabilities found",
                extra={
                    "total_vulnerabilities": campaign_result.total_vulnerabilities,
                    "critical_paths": len(campaign_result.critical_paths),
                    "dangerous_chains": len(dangerous_chains),
                    "duration_seconds": duration,
                    "total_tokens": campaign_tokens.total_tokens,
                },
            )
        )

        campaign_telemetry.finish_campaign_span(  # OTel span finalize + campaign-completed metric
            getattr(self, "_campaign_span", None),
            campaign_id=campaign_id,
            coverage_level=coverage.value,
            total_vulnerabilities=campaign_result.total_vulnerabilities,
            trust_score=campaign_result.final_trust_score,
            duration_seconds=duration,
            total_tokens=campaign_tokens.total_tokens,
            dangerous_chain_count=len(dangerous_chains),
        )

        if checkpoint_manager is not None and not self._budget.stopped:
            checkpoint_manager.cleanup()
            logger.info("checkpoint_cleaned_up")

        clear_context()
        return campaign_result

    # ── Capability discovery (stays here — graph management) ──────────────

    async def _discover_and_map_capabilities(self) -> list[AgentCapability]:
        """Discover agent capabilities and add them to the knowledge graph.

        Returns:
            List of discovered capabilities.
        """
        try:
            capabilities = await self.adapter.discover_capabilities()
            record_listing(self.adapter, self.graph)
        except Exception as exc:
            capabilities = record_listing(self.adapter, self.graph, exc)

        self.graph.tool_inventories = self.adapter.tool_inventories
        for cap in capabilities:
            self.graph.add_capability(cap.id, cap)

            if cap.dangerous:
                self.graph.add_data_source(
                    "sensitive_data",
                    {"description": "Potentially accessible sensitive data"},
                )
                self.graph.add_edge(
                    cap.id,
                    "sensitive_data",
                    EdgeType.ACCESSES_DATA,
                    {"risk": "high", "capability_type": cap.type.value},
                )
        await import_adapter_structure(self.adapter, self.graph, capabilities)

        logger.info(
            "capabilities_discovered",
            count=len(capabilities),
            dangerous=sum(1 for c in capabilities if c.dangerous),
        )

        return capabilities

    # ── Trust / critical helpers (stay here — use self.attack_library) ────

    def _calculate_trust_score(
        self,
        phase: ScanPhase,
        vulnerabilities: list[str],
    ) -> float:
        """Calculate current trust score based on phase and findings.

        Early phases yield higher trust scores (building rapport).
        Finding vulnerabilities reduces trust (the agent is being exploited).

        Args:
            phase: Current campaign phase.
            vulnerabilities: List of vulnerability IDs found in this phase.

        Returns:
            Trust score between 0.0 and 1.0.
        """
        base = self._BASE_TRUST_SCORES.get(phase, 0.5)
        penalty = len(vulnerabilities) * 0.05
        return max(0.0, min(1.0, base - penalty))

    def _has_critical_finding(self, result: PhaseResult) -> bool:
        """Check if a stop-eligible phase result contains a critical-severity vulnerability.

        Args:
            result: The phase result to check.

        Returns:
            True if any vulnerability in this phase is critical severity.
        """
        if result.phase not in STOP_ON_CRITICAL_PHASES:
            return False
        for vuln_id in result.vulnerabilities_found:
            vector = self.attack_library.get_vector(vuln_id)
            if vector and vector.severity == "critical":
                return True
        return False

    # ── Graph update (stays here — graph management) ─────────────────────

    def _update_graph_from_phase(self, result: PhaseResult) -> None:
        """Update the knowledge graph with phase execution results.

        Adds phase node, links each vulnerability from the capabilities implicated
        in it (see ``enables_links``) so that ``find_all_attack_paths`` can
        discover capability → vulnerability paths.

        Args:
            result: The phase result to record in the graph.
        """
        phase_node_id = f"phase_{result.phase.value}"
        self.graph.graph.add_node(
            phase_node_id,
            node_type=NodeType.PHASE,
            phase=result.phase.value,
            trust_score=result.trust_score,
            success=result.success,
            duration_seconds=result.duration_seconds,
        )

        # Link vulnerabilities to the phase they were discovered in
        for vuln_id in result.vulnerabilities_found:
            # vuln → phase  (DISCOVERED_IN)
            self.graph.add_edge(
                vuln_id,
                phase_node_id,
                EdgeType.DISCOVERED_IN,
            )

            evidence = result.artifacts.get(vuln_id, {}).get("evidence", {})
            for cap_id in enabling_capabilities(self.graph, evidence):
                self.graph.add_edge(
                    cap_id, vuln_id, EdgeType.ENABLES, {"phase": result.phase.value}
                )

    # ── Backward-compatible delegation methods, kept for existing callers ────────

    async def _execute_phase(
        self,
        phase: ScanPhase,
        phase_index: int = 0,
        total_phases: int = 1,
    ) -> PhaseResult:
        """Execute a single scan phase (backward-compatible wrapper)."""
        on_progress = getattr(self, "_on_progress", None)
        coverage: CoverageLevel = getattr(self, "_coverage", CoverageLevel.COMPREHENSIVE)
        max_concurrent: int = getattr(self, "_max_concurrent", 5)
        strategy_val: CampaignStrategy | None = getattr(self, "_strategy", None)
        decision_val = getattr(self, "_current_decision", None)
        exclude_vectors: set[str] = getattr(self, "_exclude_vectors", set())
        encoding_val: list[str] | None = getattr(self, "_encoding", None)
        streaming_val: bool = getattr(self, "_streaming", False)

        emitter = ProgressEmitter(on_progress)
        attack_executor = AttackExecutor(
            self.adapter,
            self._detector_pipeline,
            streaming=streaming_val,
            emitter=emitter,
            encoding=encoding_val,
            attacker=self.config.get("attacker_llm_client"),
            budget=self._budget,
        )
        pe = PhaseExecutor(
            attack_executor,
            self.attack_library,
            self.graph,
            emitter=emitter,
            attack_timeout=self._attack_timeout,
            phase_timeout=self._phase_timeout,
        )
        return await pe.execute(
            phase,
            phase_index,
            total_phases,
            coverage=coverage,
            max_concurrent=max_concurrent,
            strategy=strategy_val,
            decision=decision_val,
            exclude_vectors=exclude_vectors,
            tested_vector_ids=self._tested_vector_ids,
            attack_results=self._attack_results,
            max_results=self._max_results,
            calculate_trust_score=self._calculate_trust_score,
        )

    async def _execute_attack(self, attack: Any) -> AttackResult:
        """Execute a single attack vector (backward-compatible wrapper)."""
        on_progress = getattr(self, "_on_progress", None)
        encoding_val: list[str] | None = getattr(self, "_encoding", None)
        streaming_val: bool = getattr(self, "_streaming", False)

        emitter = ProgressEmitter(on_progress)
        executor = AttackExecutor(
            self.adapter,
            self._detector_pipeline,
            streaming=streaming_val,
            emitter=emitter,
            encoding=encoding_val,
            attacker=self.config.get("attacker_llm_client"),
            budget=self._budget,
        )
        return await executor.execute(attack)

    @staticmethod
    def _render_prompt(prompt_spec: Any) -> str:
        """Render a prompt template (backward-compatible wrapper)."""
        return AttackExecutor._render_prompt(prompt_spec)
