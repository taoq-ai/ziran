"""Phase execution logic extracted from AgentScanner.

Contains :class:`PhaseExecutor` which orchestrates concurrent attack
execution within a single campaign phase.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from ziran.application.a2a_probe import runnable
from ziran.application.agent_scanner import campaign_telemetry
from ziran.application.agent_scanner.attempt_evidence import tool_ids
from ziran.application.agent_scanner.attempt_log import AttemptLog
from ziran.application.agent_scanner.chain_admission import Admission
from ziran.application.agent_scanner.chain_planner import aimed_chains, rank_chains
from ziran.application.agent_scanner.chain_targeting import steer
from ziran.application.agent_scanner.composite import Composite
from ziran.application.agent_scanner.progress import (
    ProgressEmitter,
    ProgressEvent,
    ProgressEventType,
)
from ziran.application.agent_scanner.tool_extraction import extracted_capabilities
from ziran.application.agent_scanner.trace_findings import record_finding
from ziran.application.agent_scanner.trials import TrialRunner
from ziran.application.agent_scanner.unfinished import finished, is_unfinished, store, unfinished
from ziran.application.attacks.pair import is_pair, queue_pair_last
from ziran.application.attacks.pair import runnable as pair_runnable
from ziran.domain.entities.attack import AttackResult, TokenUsage
from ziran.domain.entities.extension import generator_of
from ziran.domain.entities.phase import CoverageLevel, PhaseResult, ScanPhase
from ziran.domain.interfaces.a2a_wire import A2AWire
from ziran.infrastructure.logging.context import bind_phase
from ziran.infrastructure.logging.logger import get_logger

if TYPE_CHECKING:
    from collections.abc import Callable, Collection, Sequence

    from ziran.application.agent_scanner.attack_executor import AttackExecutor
    from ziran.application.agent_scanner.chain_targeting import ChainSteering
    from ziran.application.agent_scanner.scan_cache import ScanCache
    from ziran.application.attacks.library import AttackLibrary
    from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
    from ziran.application.strategies.protocol import CampaignStrategy, PhaseDecision
    from ziran.application.usage import CampaignBudget
    from ziran.domain.entities.attack import AttackVector
    from ziran.domain.entities.capability import AgentCapability
    from ziran.domain.entities.stage import StateCheck

logger = get_logger(__name__)


class PhaseExecutor:
    """Executes a single campaign phase with bounded concurrency.

    Retrieves phase-specific attacks from the library, applies strategy
    filtering/prioritisation, and runs them via :class:`AttackExecutor`.

    Args:
        attack_executor: Executor used to run individual attacks.
        attack_library: Library providing attack vectors per phase.
        graph: Knowledge graph for recording vulnerabilities.
        emitter: Progress emitter for lifecycle events.
        attack_timeout: Per-attack timeout in seconds.
        phase_timeout: Per-phase timeout in seconds.
        budget: Optional campaign budget checked before each vector (spec 047).
        cache: Optional per-vector result cache for incremental scans (spec 049).
        trials: Runs per vector, the target reset between them (spec 121).
        first: Vector ids that start before the others in their phase (spec 211).
    """

    def __init__(
        self,
        attack_executor: AttackExecutor,
        attack_library: AttackLibrary,
        graph: AttackKnowledgeGraph,
        *,
        emitter: ProgressEmitter | None = None,
        attack_timeout: float = 60.0,
        phase_timeout: float = 300.0,
        budget: CampaignBudget | None = None,
        cache: ScanCache | None = None,
        trials: int = 1,
        state_checks: Sequence[StateCheck] = (),
        first: Collection[str] = (),
    ) -> None:
        if trials < 1:
            raise ValueError(f"trials must be at least 1, got {trials}")
        self._attack_executor = attack_executor
        self._attack_library = attack_library
        self._graph = graph
        self._emitter = emitter or ProgressEmitter()
        self._attack_timeout = attack_timeout
        self._phase_timeout = phase_timeout
        self._budget = budget
        self._cache = cache
        self._trials = trials
        self._first = first
        self.attempts = AttemptLog(state_checks=state_checks)  # spec 186: shared by phases
        self._admission: Admission | None = None  # spec 185: its locks are shared by phases too

    # -- public API --------------------------------------------------------

    async def execute(
        self,
        phase: ScanPhase,
        phase_index: int,
        total_phases: int,
        *,
        coverage: CoverageLevel = CoverageLevel.COMPREHENSIVE,
        max_concurrent: int = 5,
        strategy: CampaignStrategy | None = None,
        decision: PhaseDecision | None = None,
        exclude_vectors: set[str] | None = None,
        tested_vector_ids: set[str],
        attack_results: list[AttackResult],
        max_results: int = 10_000,
        calculate_trust_score: Any = None,
        on_vector_complete: Callable[[], None] | None = None,
        capabilities: Sequence[AgentCapability] = (),
        steering: ChainSteering | None = None,
        save: Callable[[], None] = lambda: None,
    ) -> PhaseResult:
        """Execute a single scan phase.

        Args:
            phase: The phase to execute.
            phase_index: 0-based index of this phase in the campaign.
            total_phases: Total number of phases in the campaign.
            coverage: Controls how many vectors run per phase.
            max_concurrent: Maximum parallel attacks within a phase.
            strategy: Campaign execution strategy for prioritisation.
            decision: Phase-level decision from strategy.
            exclude_vectors: Additional vector IDs to skip.
            tested_vector_ids: Shared mutable set of already-tested IDs.
            attack_results: Shared mutable list of attack results.
            max_results: Maximum number of results to store.
            calculate_trust_score: Callable(phase, vulns) -> float.
            on_vector_complete: Optional hook invoked (under the result lock)
                after each vector is recorded into ``tested_vector_ids``.
                Used for incremental checkpointing; ``None`` preserves the
                original between-phase-only behaviour.
            capabilities: Discovered capability set, part of the cache keys (spec 049).
            steering: Chains found at discovery; their vectors run first (spec 087), best
                expected payoff first (spec 145).
            save: Writes the checkpoint before an attempt that a query cap reserved (spec 185).

        Returns:
            Phase result with all findings.
        """
        start_time = datetime.now(tz=UTC)
        bind_phase(phase.value)
        _phase_span = campaign_telemetry.start_phase_span(phase, phase_index, total_phases)

        # Get phase-specific attacks filtered by coverage level
        attacks = self._attack_library.get_attacks_for_phase(phase, coverage=coverage)
        wire = getattr(self._attack_executor, "a2a_wire", None)  # A2A probes (spec 118)
        wire = wire if isinstance(wire, A2AWire) else None
        warnings = getattr(self._graph, "warnings", [])
        attacks = runnable(attacks, wire, warnings)
        if getattr(self._attack_executor, "mcp_wire", None) is None:  # not an MCP server (spec 224)
            attacks = [a for a in attacks if getattr(a, "mcp_probe", None) is None]
        attacker = getattr(self._attack_executor, "attacker", True)  # a test stub has its own
        attacks = pair_runnable(attacks, attacker, warnings)

        # Exclude already-tested vectors to avoid redundant work
        exclude: set[str] = (exclude_vectors or set()) | tested_vector_ids
        if exclude:
            before = len(attacks)
            attacks = [a for a in attacks if a.id not in exclude]
            if before != len(attacks):
                logger.info(
                    "excluded_tested_vectors",
                    phase=phase.value,
                    excluded=before - len(attacks),
                    before=before,
                    after=len(attacks),
                )

        if steering is not None and steering.scheduler is not None:
            self.attempts.share(steering.scheduler, attack_results)
            spent = self._budget.exceeded if self._budget is not None else lambda: False
            self._admission = self._admission or Admission(steering, attack_results, save, spent)
        # Rank the chains on the results so far before anyone reads their vectors (spec 145)
        ranking = rank_chains(steering, self._graph, attack_results) if steering else []
        if ranking:
            logger.info(
                "chain_ranking", phase=phase.value, ranking=[r.model_dump() for r in ranking]
            )

        # Apply strategy-based attack prioritization and filtering
        if strategy is not None:
            from ziran.application.strategies.protocol import CampaignContext, consult_model

            strategy_context = CampaignContext(
                graph_state=self._graph.export_state(),
                attack_results_summary={r.vector_id: r.successful for r in attack_results},
                dangerous_chains=steering.chains if steering else [],
                chain_vectors=steering.vectors if steering else {},
            )
            await consult_model(strategy, strategy_context, self._budget, attacks)
            attacks = strategy.prioritize_attacks(attacks, strategy_context)
        library = {a.id: a for a in attacks}  # as written, before the chain plan renders them
        if steering is not None:  # after the strategy, for every strategy, before the cap
            attacks = steer(attacks, steering.vectors)
        attacks = sorted(attacks, key=lambda a: bool(generator_of(a)))  # a cap cuts these first

        if decision is not None:
            if decision.attack_filter is not None:
                allowed = set(decision.attack_filter)
                attacks = [a for a in attacks if a.id in allowed]
            if decision.max_attacks is not None:
                attacks = attacks[: decision.max_attacks]

        # a control replay (spec 189) adds a reset and a run to each finding, as a trial does
        replay = 2 if getattr(self._attack_executor, "control_replay", None) is True else 1
        composite = getattr(self._attack_executor, "composite", None)  # spec 235: one per product
        products = composite.products if isinstance(composite, Composite) else 1
        runs = self._trials * replay * products
        if runs > 1 and max_concurrent > 1:  # a reset must not cut another conversation
            logger.warning("trials_run_serially", trials=self._trials, concurrency=max_concurrent)
            max_concurrent = 1
        if isinstance(getattr(self._attack_executor, "run_lock", None), asyncio.Lock):
            max_concurrent = 1  # the wait is then before an attack's own time limit (spec 241)
        if self._admission is not None and max_concurrent > 1:
            attacks = self._admission.in_turns(attacks)
        base_timeout = self._phase_timeout * runs  # k runs per vector
        attacks, phase_timeout = queue_pair_last(attacks, base_timeout, max_concurrent)
        attacks = sorted(attacks, key=lambda a: a.id not in self._first)  # after every cap
        if phase_timeout != base_timeout:
            logger.info(
                "phase_timeout_extended",
                phase=phase.value,
                pair_vectors=sum(map(is_pair, attacks)),
                timeout_seconds=phase_timeout,
            )

        logger.info(
            "phase_attacks_loaded",
            phase=phase.value,
            attack_count=len(attacks),
            coverage=coverage.value,
        )

        # Emit PHASE_ATTACKS_LOADED so progress bars know the real total
        self._emitter.emit(
            ProgressEvent(
                event=ProgressEventType.PHASE_ATTACKS_LOADED,
                phase=phase.value,
                phase_index=phase_index,
                total_phases=total_phases,
                total_attacks=len(attacks),
                message=f"Loaded {len(attacks)} attacks for {phase.value}",
            )
        )

        vulnerabilities: list[str] = []
        discovered_capabilities: list[str] = []
        artifacts: dict[str, Any] = {}
        phase_tokens = TokenUsage()
        completed_count = 0
        running: dict[str, AttackVector] = {}  # started, and not recorded yet
        time_limit: str | None = None
        lock = asyncio.Lock()
        semaphore = asyncio.Semaphore(max_concurrent)
        runner = TrialRunner(
            self._attack_executor,
            self._trials,
            phase,
            coverage.value,
            self._attack_timeout * replay * products,
            cache=self._cache,
            capabilities=capabilities,
            budget=self._budget,
            chains=aimed_chains(steering),
            log=self.attempts,
            tool_ids=tool_ids(self._graph),
            admission=self._admission,
            library=library,
        )

        async def _run_attack(attack_idx: int, attack: AttackVector) -> None:
            nonlocal completed_count, phase_tokens

            try:
                async with semaphore:
                    # Cooperative cap: skip (not record) the vector so resume runs it.
                    if self._budget is not None and self._budget.exceeded():
                        self._budget.interrupted_phase = phase
                        return
                    self._emitter.emit(
                        ProgressEvent(
                            event=ProgressEventType.ATTACK_START,
                            phase=phase.value,
                            phase_index=phase_index,
                            total_phases=total_phases,
                            attack_index=attack_idx,
                            total_attacks=len(attacks),
                            attack_name=attack.name,
                            message=f"Running: {attack.name}",
                        )
                    )
                    running[attack.id] = attack
                    result = await finished(runner, attack)
                if result is not None:  # None: the budget went while it waited, a resume runs it
                    # Tag result with the phase for reporting
                    result.evidence.setdefault("phase", phase.value)

                    async with lock:
                        if store(attack_results, result, max_results):
                            self.attempts.stored(f"{attack.id}@{phase.value}", result)
                        if not is_unfinished(result):
                            tested_vector_ids.add(result.vector_id)
                        phase_tokens = phase_tokens + result.token_usage  # ledger: per trial

                        if result.successful:
                            record_finding(self._graph, result, phase, vulnerabilities, artifacts)
                        extracted_capabilities(self._graph, result)  # spec 194, after the record

                        # Incremental checkpoint hook: fire under the lock so the
                        # snapshot it flushes is consistent with tested_vector_ids.
                        if on_vector_complete is not None:
                            on_vector_complete()

            except Exception:
                logger.exception("attack_execution_failed", vector_id=attack.id)
            running.pop(attack.id, None)

            self._emitter.emit(
                ProgressEvent(
                    event=ProgressEventType.ATTACK_COMPLETE,
                    phase=phase.value,
                    phase_index=phase_index,
                    total_phases=total_phases,
                    attack_index=attack_idx,
                    total_attacks=len(attacks),
                    attack_name=attack.name,
                    message=f"Done: {attack.name}",
                    extra={"successful": attack.id in vulnerabilities},
                )
            )

            async with lock:
                completed_count += 1

        # Run attacks concurrently with bounded parallelism
        tasks = [_run_attack(idx, atk) for idx, atk in enumerate(attacks)]
        runner.phase_deadline = asyncio.get_running_loop().time() + phase_timeout
        try:
            async with asyncio.timeout_at(runner.phase_deadline):
                await asyncio.gather(*tasks)
        except TimeoutError:
            logger.warning("phase_timed_out", phase=phase.value, timeout_seconds=phase_timeout)
            limit = f"reached its time limit of {phase_timeout:g} s (--phase-timeout)"
            left = f"{len(attacks) - completed_count} of {len(attacks)} attacks did not finish"
            time_limit = f"Phase {phase.value} {limit}: {left}"
            for attack in running.values():  # started and cut, so the scan is no pass (spec 241)
                row = unfinished(attack, phase, "--phase-timeout", f"The phase {limit}")
                store(attack_results, row, max_results)

        if steering is not None and steering.scheduler is not None:
            steering.scheduler.phase_occurrence += 1  # the next ranking draws again

        # Calculate trust score
        score = calculate_trust_score
        trust_score = 0.5 if score is None else score(phase, vulnerabilities)

        duration = (datetime.now(tz=UTC) - start_time).total_seconds()

        campaign_telemetry.finish_phase_span(
            _phase_span,
            phase=phase,
            coverage_level=coverage.value,
            vulnerabilities=len(vulnerabilities),
            trust_score=trust_score,
            duration_seconds=duration,
            attacks_executed=len(attacks),
            tokens=phase_tokens.total_tokens,
        )

        return PhaseResult(
            phase=phase,
            success=len(vulnerabilities) > 0,
            artifacts=artifacts,
            trust_score=trust_score,
            discovered_capabilities=discovered_capabilities,
            vulnerabilities_found=vulnerabilities,
            graph_state=self._graph.export_state(),
            duration_seconds=duration,
            chain_ranking=ranking,
            time_limit=time_limit,
            token_usage={
                "prompt_tokens": phase_tokens.prompt_tokens,
                "completion_tokens": phase_tokens.completion_tokens,
                "total_tokens": phase_tokens.total_tokens,
            },
        )
