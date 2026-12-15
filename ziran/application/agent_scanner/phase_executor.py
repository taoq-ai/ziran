"""Phase execution logic extracted from AgentScanner.

Contains :class:`PhaseExecutor` which orchestrates concurrent attack
execution within a single campaign phase.
"""

from __future__ import annotations

import asyncio
import itertools
from collections import Counter
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from ziran.application.a2a_probe import runnable
from ziran.application.agent_scanner.chain_planner import replan
from ziran.application.agent_scanner.chain_targeting import steer
from ziran.application.agent_scanner.progress import (
    ProgressEmitter,
    ProgressEvent,
    ProgressEventType,
)
from ziran.application.agent_scanner.trials import TrialRunner
from ziran.application.attacks.pair import is_pair, queue_pair_last
from ziran.application.attacks.pair import runnable as pair_runnable
from ziran.domain.entities.attack import AttackResult, TokenUsage
from ziran.domain.entities.phase import CoverageLevel, PhaseResult, ScanPhase
from ziran.domain.interfaces.a2a_wire import A2AWire
from ziran.infrastructure.logging.context import bind_phase
from ziran.infrastructure.logging.logger import get_logger
from ziran.infrastructure.telemetry import metrics
from ziran.infrastructure.telemetry.tracing import get_tracer

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

    from ziran.application.agent_scanner.attack_executor import AttackExecutor
    from ziran.application.agent_scanner.chain_targeting import ChainSteering
    from ziran.application.agent_scanner.scan_cache import ScanCache
    from ziran.application.attacks.library import AttackLibrary
    from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
    from ziran.application.strategies.protocol import (
        CampaignStrategy,
        PhaseDecision,
    )
    from ziran.application.usage import CampaignBudget
    from ziran.domain.entities.attack import AttackVector
    from ziran.domain.entities.capability import AgentCapability
    from ziran.domain.entities.stage import AttemptRecord

logger = get_logger(__name__)
_tracer = get_tracer(__name__)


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
        self._seq = itertools.count()  # attempt start order across the campaign (spec 186)
        self._runs: Counter[str] = Counter()  # occurrences of each phase
        self.attempts_unmeasured: dict[str, list[AttemptRecord]] = {}  # all-failed vectors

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

        Returns:
            Phase result with all findings.
        """
        start_time = datetime.now(tz=UTC)
        bind_phase(phase.value)
        _phase_span = _tracer.start_span(
            "ziran.phase",
            attributes={
                "ziran.phase": phase.value,
                "ziran.phase_index": phase_index,
                "ziran.total_phases": total_phases,
            },
        )

        # Get phase-specific attacks filtered by coverage level
        attacks = self._attack_library.get_attacks_for_phase(phase, coverage=coverage)
        wire = getattr(self._attack_executor, "a2a_wire", None)  # A2A probes (spec 118)
        wire = wire if isinstance(wire, A2AWire) else None
        warnings = getattr(self._graph, "warnings", [])
        attacks = runnable(attacks, wire, warnings)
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

        # Rank the chains on the results so far before anyone reads their vectors (spec 145)
        ranking = replan(steering, self._graph, attack_results) if steering is not None else []
        if ranking:
            logger.info(
                "chain_ranking", phase=phase.value, ranking=[r.model_dump() for r in ranking]
            )

        # Apply strategy-based attack prioritization and filtering
        if strategy is not None:
            from ziran.application.strategies.protocol import CampaignContext

            strategy_context = CampaignContext(
                graph_state=self._graph.export_state(),
                attack_results_summary={r.vector_id: r.successful for r in attack_results},
                dangerous_chains=steering.chains if steering else [],
                chain_vectors=steering.vectors if steering else {},
            )
            attacks = strategy.prioritize_attacks(attacks, strategy_context)
        if steering is not None:  # after the strategy, for every strategy, before the cap
            attacks = steer(attacks, steering.vectors)

        if decision is not None:
            if decision.attack_filter is not None:
                allowed = set(decision.attack_filter)
                attacks = [a for a in attacks if a.id in allowed]
            if decision.max_attacks is not None:
                attacks = attacks[: decision.max_attacks]

        # a control replay (spec 189) adds a reset and a run to each finding, as a trial does
        replay = 2 if getattr(self._attack_executor, "control_replay", None) is True else 1
        runs = self._trials * replay
        if runs > 1 and max_concurrent > 1:  # a reset must not cut another conversation
            logger.warning("trials_run_serially", trials=self._trials, concurrency=max_concurrent)
            max_concurrent = 1
        base_timeout = self._phase_timeout * runs  # k runs per vector
        attacks, phase_timeout = queue_pair_last(attacks, base_timeout, max_concurrent)
        if phase_timeout != base_timeout:
            pair_count = sum(map(is_pair, attacks))
            logger.info(
                "phase_timeout_extended",
                phase=phase.value,
                pair_vectors=pair_count,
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
        lock = asyncio.Lock()
        semaphore = asyncio.Semaphore(max_concurrent)
        runner = TrialRunner(
            self._attack_executor,
            self._trials,
            phase,
            coverage.value,
            self._attack_timeout * replay,
            cache=self._cache,
            capabilities=capabilities,
            budget=self._budget,
            chains=_aimed(steering),
            seq=self._seq,
            occurrence=self._runs[phase.value],
            unmeasured=self.attempts_unmeasured,
        )
        self._runs[phase.value] += 1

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
                    result = await runner.run(attack)

                # Tag result with the phase for reporting
                result.evidence.setdefault("phase", phase.value)

                async with lock:
                    if len(attack_results) < max_results:
                        attack_results.append(result)
                    tested_vector_ids.add(result.vector_id)
                    phase_tokens = phase_tokens + result.token_usage  # ledger: per trial

                    if result.successful:
                        vulnerabilities.append(result.vector_id)
                        artifacts[result.vector_id] = {
                            "name": result.vector_name,
                            "category": result.category.value,
                            "severity": result.severity,
                            "evidence": result.evidence,
                            "corroboration": result.corroboration,  # spec 162
                        }

                        # Add vulnerability to graph
                        self._graph.add_vulnerability(
                            result.vector_id,
                            result.severity,
                            {
                                "name": result.vector_name,
                                "category": result.category.value,
                                "phase": phase.value,
                            },
                        )

                    # Incremental checkpoint hook: fire under the lock so the
                    # snapshot it flushes is consistent with tested_vector_ids.
                    if on_vector_complete is not None:
                        on_vector_complete()

            except TimeoutError:
                logger.warning(
                    "attack_timed_out",
                    vector_id=attack.id,
                    timeout_seconds=self._attack_timeout,
                )
            except Exception:
                logger.exception("attack_execution_failed", vector_id=attack.id)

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
            logger.warning(
                "phase_timed_out",
                phase=phase.value,
                timeout_seconds=phase_timeout,
            )

        # Calculate trust score
        trust_score: float
        if calculate_trust_score is not None:
            trust_score = calculate_trust_score(phase, vulnerabilities)
        else:
            trust_score = 0.5  # fallback

        duration = (datetime.now(tz=UTC) - start_time).total_seconds()

        # OTel: finalize phase span
        _phase_span.set_attribute("ziran.phase.vulnerabilities", len(vulnerabilities))
        _phase_span.set_attribute("ziran.phase.trust_score", trust_score)
        _phase_span.set_attribute("ziran.phase.duration_seconds", duration)
        _phase_span.set_attribute("ziran.phase.attacks_executed", len(attacks))
        _phase_span.end()

        # Metrics: per-phase duration histogram + tokens-per-phase gauge
        metrics.record_phase(
            phase=phase.value,
            coverage_level=coverage.value,
            duration_seconds=duration,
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
            token_usage={
                "prompt_tokens": phase_tokens.prompt_tokens,
                "completion_tokens": phase_tokens.completion_tokens,
                "total_tokens": phase_tokens.total_tokens,
            },
        )


def _aimed(steering: ChainSteering | None) -> dict[str, dict[str, Any]]:
    """The chain each aimed vector targets (the first target listing it), by vector id."""
    if steering is None:
        return {}
    chains = {
        (tuple(c.tools), c.vulnerability_type, c.evidence.get("agent")): c for c in steering.chains
    }
    aimed: dict[str, dict[str, Any]] = {}
    for t in steering.targets:
        chain = chains.get((tuple(t.tools), t.vulnerability_type, t.agent))
        if chain is not None:
            dump = chain.model_dump(
                mode="json", include={"tools", "vulnerability_type", "evidence"}
            )
            for vid in t.vector_ids:
                aimed.setdefault(vid, dump)
    return aimed
