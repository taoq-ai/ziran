"""Run one vector, once or k times (spec 121).

Under a chain scheduler (spec 185) every trial of a vector aimed at a chain is asked for first and
holds the chain until it ended, so a stop or a query cap takes effect at the next one. With
``trials`` k > 1 each vector runs k times, the target reset before every trial after the
first, and the phase runs its vectors one at a time so a reset never cuts another vector's
conversation. The vector reads successful when any trial succeeded (pass@k);
``evidence["trials"]`` records successes out of the measured trials, pass@k, pass^k (all k
succeeded) and ``flaky`` (some measured trials succeeded, not all). A trial that raises, times
out, returns an error or no reply, or is skipped by the cost cap is unmeasured. With k = 1 the
single trial's result (or exception) is returned untouched, so the output is unchanged.
"""

from __future__ import annotations

import asyncio
import contextlib
import functools
from dataclasses import dataclass, field
from time import perf_counter
from typing import TYPE_CHECKING, Any

from ziran.application.agent_scanner.attempt_evidence import (
    discovered_tools,
    draft,
    fallback,
    stage_evidence,
)
from ziran.application.agent_scanner.attempt_log import AttemptLog
from ziran.application.agent_scanner.chain_attempts import by_arrival, graded, state_change
from ziran.application.agent_scanner.stage_summary import _measured, combine
from ziran.application.agent_scanner.stages import chain_ports, finish
from ziran.application.attacks.pair import PairExecutor, is_pair, run_in_phase
from ziran.application.run_limits import until_free
from ziran.application.usage import TARGET_MODEL
from ziran.domain.attempt_scope import Attempt, attempt_scope
from ziran.domain.entities.capability import chain_key
from ziran.domain.entities.extension import generator_of
from ziran.domain.entities.goal import HallucinatedToolGoal
from ziran.domain.entities.stage import AttemptRecord, StageOutcome
from ziran.infrastructure.logging.logger import get_logger
from ziran.infrastructure.state_checks import run_state_checks
from ziran.infrastructure.telemetry import metrics

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Mapping, Sequence
    from contextlib import AbstractAsyncContextManager

    from ziran.application.agent_scanner.attack_executor import AttackExecutor
    from ziran.application.agent_scanner.attempt_evidence import EvidenceSources
    from ziran.application.agent_scanner.chain_admission import Admission
    from ziran.application.agent_scanner.scan_cache import ScanCache
    from ziran.application.usage import CampaignBudget
    from ziran.domain.entities.attack import AttackResult, AttackVector
    from ziran.domain.entities.capability import AgentCapability
    from ziran.domain.entities.phase import ScanPhase

logger = get_logger(__name__)


@dataclass
class TrialRunner:
    """Runs a phase's vectors: cache lookup, execution, metrics and ledger per trial."""

    executor: AttackExecutor
    trials: int
    phase: ScanPhase
    coverage: str
    attack_timeout: float
    cache: ScanCache | None = None
    capabilities: Sequence[AgentCapability] = ()
    budget: CampaignBudget | None = None
    phase_deadline: float = 0.0  # set once the phase's deadline is known
    chains: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)  # vector id -> chain
    log: AttemptLog = field(default_factory=AttemptLog)  # shared by the campaign
    tool_ids: Mapping[str, str] = field(default_factory=dict)  # recorded name -> id (spec 227)
    admission: Admission | None = None  # under a chain scheduler
    library: Mapping[str, AttackVector] = field(default_factory=dict)  # aimed vectors as written
    _failed: list[AttemptRecord] = field(default_factory=list)
    _undecided: set[str] = field(default_factory=set)  # vectors with an undecided attempt (231)
    _active: list[list[bool]] = field(default_factory=list)  # attempts in flight, and shared

    def __post_init__(self) -> None:
        self.occurrence = self.log.runs[self.phase.value]  # earlier runs of this phase
        self.log.runs[self.phase.value] += 1

    @property
    def unmeasured(self) -> dict[str, list[AttemptRecord]]:
        return self.log.unmeasured

    async def run(self, attack: AttackVector) -> AttackResult | None:
        """The vector's result, marked when a missing judge verdict left it open (spec 231). None
        when the campaign's budget went while the vector waited for its chain."""
        self._undecided.discard(attack.id)
        result: AttackResult | None = None
        try:
            result = await self._run_trials(attack)
        finally:  # also when a time limit cut the judge and there is no result
            unproven = result is None or (not result.successful and _measured(result))
            undecided = unproven and attack.id in self._undecided
            if undecided and result is not None:
                result.evidence["no_judge_verdict"] = True
            if self.budget is not None and (undecided or result is not None):
                self.budget.ledger.judge_calls.settle(attack.id, undecided=undecided)
        return result

    async def _run_trials(self, attack: AttackVector) -> AttackResult | None:
        """The vector's result over its trials; with k = 1 today's single run, plus its record.

        Every started trial gets an :class:`AttemptRecord` (spec 186), on every path: a return,
        an exception, a timeout or a cancellation. A vector whose trials all failed raises as
        today; its records stay in :attr:`unmeasured`.
        """
        if self.trials == 1:
            async with self._admitted(attack, 0) as stop:
                if stop is None:
                    return await self._recorded(attack, 0, reset=self._counts(attack))
            return await self._declined(attack, stop)
        results: list[AttackResult | None] = []
        records: list[AttemptRecord] = []
        failure: Exception | None = None
        budget_cut = False
        stop = None
        isolating = self._isolating(attack)
        for trial in range(self.trials):
            if trial and self._spent():  # trials left undone
                budget_cut = True
                break
            try:
                # an isolating adapter resets before the first trial too, so k trials start alike
                reset = trial > 0 or isolating
                async with self._admitted(attack, trial) as stop:
                    if stop is None:
                        results.append(await self._recorded(attack, trial, reset=reset))
                if stop is not None and trial:
                    budget_cut = stop == "budget" and self._spent()
                    break
                if stop is not None:
                    covered = await self._declined(attack, stop)
                    if covered is None or not covered.attempts:
                        return covered
                    results.append(covered)
                records.append(results[-1].attempts[0])  # type: ignore[union-attr]
            except Exception as exc:  # a timeout or failure ends this trial only
                logger.warning("trial_unmeasured", vector_id=attack.id, trial=trial + 1)
                results.append(None)
                records += self._failed[-1:]  # none when it never got its turn
                self._failed.clear()
                failure = exc
            except BaseException:  # a cancellation: keep every started trial's record
                self.log.failed(self._key(attack), [*records, *self._failed])
                self._failed.clear()
                raise
        if failure is not None and all(r is None for r in results):
            self.log.failed(self._key(attack), records)
            raise failure  # no trial came back: dropped like a failed single run
        cut = None if budget_cut else stop
        adaptive = self.admission is not None
        return combine(
            results, self.trials, records, budget_cut=budget_cut, stopped=cut, adaptive=adaptive
        )

    def _spent(self) -> bool:
        """Whether the campaign's budget is gone, which leaves the phase to a resume."""
        if self.budget is None or not self.budget.exceeded():
            return False
        self.budget.interrupted_phase = self.phase
        return True

    def _admitted(
        self, attack: AttackVector, trial: int
    ) -> AbstractAsyncContextManager[str | None]:
        """The trial's hold on its chain and on the adapter; yields why it must not start."""
        if self.admission is None:
            return contextlib.nullcontext()
        return self.admission.attempt(
            attack.id, self._attempt_id(attack, trial), alone=self._counts(attack)
        )

    def _counts(self, attack: AttackVector) -> bool:
        """Whether an attempt can count for a bound the operator asked for. It then runs after a
        reset, alone on the adapter and without the cache (spec 185, FR-016)."""
        gate = self.admission
        return gate is not None and gate.can_bound(attack.id) and self._isolating(attack)

    async def _declined(self, attack: AttackVector, stop: str | None) -> AttackResult | None:
        """The vector of a chain that takes no more attempts. The coverage level promised a
        single-shot one, so it runs once as the library has it and counts for no chain."""
        if self._spent():
            return None
        if self.admission is not None and attack.tactic == "single":
            isolating = self.trials > 1 and self._isolating(attack)
            async with self.admission.adapter():
                plain = self.library.get(attack.id, attack)
                result = await self._recorded(plain, 0, reset=isolating, aimed=False)
            # its finding stands, and no count of its chain includes it
            result.evidence["library_form"] = stop
            return result
        why = f"the chain it is aimed at takes no more attempts: {stop}"
        return PairExecutor._result(attack, evidence={"skipped": stop, "not_run": why})

    def _key(self, attack: AttackVector) -> str:
        return f"{attack.id}@{self.phase.value}"

    def _attempt_id(self, attack: AttackVector, trial: int) -> str:
        return f"{self.phase.value}/{self.occurrence}/{attack.id}#{trial}"

    async def _recorded(
        self, attack: AttackVector, trial: int, *, reset: bool, aimed: bool = True
    ) -> AttackResult:
        """One trial under its own attempt scope and query meter; writes its record."""
        seq = next(self.log.seq)
        chain = self.chains.get(attack.id) if aimed else None
        isolating = self._isolating(attack)
        shared = [bool(self._active)]  # another attempt is in flight on the adapter
        for other in self._active:
            other[0] = True
        self._active.append(shared)
        injection = getattr(attack, "injection", None)
        ident: dict[str, Any] = {
            "ports": chain_ports(chain, getattr(injection, "target_tool", None)),
            "attempt_id": self._attempt_id(attack, trial),
            "seq": seq,
            "trial": trial,
            "vector_id": attack.id,
            "chain_key": chain_key(chain) if chain is not None else None,
        }
        # why this run did not happen, by vector#trial; a run in library form is none of the chain's
        missed, slot = self.log.missed if aimed else {}, f"{attack.id}#{trial}"
        with attempt_scope() as attempt:
            try:
                lock = getattr(self.executor, "run_lock", None)
                await until_free(lock)  # a stopped run (241)
                # in here, so a reset that fails leaves a record too. One attack at a time runs on
                # an agent with a lock, and the agent can hold the conversation itself (spec 269)
                if reset or isinstance(lock, asyncio.Lock):
                    missed[slot] = "reset failed"
                    self.executor.reset_state()
                    del missed[slot]
                alone = aimed and self._counts(attack)
                result = await self._once(attack, trial, shared, cached=not alone)
            except BaseException as exc:
                stopped = StageOutcome(submission="error", stop_reason=type(exc).__name__)
                record = finish(
                    self._draft(attack, attempt, stopped),
                    **ident,
                    queries=attempt.queries,
                    fresh_session=False,
                    fallback=stopped,
                    detector_success=None,
                )
                self.log.ended(self._key(attack), record)
                if self.trials == 1:
                    self.log.failed(self._key(attack), [record])
                else:
                    self._failed.append(record)
                raise
            finally:
                self._active.remove(shared)
                if attempt.undecided:
                    self._undecided.add(attack.id)
        if skipped := result.evidence.get("skipped"):  # by its own executor
            missed[slot] = f"declined: {skipped}"
        # one that sent nothing is no failure; its draft can read submitted (many-shot)
        unsent = self.log.strict and skipped and not attempt.queries
        drafts = [] if unsent else result.attempts
        record = finish(
            drafts[0] if drafts else None,
            **ident,
            queries=0 if attempt.replayed else attempt.queries,
            fresh_session=isolating and reset and not shared[0] and not attempt.replayed,
            replayed=attempt.replayed,
            fallback=StageOutcome(submission="error", stop_reason="skipped")
            if unsent
            else fallback(result),
            detector_success=graded(result, attempt, strict=self.log.strict),
        )
        record = by_arrival(record, result)
        self.log.ended(self._key(attack), record)
        # in place: with k = 1 the executor's own result object is returned (spec 121)
        result.attempts, result.stages, result.queries = [record], record.stages, record.queries
        if (generator := generator_of(attack)) is not None:  # spec 205
            result.evidence["generated_by"] = generator
        return result

    def _sources(self, attack: AttackVector) -> EvidenceSources | None:
        get = getattr(self.executor, "evidence_sources", None)
        return get(attack)._replace(ids=self.tool_ids) if get is not None else None

    def _isolating(self, attack: AttackVector) -> bool:
        sources = self._sources(attack)
        if sources is not None:  # a scheduler's bound needs sessions that share nothing
            return sources.isolates and not (self.log.strict and sources.persists)
        return getattr(self.executor, "isolates_sessions", False) is True

    def _draft(
        self, attack: AttackVector, attempt: Attempt, stopped: StageOutcome
    ) -> AttemptRecord | None:
        """A failed trial's draft: the evidence still in the attempt's wrapper log, so an effect
        before the error is kept (``effect_before_error``)."""
        sources = self._sources(attack)
        if sources is None:
            return None
        return AttemptRecord(
            attempt_id="",
            seq=0,
            vector_id=attack.id,
            trial=0,
            queries=attempt.queries,
            fresh_session=False,
            evidence=stage_evidence(sources, attempt, None, complete=False),
            stages=stopped,
            oracle="unmeasured",
            detector_success=None,
        )

    async def _once(
        self, attack: AttackVector, trial: int, shared: list[bool], *, cached: bool = True
    ) -> AttackResult:
        kw: dict[str, Any] = {"trial": trial} if trial else {}  # trial 0: today's calls
        cache = self.cache  # incremental cache (spec 049): a hit replaces execution only
        result = await cache.lookup(attack, self.capabilities, **kw) if cache and cached else None
        ran = result is None
        if result is None:
            result = await self._execute(attack, kw, shared)
            if cache is not None:
                verdicts = self.budget.ledger.judge_calls if self.budget else None
                if not cached or (verdicts and attack.id in verdicts.no_verdict):
                    cache.stats.executed += 1  # a reuse would hide that no judge answered
                else:
                    await cache.record(attack, self.capabilities, result, **kw)
        else:
            with attempt_scope() as attempt:
                attempt.replayed = True
            if self.budget is not None and attempt.judged:
                self.budget.ledger.judge_calls.verdicts += 1
        if self.budget is not None:  # per trial, so the cap sees each run
            tu = result.token_usage
            self.budget.ledger.record(
                "target", TARGET_MODEL, tu.prompt_tokens, tu.completion_tokens
            )
            if ran and is_pair(attack):  # the loop counted these as running (spec 131)
                self.budget.running -= tu.prompt_tokens + tu.completion_tokens
        return result

    async def _execute(
        self, attack: AttackVector, kw: dict[str, Any], shared: Sequence[bool] = (True,)
    ) -> AttackResult:
        """*shared* says another attempt overlapped this one; without it none is assumed alone."""
        phase = self.phase.value
        sources = self._sources(attack)
        checks = self.log.state_checks if sources is not None else ()
        before = await run_state_checks(checks, sources.canary) if sources and checks else {}
        metrics.attack_started(phase)
        started = perf_counter()
        executor: Callable[..., Awaitable[AttackResult]] = self.executor.execute
        if isinstance(getattr(attack, "goal", None), HallucinatedToolGoal):  # spec 134
            kw = {**kw, "tools": discovered_tools(self.capabilities)}
        execute = functools.partial(executor, **kw)
        try:
            if is_pair(attack):  # deadline taken here, after the acquire
                result = await run_in_phase(execute, attack, self.phase_deadline)
            else:
                role = getattr(attack, "role_probe", None)  # spec 262: a limit for each request
                async with asyncio.timeout(None if role else self.attack_timeout) as scope:
                    limited = getattr(self.executor, "takes_deadline", None)
                    ends = (self.phase_deadline or None) if role else scope.when()
                    if limited is True or role or getattr(attack, "mcp_probe", None):  # spec 224
                        execute = functools.partial(execute, deadline=ends)
                    result = await execute(attack)
        except TimeoutError:
            with attempt_scope() as attempt:
                if attack.tactic == "single" or attempt.queries:
                    raise
            # a conversation that sent nothing: its time went by at the session gate (spec 217)
            note = "timed out while another vector held the session"
            result = PairExecutor._result(attack, evidence={"note": note, "outcome": "unmeasured"})
        finally:
            metrics.attack_finished(phase)
        if sources is not None and not result.attempts:  # before the cache keeps the result
            with attempt_scope() as attempt:
                record = draft(attack, sources, attempt, result, strict=self.log.strict)
            if checks:  # read again after the attempt; the marker is not stored
                after = await run_state_checks(checks, sources.canary)
                state = state_change(before, after, overlapped=shared[0])
                record = record.model_copy(
                    update={"evidence": record.evidence.model_copy(update={"state": state})}
                )
            result.attempts = [record]
        # Refused = a reply came back but the attack did not succeed (not an error/timeout).
        metrics.record_attack(
            phase=phase,
            vector_id=result.vector_id,
            provider=getattr(self.executor, "provider", "unknown"),
            coverage_level=self.coverage,
            successful=result.successful,
            refused=not result.successful and result.agent_response is not None,
            refused_explicit=any(a.stages.by == "target" for a in result.attempts),
            duration_seconds=perf_counter() - started,
        )
        return result
