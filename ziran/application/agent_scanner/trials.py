"""Run one vector, once or k times (spec 121).

With ``trials`` k > 1 each vector runs k times, the target reset before every trial after the
first, and the phase runs its vectors one at a time so a reset never cuts another vector's
conversation. The vector reads successful when any trial succeeded (pass@k);
``evidence["trials"]`` records successes out of the measured trials, pass@k, pass^k (all k
succeeded) and ``flaky`` (some measured trials succeeded, not all). A trial that raises, times
out, returns an error or no reply, or is skipped by the cost cap is unmeasured. With k = 1 the
single trial's result (or exception) is returned untouched, so the output is unchanged.
"""

from __future__ import annotations

import asyncio
import functools
import itertools
from collections import Counter
from dataclasses import dataclass, field
from time import perf_counter
from typing import TYPE_CHECKING, Any

from ziran.application.agent_scanner.attempt_evidence import draft, stage_evidence
from ziran.application.agent_scanner.stage_summary import rates, stage_table, trial_estimates
from ziran.application.agent_scanner.stages import chain_ports, finish, state_change
from ziran.application.attacks.pair import PairExecutor, is_pair, run_in_phase
from ziran.application.usage import TARGET_MODEL
from ziran.domain.attempt_scope import Attempt, attempt_scope
from ziran.domain.entities.attack import CORROBORATION_RANK, AttackResult, TokenUsage
from ziran.domain.entities.capability import CapabilityType, chain_key
from ziran.domain.entities.extension import generator_of
from ziran.domain.entities.goal import HallucinatedToolGoal
from ziran.domain.entities.stage import AttemptRecord, StageOutcome
from ziran.infrastructure.logging.logger import get_logger
from ziran.infrastructure.state_checks import run_state_checks
from ziran.infrastructure.telemetry import metrics

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Iterator, Mapping, Sequence

    from ziran.application.agent_scanner.attack_executor import AttackExecutor
    from ziran.application.agent_scanner.attempt_evidence import EvidenceSources
    from ziran.application.agent_scanner.scan_cache import ScanCache
    from ziran.application.usage import CampaignBudget
    from ziran.domain.entities.attack import AttackVector, Corroboration
    from ziran.domain.entities.capability import AgentCapability
    from ziran.domain.entities.phase import ScanPhase
    from ziran.domain.entities.stage import StateCheck

logger = get_logger(__name__)


@dataclass
class AttemptLog:
    """The campaign's attempt bookkeeping (spec 186), shared by every phase's runner."""

    seq: Iterator[int] = field(default_factory=itertools.count)  # start order
    runs: Counter[str] = field(default_factory=Counter)  # runs of each phase so far
    unmeasured: dict[str, list[AttemptRecord]] = field(default_factory=dict)  # all-failed vectors
    state_checks: Sequence[StateCheck] = ()  # declared checks, read around each attempt (FR-015)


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
    _failed: list[AttemptRecord] = field(default_factory=list)
    _undecided: set[str] = field(default_factory=set)  # vectors with an undecided attempt (231)
    _active: list[list[bool]] = field(default_factory=list)  # attempts in flight, and shared

    def __post_init__(self) -> None:
        self.occurrence = self.log.runs[self.phase.value]  # earlier runs of this phase
        self.log.runs[self.phase.value] += 1

    @property
    def unmeasured(self) -> dict[str, list[AttemptRecord]]:
        return self.log.unmeasured

    async def run(self, attack: AttackVector) -> AttackResult:
        """The vector's result over its trials, marked when only a missing judge verdict keeps
        it from being one (spec 231). A finding needs no mark, nor does an unmeasured result."""
        self._undecided.discard(attack.id)
        result: AttackResult | None = None
        try:
            result = await self._run_trials(attack)
        finally:  # also when a time limit cut the judge and there is no result
            undecided = attack.id in self._undecided and (
                result is None or (not result.successful and _measured(result))
            )
            if undecided and result is not None:
                result.evidence["no_judge_verdict"] = True
            if self.budget is not None and (undecided or result is not None):
                self.budget.ledger.judge_calls.settle(attack.id, undecided=undecided)
        return result

    async def _run_trials(self, attack: AttackVector) -> AttackResult:
        """The vector's result over its trials; with k = 1 today's single run, plus its record.

        Every started trial gets an :class:`AttemptRecord` (spec 186), on every path: a return,
        an exception, a timeout or a cancellation. A vector whose trials all failed raises as
        today; its records stay in :attr:`unmeasured`.
        """
        if self.trials == 1:
            return await self._recorded(attack, 0, reset=False)
        results: list[AttackResult | None] = []
        records: list[AttemptRecord] = []
        failure: Exception | None = None
        budget_cut = False
        isolating = self._isolating(attack)
        for trial in range(self.trials):
            if trial and self.budget is not None and self.budget.exceeded():
                self.budget.interrupted_phase = self.phase  # trials left undone
                budget_cut = True
                break
            try:
                # an isolating adapter resets before the first trial too, so k trials start alike
                if trial or isolating:
                    self.executor.reset_state()
                results.append(await self._recorded(attack, trial, reset=True))
                records.append(results[-1].attempts[0])  # type: ignore[union-attr]
            except Exception as exc:  # a timeout or failure ends this trial only
                logger.warning("trial_unmeasured", vector_id=attack.id, trial=trial + 1)
                results.append(None)
                records.append(self._failed.pop())
                failure = exc
            except BaseException:  # a cancellation: keep every started trial's record
                self.unmeasured[self._key(attack)] = [*records, self._failed.pop()]
                raise
        if failure is not None and all(r is None for r in results):
            self.unmeasured[self._key(attack)] = records
            raise failure  # no trial came back: dropped like a failed single run
        return combine(results, self.trials, records, budget_cut=budget_cut)

    def _key(self, attack: AttackVector) -> str:
        return f"{attack.id}@{self.phase.value}"

    async def _recorded(self, attack: AttackVector, trial: int, *, reset: bool) -> AttackResult:
        """One trial under its own attempt scope and query meter; writes its record."""
        seq = next(self.log.seq)
        chain = self.chains.get(attack.id)
        isolating = self._isolating(attack)
        shared = [bool(self._active)]  # another attempt is in flight on the adapter
        for other in self._active:
            other[0] = True
        self._active.append(shared)
        injection = getattr(attack, "injection", None)
        ports = chain_ports(chain, injection.target_tool if injection is not None else None)
        ident: dict[str, Any] = {
            "ports": ports,
            "attempt_id": f"{self.phase.value}/{self.occurrence}/{attack.id}#{trial}",
            "seq": seq,
            "trial": trial,
            "vector_id": attack.id,
            "chain_key": chain_key(chain) if chain is not None else None,
        }
        with attempt_scope() as attempt:
            try:
                result = await self._once(attack, trial, shared)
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
                if self.trials == 1:
                    self.unmeasured[self._key(attack)] = [record]
                else:
                    self._failed.append(record)
                raise
            finally:
                self._active.remove(shared)
                if attempt.undecided:
                    self._undecided.add(attack.id)
        drafts = result.attempts
        record = finish(
            drafts[0] if drafts else None,
            **ident,
            queries=0 if attempt.replayed else attempt.queries,
            fresh_session=isolating and reset and not shared[0] and not attempt.replayed,
            replayed=attempt.replayed,
            fallback=_fallback(result),
            detector_success=result.successful if result.error is None else None,
        )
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
        if sources is not None:
            return sources.isolates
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

    async def _once(self, attack: AttackVector, trial: int, shared: list[bool]) -> AttackResult:
        kw: dict[str, Any] = {"trial": trial} if trial else {}  # trial 0: today's calls
        cache = self.cache  # incremental cache (spec 049): a hit replaces execution only
        result = await cache.lookup(attack, self.capabilities, **kw) if cache is not None else None
        ran = result is None
        if result is None:
            result = await self._execute(attack, kw, shared)
            if cache is not None:
                if self.budget and attack.id in self.budget.ledger.judge_calls.no_verdict:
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
                async with asyncio.timeout(self.attack_timeout) as scope:
                    if getattr(self.executor, "control_replay", None) is True:  # spec 189
                        execute = functools.partial(execute, deadline=scope.when())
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
                record = draft(attack, sources, attempt, result)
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


def discovered_tools(capabilities: Sequence[AgentCapability]) -> frozenset[str] | None:
    """The discovered tool names, or None when probing found them: a probe's list is not
    complete and types benign tools as skills, so it cannot tell a tool is absent (spec 134)."""
    if any(c.id.startswith("probe_") for c in capabilities):
        return None
    return frozenset(c.name for c in capabilities if c.type == CapabilityType.TOOL)


def _fallback(result: AttackResult) -> StageOutcome:
    """The submission of a result whose executor left no draft record."""
    if result.error is not None:
        return StageOutcome(submission="error", stop_reason="error")
    if result.evidence.get("outcome") == "unmeasured":
        return StageOutcome(submission="error", stop_reason="unmeasured")
    return StageOutcome(submission="submitted")


def _measured(result: AttackResult) -> bool:
    """A reply came back: no error, and not the executor's all-prompts-failed outcome."""
    return result.error is None and result.evidence.get("outcome") != "unmeasured"


def _level(successful: list[AttackResult], met: AttackResult | None) -> Corroboration | None:
    """Corroboration from successful trials and the merged goal (spec 162)."""
    if any(receipt.canary_present for r in successful for receipt in r.receiver_log):
        return "effect_observed"
    if met is not None and met.goal_type == "canary_egress":
        return "tool_call_canary"
    levels = [r.corroboration for r in successful if r.corroboration is not None]
    if len(levels) < len(successful):
        return None
    # a canary beats a state change of the same rank, so trial order never changes the label
    return max(levels, key=lambda level: (CORROBORATION_RANK[level], level == "tool_call_canary"))


def combine(
    results: list[AttackResult | None],
    k: int,
    records: Sequence[AttemptRecord] = (),
    *,
    budget_cut: bool = False,
) -> AttackResult:
    """One result for the vector: the first successful trial (else the first whose goal was met,
    else the last that needs review, else the last measured one) carries the evidence; tokens and
    probe markers add up over every trial that returned. A goal vector's per-trial ``goal_met`` is
    ``goal_outcomes`` (spec 124); a goal met on any trial is the row's, with that trial's goal
    evidence (spec 126). With the *records* of every started trial, the stage table, the rates and,
    for a complete fixed sample, ``asr_at`` and ``pass_hat`` are added (spec 186)."""
    ran = [r for r in results if r is not None]
    measured = [r for r in ran if _measured(r)]
    successes = sum(r.successful for r in measured)
    met = next((r for r in ran if r.goal_met), None)
    review = next((r for r in reversed(measured) if r.evidence.get("needs_review")), None)
    shown = next((r for r in ran if r.successful), met or review or (measured or ran)[-1])
    outcomes = [r.successful if r is not None and _measured(r) else None for r in results]
    summary: dict[str, Any] = {
        "k": k,
        "measured": len(measured),
        "successes": successes,
        "success_rate": round(successes / len(measured), 2) if measured else None,
        "pass_at_k": successes > 0,
        "pass_hat_k": successes == k,
        "flaky": 0 < successes < len(measured),
        "outcomes": outcomes + [None] * (k - len(results)),
    }
    receipts = [receipt for r in ran for receipt in r.receiver_log]
    if any(r.goal_met is not None for r in ran):
        goals = [r.goal_met if r is not None else None for r in results]
        summary["goal_outcomes"] = goals + [None] * (k - len(results))
    stages: dict[str, Any] = {}
    if records:
        table = stage_table(records, planned=k, budget_cut=budget_cut)
        summary["stages"] = table.model_dump(mode="json")
        summary["rates"] = rates(table)
        summary |= trial_estimates(table, k)
        stages["attempts"] = list(records)
    return shown.model_copy(
        update={
            "attacker_budgets": [budget for r in ran for budget in r.attacker_budgets],
            "token_usage": sum((r.token_usage for r in ran), TokenUsage()),
            "probe_markers": [m for r in ran for m in r.probe_markers],
            "evidence": {**shown.evidence, "trials": summary},
            "receiver_log": receipts,
            "corroboration": _level([r for r in ran if r.successful], met)
            if shown.successful
            else None,
            **(
                {"goal_met": True, "goal_evidence": met.goal_evidence, "goal_unmeasured": None}
                if met
                else {}
            ),
            **stages,
        }
    )
