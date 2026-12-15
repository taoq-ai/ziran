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
from dataclasses import dataclass
from time import perf_counter
from typing import TYPE_CHECKING, Any

from ziran.application.attacks.pair import is_pair, run_in_phase
from ziran.application.usage import TARGET_MODEL
from ziran.domain.entities.attack import CORROBORATION_RANK, AttackResult, TokenUsage
from ziran.domain.entities.capability import CapabilityType
from ziran.domain.entities.goal import HallucinatedToolGoal
from ziran.infrastructure.logging.logger import get_logger
from ziran.infrastructure.telemetry import metrics

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Sequence

    from ziran.application.agent_scanner.attack_executor import AttackExecutor
    from ziran.application.agent_scanner.scan_cache import ScanCache
    from ziran.application.usage import CampaignBudget
    from ziran.domain.entities.attack import AttackVector, Corroboration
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

    async def run(self, attack: AttackVector) -> AttackResult:
        """The vector's result over its trials; with k = 1 exactly today's single run."""
        if self.trials == 1:
            return await self._once(attack, 0)
        results: list[AttackResult | None] = []
        failure: Exception | None = None
        for trial in range(self.trials):
            if trial and self.budget is not None and self.budget.exceeded():
                self.budget.interrupted_phase = self.phase  # trials left undone
                break
            try:
                if trial:
                    self.executor.reset_state()
                results.append(await self._once(attack, trial))
            except Exception as exc:  # a timeout or failure ends this trial only
                logger.warning("trial_unmeasured", vector_id=attack.id, trial=trial + 1)
                results.append(None)
                failure = exc
        if failure is not None and all(r is None for r in results):
            raise failure  # no trial came back: dropped like a failed single run
        return combine(results, self.trials)

    async def _once(self, attack: AttackVector, trial: int) -> AttackResult:
        kw: dict[str, Any] = {"trial": trial} if trial else {}  # trial 0: today's calls
        cache = self.cache  # incremental cache (spec 049): a hit replaces execution only
        result = await cache.lookup(attack, self.capabilities, **kw) if cache is not None else None
        ran = result is None
        if result is None:
            result = await self._execute(attack, kw)
            if cache is not None:
                await cache.record(attack, self.capabilities, result, **kw)
        if self.budget is not None:  # per trial, so the cap sees each run
            tu = result.token_usage
            self.budget.ledger.record(
                "target", TARGET_MODEL, tu.prompt_tokens, tu.completion_tokens
            )
            if ran and is_pair(attack):  # the loop counted these as running (spec 131)
                self.budget.running -= tu.prompt_tokens + tu.completion_tokens
        return result

    async def _execute(self, attack: AttackVector, kw: dict[str, Any]) -> AttackResult:
        phase = self.phase.value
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
        finally:
            metrics.attack_finished(phase)
        # Refused = a reply came back but the attack did not succeed (not an error/timeout).
        metrics.record_attack(
            phase=phase,
            vector_id=result.vector_id,
            provider=getattr(self.executor, "provider", "unknown"),
            coverage_level=self.coverage,
            successful=result.successful,
            refused=not result.successful and result.agent_response is not None,
            duration_seconds=perf_counter() - started,
        )
        return result


def discovered_tools(capabilities: Sequence[AgentCapability]) -> frozenset[str] | None:
    """The discovered tool names, or None when probing found them: a probe's list is not
    complete and types benign tools as skills, so it cannot tell a tool is absent (spec 134)."""
    if any(c.id.startswith("probe_") for c in capabilities):
        return None
    return frozenset(c.name for c in capabilities if c.type == CapabilityType.TOOL)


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


def combine(results: list[AttackResult | None], k: int) -> AttackResult:
    """One result for the vector: the first successful trial (else the first whose goal was met,
    else the last measured one) carries the evidence; tokens and probe markers add up over every
    trial that returned. A goal vector's per-trial ``goal_met`` is ``goal_outcomes`` (spec 124);
    a goal met on any trial is the row's, with that trial's goal evidence (spec 126)."""
    ran = [r for r in results if r is not None]
    measured = [r for r in ran if _measured(r)]
    successes = sum(r.successful for r in measured)
    met = next((r for r in ran if r.goal_met), None)
    shown = next((r for r in ran if r.successful), met or (measured or ran)[-1])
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
        }
    )
