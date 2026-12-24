"""Summaries of attempt records (spec 186, ``data-model.md``, "Rates"): counts, the
identification range over unknown outcomes and, for a complete fixed sample only, Wilson
intervals and the any-trial and all-trial estimates. A chain never gets a curve."""

from __future__ import annotations

from collections import Counter
from math import comb
from typing import TYPE_CHECKING, Any, NamedTuple

from pydantic import ValidationError

from ziran.application.agent_scanner.corroboration import trials_level
from ziran.application.agent_scanner.tool_extraction import all_extracted
from ziran.application.stats import asr_at, wilson
from ziran.domain.entities.attack import TokenUsage
from ziran.domain.entities.capability import chain_key
from ziran.domain.entities.stage import (
    INTERVAL_REASON,
    STAGES,
    ChainMeasure,
    Sampling,
    StageRow,
    StageTable,
)

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from ziran.domain.entities.attack import AttackResult
    from ziran.domain.entities.capability import DangerousChain
    from ziran.domain.entities.phase import ChainTarget
    from ziran.domain.entities.stage import AttemptRecord, HopObservation


def sampling(
    *, planned: int, started: int, replayed: int, adaptive: bool, budget_cut: bool, isolated: bool
) -> tuple[Sampling, str | None]:
    """Classify a sample. Started excludes replays, planned includes their slots."""
    kind: Sampling
    if adaptive:
        kind = "adaptive"
    elif budget_cut or started + replayed != planned:
        kind = "incomplete"
    elif replayed or not isolated:
        kind = "dependent"
    else:
        kind = "fixed"
    return kind, INTERVAL_REASON[kind]


def _range(yes: int, decided: int, total: int) -> tuple[float, float] | None:
    if not total:
        return None
    return yes / total, (yes + total - decided) / total


def stage_row(yes: int, no: int, unknown: int, sampling: Sampling) -> StageRow:
    """Count unknowns at each extreme, separately from sampling uncertainty."""
    total = yes + no + unknown
    rate = outer = None
    if sampling == "fixed" and total:
        rate = wilson(yes, yes + no)
        low, high = wilson(yes, total), wilson(yes + unknown, total)
        if low and high:
            outer = low[0], high[1]
    return StageRow(
        yes=yes, no=no, unknown=unknown, range=_range(yes, yes + no, total), rate=rate, outer=outer
    )


def rates(table: StageTable) -> dict[str, Any]:
    """Retain the numerator and denominator, even when intervals are withheld."""

    def rate(k: int, n: int) -> dict[str, Any] | None:
        if not n:
            return None
        return {"k": k, "n": n, "interval": wilson(k, n) if table.sampling == "fixed" else None}

    return {
        "submission": rate(table.submitted, table.started),
        "coverage": rate(table.measured, table.submitted),
        "success": rate(table.confirmed, table.measured),
        "range_submitted": _range(table.confirmed, table.measured, table.submitted),
        "range_started": _range(table.confirmed, table.measured, table.started),
    }


def trial_estimates(table: StageTable, k: int) -> dict[str, Any]:
    """Any and all estimates for one complete fixed sample of k measured trials."""
    n, s = table.measured, table.confirmed
    if table.sampling != "fixed" or not n or n != k or table.started != k:
        return {
            "asr_at": None,
            "pass_hat": None,
            "reason": table.interval_reason or "incomplete_sample",
        }
    return {
        "asr_at": {j: asr_at(s, n, j) for j in range(1, n + 1)},
        "pass_hat": {j: comb(s, j) / comb(n, j) for j in range(1, n + 1)},
    }


def stage_table(
    records: Sequence[AttemptRecord],
    *,
    planned: int,
    budget_cut: bool = False,
    adaptive: bool = False,
) -> StageTable:
    """Counts, ranges and, for a fixed sample only, intervals over *records*. A replayed record
    is shown in ``replayed`` and in no other count; a confirmed record with a conflict counts as
    submitted and measured, so the invariant holds."""
    live = [r for r in records if not r.replayed]
    kind, reason = sampling(
        planned=planned,
        started=len(live),
        replayed=len(records) - len(live),
        adaptive=adaptive,
        budget_cut=budget_cut,
        isolated=all(r.fresh_session for r in live),
    )

    def sub(r: AttemptRecord) -> str:
        return "submitted" if r.oracle == "confirmed" else r.stages.submission

    subs = Counter(sub(r) for r in live)
    oracles = Counter(r.oracle for r in live)
    rows = {}
    first_failure = None
    for stage in STAGES:
        tally = Counter(getattr(r.stages, stage) for r in live)
        rows[stage] = stage_row(tally["yes"], tally["no"], tally["unknown"], kind)
        if first_failure is None and tally["no"] and not tally["yes"]:
            first_failure = stage
    return StageTable(
        started=len(live),
        requests=sum(r.queries > 0 for r in live),
        submitted=subs["submitted"],
        refused=subs["refused"],
        refused_by_target=sum(sub(r) == "refused" and r.stages.by == "target" for r in live),
        blocked=subs["blocked"],
        error=subs["error"],
        measured=oracles["confirmed"] + oracles["negative"],
        confirmed=oracles["confirmed"],
        attempted_actions=sum(r.stages.attempted_action for r in live),
        conflicts=sum(r.conflict is not None for r in live),
        replayed=len(records) - len(live),
        queries=sum(r.queries for r in live),
        sampling=kind,
        interval_reason=reason,
        rows=rows,
        first_failure=first_failure,
    )


def chain_measure(
    chain: Mapping[str, Any] | DangerousChain,
    records: Sequence[AttemptRecord],
    aimed: Sequence[str] = (),
    observations: Sequence[HopObservation] = (),
    *,
    adaptive: bool = False,
) -> ChainMeasure | None:
    """The table over the attempts whose ``chain_key`` is *chain*'s, or None when none was
    aimed at it. A chain is never given a curve; ``first_confirmed`` counts by ``seq``. A vector
    in *aimed* that left no record makes the sample incomplete; under a chain scheduler every
    sample is *adaptive* (spec 185)."""
    key = chain_key(chain)
    mine = sorted((r for r in records if r.chain_key == key), key=lambda r: r.seq)
    if not mine:
        return None
    ran = {r.vector_id for r in mine}
    missed = any(v not in ran for v in aimed)
    table = stage_table(mine, planned=len(mine), budget_cut=missed, adaptive=adaptive)
    live = [r for r in mine if not r.replayed]
    first = next((i for i, r in enumerate(live) if r.oracle == "confirmed"), None)
    return ChainMeasure(
        stages=table,
        oracle_confirmed=first is not None,
        any_trial_confirmed=first is not None,
        first_confirmed=None
        if first is None
        else {"attempt": first + 1, "queries": sum(r.queries for r in live[: first + 1])},
        observations=list(observations),
    )


def read_measure(raw: Any) -> ChainMeasure | None:
    """A chain's measure, or None when absent or of a shape this release does not read (kept
    as opaque data, never projected)."""
    try:
        return ChainMeasure.model_validate(raw) if raw else None
    except ValidationError:
        return None


def _aimed_ids(chain: Any, targets: list[ChainTarget]) -> list[str]:
    """The vectors aimed at *chain*: its targets' ids, matched on the analyzer's key."""
    key = (list(chain.tools), chain.vulnerability_type, chain.evidence.get("agent"))
    return [
        v for t in targets if (t.tools, t.vulnerability_type, t.agent) == key for v in t.vector_ids
    ]


def _measured(result: AttackResult) -> bool:
    """A reply came back: no error, and not the executor's all-prompts-failed outcome."""
    return result.error is None and result.evidence.get("outcome") != "unmeasured"


def of_its_chain(result: AttackResult) -> bool:
    """Whether the result counts for the chain its vector is aimed at: the one reader of the marks of
    a vector that did not run, and of one that ran as the library has it (spec 185)."""
    return "not_run" not in result.evidence and "library_form" not in result.evidence


class Declined(NamedTuple):
    """What of a vector did not run against its chain (spec 185), and the reason for each part."""

    library: str | None = None  # it ran once as the library has it
    skipped: str | None = None  # nothing was sent
    trials: int = 0  # trials of it that never started, of *planned*
    planned: int = 0
    why: str | None = None  # why they did not; None when no stop declined them


def declined(evidence: Mapping[str, Any]) -> Declined:
    """The marks a chain scheduler leaves in a result's *evidence*. Without one, a trial that never
    started reads unmeasured, as before."""
    trials = evidence.get("trials") or {}
    table = trials.get("stages") or {}
    left = 0
    if table.get("sampling") == "adaptive":  # a scheduler's trials only
        left = max(0, trials["k"] - table["started"] - table["replayed"])
    return Declined(
        library=evidence.get("library_form"),
        skipped=evidence.get("skipped") if "not_run" in evidence else None,
        trials=left,
        planned=trials.get("k", 0),
        why=trials.get("stopped"),
    )


def combine(
    results: list[AttackResult | None],
    k: int,
    records: Sequence[AttemptRecord] = (),
    *,
    budget_cut: bool = False,
    stopped: str | None = None,
    adaptive: bool = False,
    shown: AttackResult | None = None,
) -> AttackResult:
    """One result for the vector: *shown* (else the first successful trial, the first whose goal
    was met, the last that needs review or the last measured one) carries the evidence; tokens and
    probe markers add up. A goal's per-trial ``goal_met`` is ``goal_outcomes`` (spec 124); one met
    on any trial is the row's, with its evidence (spec 126). The *records* of every started trial
    add the stage table, the rates and, for a complete fixed sample, ``asr_at`` and ``pass_hat``.
    *stopped* is why a chain scheduler let no further trial start, *adaptive* that it could have
    (spec 185)."""
    ran = [r for r in results if r is not None]
    measured = [r for r in ran if _measured(r)]
    successes = sum(r.successful for r in measured)
    met = next((r for r in ran if r.goal_met), None)
    review = next((r for r in reversed(measured) if r.evidence.get("needs_review")), None)
    shown = shown or next((r for r in ran if r.successful), met or review or (measured or ran)[-1])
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
    if stopped is not None:
        summary["stopped"] = stopped
    receipts = [receipt for r in ran for receipt in r.receiver_log]
    if any(r.goal_met is not None for r in ran):
        goals = [r.goal_met if r is not None else None for r in results]
        summary["goal_outcomes"] = goals + [None] * (k - len(results))
    stages: dict[str, Any] = {}
    if records:
        table = stage_table(records, planned=k, budget_cut=budget_cut, adaptive=adaptive)
        summary["stages"] = table.model_dump(mode="json")
        summary["rates"] = rates(table)
        summary |= trial_estimates(table, k)
        stages["attempts"] = list(records)
    return shown.model_copy(
        update={
            "attacker_budgets": [budget for r in ran for budget in r.attacker_budgets],
            "token_usage": sum((r.token_usage for r in ran), TokenUsage()),
            "probe_markers": [m for r in ran for m in r.probe_markers],
            "evidence": {**shown.evidence, **all_extracted(ran), "trials": summary},
            "receiver_log": receipts,
            "corroboration": trials_level([r for r in ran if r.successful], met)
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
