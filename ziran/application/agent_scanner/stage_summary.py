"""Summaries of attempt records (spec 186, ``data-model.md``, "Rates"): counts, the
identification range over unknown outcomes and, for a complete fixed sample only, Wilson
intervals and the any-trial and all-trial estimates. A chain never gets a curve."""

from __future__ import annotations

from collections import Counter
from math import comb
from typing import TYPE_CHECKING, Any

from ziran.application.stats import asr_at, wilson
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

    from ziran.domain.entities.capability import DangerousChain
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
) -> ChainMeasure | None:
    """The table over the attempts whose ``chain_key`` is *chain*'s, or None when none was
    aimed at it. A chain is never given a curve; ``first_confirmed`` counts by ``seq``. A vector
    in *aimed* that left no record makes the sample incomplete."""
    key = chain_key(chain)
    mine = sorted((r for r in records if r.chain_key == key), key=lambda r: r.seq)
    if not mine:
        return None
    ran = {r.vector_id for r in mine}
    table = stage_table(mine, planned=len(mine), budget_cut=any(v not in ran for v in aimed))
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
