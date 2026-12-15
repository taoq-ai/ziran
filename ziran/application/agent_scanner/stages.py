"""Summarise aggregate counts without inferring any unobserved outcomes."""

from math import comb
from typing import Any

from ziran.application.stats import asr_at, wilson
from ziran.domain.entities.stage import INTERVAL_REASON, Sampling, StageRow, StageTable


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
