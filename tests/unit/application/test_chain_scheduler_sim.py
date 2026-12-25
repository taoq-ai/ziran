"""The scheduler policies on synthetic chains (spec 185, contracts/simulation.md).

Every rate is made up; no agent or model is involved. ``benchmarks/chain_schedule.py`` holds the
simulation, whose rankings are the real ``replan``'s; here it runs on fewer worlds.
"""

from __future__ import annotations

import statistics
from typing import Any

import pytest

from benchmarks.chain_schedule import UNIT, A, B, C, Case, D, fast, paired, passed
from benchmarks.chain_schedule import run as simulate

pytestmark = pytest.mark.unit

WORLDS = range(2000)
FEW = range(300)  # for a row that is printed and not asserted


def confirmed(policy: str, case: Case = C, worlds: range = WORLDS) -> list[int]:
    """High-rate chains confirmed per world, of 4: 36 attempts, results at each phase's end."""
    return [x.high for x in simulate(policy, case, UNIT, worlds)]


@pytest.fixture(scope="module", autouse=True)
def _fast() -> Any:
    with fast():
        yield


@pytest.fixture(scope="module")
def base() -> dict[str, list[int]]:
    return {policy: confirmed(policy) for policy in ("legacy", "uniform")}


def _table(case: str, runs: dict[str, list[int]], base: dict[str, list[int]]) -> None:
    for name, run in runs.items():
        row = [f"{case} {name:8} {statistics.fmean(run):.3f} of 4, {len(run)} worlds"]
        for other, theirs in base.items():
            row.append("{}: {:+.3f} ({:.3f})".format(other, *paired(run, theirs[: len(run)])))
        print("; ".join(row))


def test_stage_outcomes_help_the_mean(base: dict[str, list[int]]) -> None:
    runs = {"mean": confirmed("mean", A), "thompson": confirmed("thompson", A, FEW)}
    _table("A", runs, base)
    for other in base.values():
        gain, error = paired(runs["mean"], other)
        assert gain - 1.96 * error > 0


def test_a_mostly_right_prior_helps_both(base: dict[str, list[int]]) -> None:
    runs = {p: confirmed(p, B) for p in ("mean", "thompson")}
    _table("B", runs, base)
    for run in runs.values():
        for other in base.values():
            gain, error = paired(run, other)
            assert gain > 3 * error


def test_without_information_nothing_is_gained(base: dict[str, list[int]]) -> None:
    runs = {p: confirmed(p, C) for p in ("mean", "thompson")}
    _table("C", runs, base)
    assert runs["mean"] == base["legacy"]
    gain, error = paired(runs["thompson"], base["legacy"])
    assert gain - 1.96 * error > -0.10 and gain + 1.96 * error < 0.10


def test_labels_independent_of_the_truth_are_printed_only(base: dict[str, list[int]]) -> None:
    _table("D", {p: confirmed(p, D, FEW) for p in ("mean", "thompson")}, base)


def test_another_execution_order_gives_equal_counts() -> None:
    runs = [(p, case) for case in (A, B, C) for p in ("mean", "thompson")]
    first = {run: confirmed(*run, range(50)) for run in runs}
    assert {run: confirmed(*run, range(50)) for run in reversed(runs)} == first
    passed.cache_clear()  # and one policy alone, on a cold tape
    assert confirmed("thompson", A, range(50)) == first["thompson", A]


def test_worlds_do_not_mix() -> None:
    few = range(20)
    for policy in ("legacy", "mean", "thompson"):
        alone = [n for w in few for n in confirmed(policy, A, range(w, w + 1))]
        assert alone == confirmed(policy, A, few)
