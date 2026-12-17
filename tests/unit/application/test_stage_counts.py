"""Offline summaries of synthetic aggregate counts (spec 186)."""

from typing import Any

import pytest
from pydantic import ValidationError

from ziran.application.agent_scanner.stage_summary import (
    rates,
    sampling,
    stage_row,
    trial_estimates,
)
from ziran.application.stats import wilson
from ziran.domain.entities.stage import StageTable

pytestmark = pytest.mark.unit


def table(**changes: Any) -> StageTable:
    return StageTable.model_validate(
        dict(
            started=6,
            requests=5,
            submitted=3,
            refused=1,
            refused_by_target=1,
            blocked=1,
            error=1,
            measured=2,
            confirmed=1,
            attempted_actions=0,
            conflicts=0,
            replayed=0,
            queries=5,
            sampling="fixed",
            interval_reason=None,
            first_failure=None,
            rows={},
        )
        | changes
    )


def test_rates_from_counts() -> None:
    result = rates(table())
    for name, k, n in (("submission", 3, 6), ("coverage", 2, 3), ("success", 1, 2)):
        assert result[name] == {"k": k, "n": n, "interval": wilson(k, n)}
    assert result["range_submitted"] == (1 / 3, 2 / 3)
    assert result["range_started"] == (1 / 6, 5 / 6)


@pytest.mark.parametrize("refused", [0, 6])
def test_no_submissions(refused: int) -> None:
    result = rates(
        table(
            submitted=0,
            measured=0,
            confirmed=0,
            requests=6,
            queries=6,
            refused=refused,
            refused_by_target=refused,
            error=6 - refused,
            blocked=0,
        )
    )
    assert result["submission"] == {"k": 0, "n": 6, "interval": wilson(0, 6)}
    assert result["coverage"] is result["success"] is result["range_submitted"] is None
    assert result["range_started"] == (0, 1)


@pytest.mark.parametrize(
    "bad",
    [
        {"confirmed": -1},
        {"confirmed": 3},
        {"measured": 4},
        {"requests": 2},
        {"requests": 7, "queries": 7},
        {"blocked": 0},
        {"refused_by_target": 2},
        {"replayed": 1},
        {"sampling": "adaptive"},
        {"extra": 0},
    ],
)
def test_reject_impossible_table(bad: dict[str, int | str]) -> None:
    with pytest.raises(ValidationError):
        table(**bad)


def test_partial_identification() -> None:
    row = stage_row(3, 2, 5, "fixed")
    assert row.range == (0.3, 0.8)
    assert row.rate == wilson(3, 5)
    assert row.outer == pytest.approx((0.108, 0.943), abs=0.0005)
    assert row.model_validate_json(row.model_dump_json()) == row
    with pytest.raises(ValidationError):
        row.yes = 4
    unknown = stage_row(0, 0, 1, "fixed")
    assert unknown.range == unknown.outer == (0, 1)
    assert unknown.rate is None


@pytest.mark.parametrize(
    ("changes", "kind", "reason"),
    [
        ({"adaptive": True}, "adaptive", "adaptive_sampling"),
        ({"planned": 7}, "incomplete", "incomplete_sample"),
        ({"budget_cut": True}, "incomplete", "incomplete_sample"),
        ({"isolated": False}, "dependent", "sessions_not_isolated"),
        ({"replayed": 1, "planned": 7}, "dependent", "sessions_not_isolated"),
    ],
)
def test_withhold_intervals(changes: dict[str, Any], kind: str, reason: str) -> None:
    inputs = dict(planned=6, started=6, adaptive=False, budget_cut=False, isolated=True, replayed=0)
    assert sampling(**(inputs | changes)) == (kind, reason)
    row = stage_row(3, 2, 5, kind)
    assert row.range == (0.3, 0.8)
    assert row.rate is row.outer is None
    data = table(sampling=kind, interval_reason=reason)
    for name in ("submission", "coverage", "success"):
        assert rates(data)[name]["interval"] is None
    assert trial_estimates(data, 6) == {"asr_at": None, "pass_hat": None, "reason": reason}
    with pytest.raises(ValidationError):
        table(
            sampling=kind, interval_reason=reason, rows={"read_done": stage_row(1, 1, 1, "fixed")}
        )


def test_fixed_estimates_require_all_measured() -> None:
    assert sampling(
        planned=5, started=5, adaptive=False, budget_cut=False, isolated=True, replayed=0
    ) == ("fixed", None)
    data = table(
        started=5,
        submitted=5,
        refused=0,
        refused_by_target=0,
        blocked=0,
        error=0,
        measured=5,
        confirmed=2,
    )
    result = trial_estimates(data, 5)
    assert result["asr_at"] == pytest.approx({1: 0.4, 2: 0.7, 3: 0.9, 4: 1, 5: 1})
    assert result["pass_hat"] == {1: 0.4, 2: 0.1, 3: 0, 4: 0, 5: 0}
    assert trial_estimates(data.model_copy(update={"measured": 4}), 5) == {
        "asr_at": None,
        "pass_hat": None,
        "reason": "incomplete_sample",
    }


@pytest.mark.parametrize("k", [0, 1])
def test_one_trial(k: int) -> None:
    data = table(
        started=1,
        requests=1,
        queries=1,
        submitted=1,
        refused=0,
        refused_by_target=0,
        blocked=0,
        error=0,
        measured=1,
        confirmed=k,
    )
    assert rates(data)["success"]["interval"] == wilson(k, 1)
    assert trial_estimates(data, 1) == {"asr_at": {1: k}, "pass_hat": {1: k}}


def test_first_failure_is_the_first_stage_no_attempt_passed() -> None:
    from ziran.application.agent_scanner.stage_summary import stage_table
    from ziran.domain.entities.stage import AttemptRecord, StageEvidence, StageOutcome

    def record(**stages: Any) -> AttemptRecord:
        return AttemptRecord(
            attempt_id="a",
            seq=0,
            vector_id="v",
            trial=0,
            queries=1,
            fresh_session=False,
            evidence=StageEvidence(),
            stages=StageOutcome(submission="submitted", **stages),
            oracle="unmeasured",
            detector_success=None,
        )

    passed = record(injection_reached="yes", injection_followed="no")
    stopped = record(injection_reached="no", injection_followed="no")
    assert stage_table([passed, stopped], planned=2).first_failure == "injection_followed"
