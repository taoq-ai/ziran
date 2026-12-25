"""``ziran scan --chain-scheduler`` and its limits (spec 185, FR-001 and FR-012): what is refused
before the target loads, what a resume refuses, and the preview of a whole scan."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from tests.integration.test_chain_rungs_scan import _Shared, _Target
from tests.integration.test_chain_scheduler_scan import _Reads
from tests.unit.application.test_exploit_prior import _artifact
from ziran.application.agent_scanner.checkpoint import CampaignCheckpoint, CheckpointManager
from ziran.application.agent_scanner.exploit_prior import read_prior
from ziran.domain.ports.prior_source import PriorSource
from ziran.interfaces.cli import main

if TYPE_CHECKING:
    from pathlib import Path

    from click.testing import Result

    from tests.integration.test_chain_scheduler_scan import _Agent

pytestmark = pytest.mark.integration

LIMITED = ("--chain-scheduler", "mean", "--trials", "3", "--stop-below", "0.05")


def _scan(folder: Path, *args: str, agent: _Agent | None = None) -> Result:
    """One scan by the command. Without an *agent* none may load."""
    base = ["scan", "--framework", "langchain", "--agent-path", str(folder)]
    base += ["--output", str(folder)]
    base += ["--phases", "execution", "--llm-model", "gpt-4o", "--tools", "live"]
    loads: dict[str, Any] = (
        {"side_effect": AssertionError("an agent loaded")}
        if agent is None
        else {"return_value": agent}
    )
    with (
        patch.object(main, "load_agent_adapter", **loads),
        patch("ziran.infrastructure.llm.create_llm_client", return_value=_Reads()),
    ):
        return CliRunner(env={"COLUMNS": "400"}).invoke(main.cli, [*base, *args])


def _result(folder: Path) -> dict[str, Any]:
    (path,) = folder.glob("campaign_*_report.json")
    return dict(json.loads(path.read_text()))


@pytest.mark.parametrize(
    ("args", "said"),
    [
        (("--stop-below", "0.1"), "--stop-below needs --chain-scheduler mean or thompson"),
        (("--chain-queries", "9"), "--chain-queries needs --chain-scheduler mean or thompson"),
        (
            ("--chain-scheduler", "legacy", "--chain-queries", "9"),
            "--chain-queries needs --chain-scheduler mean or thompson",
        ),
        *(
            (("--chain-scheduler", "mean", "--stop-below", x), "'--stop-below': give a rate above")
            for x in ("0", "1", "-0.1", "1.5", "nan", "inf")
        ),
        *(
            (("--chain-scheduler", "mean", "--chain-queries", x), "'--chain-queries'")
            for x in ("0", "-1", "1.5", "many")
        ),
        (("--chain-scheduler", "ucb"), "'ucb' is not one of 'legacy', 'mean', 'thompson'"),
        (("--chain-scheduler", "mean", "--scheduler-seed", "x"), "'--scheduler-seed'"),
    ],
)
def test_a_wrong_setting_is_refused_before_the_target_loads(
    tmp_path: Path, args: tuple[str, ...], said: str
) -> None:
    result = _scan(tmp_path, *args)
    assert result.exit_code == 2 and said in result.output, result.output
    assert "an agent loaded" not in result.output


def test_the_plan_is_printed_and_the_settings_reach_the_result(tmp_path: Path) -> None:
    """US2 scenario 8 on a whole scan: 12 attempts give 0.221, and 0.05 needs 59."""
    args = (*LIMITED, "--chain-queries", "12", "--scheduler-seed", "7")
    done = _scan(tmp_path, *args, agent=_Target())
    assert done.exit_code == 0, done.output
    plan = "scheduler mean v1, seed 7, model shape nested, trials 3, stop below 0.05"
    assert f"{plan}, at most 12 queries per chain" in done.output
    assert "2 chains targeted, 2 found (analysis complete); basis oracle for 2" in done.output
    assert "--chain-queries 12 guarantees 12 of 27 planned attempts at 1 chain" in done.output
    assert "tightest 95% bound 0.221 if all 12 are measured in fresh sessions" in done.output
    assert "--stop-below 0.05 needs 59 measured attempts per chain: it will not" in done.output
    assert "assumes: every chain stays eligible" in done.output
    kept = _result(tmp_path)["metadata"]["scheduler"]
    assert (kept["policy"], kept["seed"], kept["trials"]) == ("mean", 7, 3)
    assert (kept["stop_below"], kept["chain_queries"]) == (0.05, 12)


def test_a_target_with_one_session_is_promised_no_bound(tmp_path: Path) -> None:
    done = _scan(tmp_path, *LIMITED, agent=_Shared())
    assert "2 chains cannot earn a bound: sessions_not_isolated" in done.output
    assert "0.05 needs" not in done.output


@pytest.mark.parametrize("args", [(), ("--chain-scheduler", "legacy", "--scheduler-seed", "3")])
def test_without_a_scheduler_nothing_is_added(tmp_path: Path, args: tuple[str, ...]) -> None:
    done = _scan(tmp_path, *args, agent=_Target())
    assert done.exit_code == 0, done.output
    assert " targeted, " not in done.output and "scheduler" not in _result(tmp_path)["metadata"]


class _Prior(PriorSource):
    """What ``--extension prior=`` names."""

    name = "own"

    def load(self) -> bytes:
        return json.dumps(_artifact()).encode()


def _checkpoint(folder: Path, **scheduler: Any) -> CampaignCheckpoint:
    settings = {"policy": "mean", "seed": 7, "trials": 3, "stop_below": 0.05} | scheduler
    held = CampaignCheckpoint.model_validate(
        {"campaign_id": "campaign_1", "scheduler": settings, "chain_targets": []}
    )
    CheckpointManager(folder).save(held)
    return held


@pytest.mark.parametrize(
    ("args", "option", "was", "now"),
    [
        ((), "--chain-scheduler", "'mean'", "'legacy'"),
        ((*LIMITED, "--scheduler-seed", "8"), "--scheduler-seed", "7", "8"),
        ((*LIMITED, "--stop-below", "0.1"), "--stop-below", "0.05", "0.1"),
        ((*LIMITED, "--chain-queries", "9"), "--chain-queries", "None", "9"),
        ((*LIMITED, "--trials", "2"), "--trials", "3", "2"),
    ],
)
def test_a_resume_with_other_settings_is_refused_before_the_target_loads(
    tmp_path: Path, args: tuple[str, ...], option: str, was: str, now: str
) -> None:
    _checkpoint(tmp_path)
    result = _scan(tmp_path, "--resume", *args)
    assert result.exit_code == 1, result.output
    assert f"({option}): {was}, now {now}. Resume with the settings" in result.output
    assert "an agent loaded" not in result.output


def test_a_resume_with_the_same_settings_goes_on(tmp_path: Path) -> None:
    _checkpoint(tmp_path)
    done = _scan(tmp_path, "--resume", *LIMITED, agent=_Target())
    assert done.exit_code == 0, done.output
    assert "Resuming from checkpoint" in done.output and "scheduler mean v1, seed 7" in done.output


@pytest.mark.parametrize(("cap", "held"), [(12, 13), (5, 9)], ids=["value raised", "cap lowered"])
def test_an_open_reservation_above_the_cap_resumes(tmp_path: Path, cap: int, held: int) -> None:
    args = (*LIMITED, "--chain-queries", str(cap), "--scheduler-seed", "7")
    assert _scan(tmp_path, *args, agent=_Target()).exit_code == 0
    keys = _result(tmp_path)["metadata"]["scheduler"]["basis"]
    open_now = {key: {"execution/0/v#0": held} for key in keys}
    stored = _checkpoint(tmp_path, chain_queries=cap, reservations=open_now)
    stored.chain_targets = None  # plan them anew
    CheckpointManager(tmp_path).save(stored)
    done = _scan(tmp_path, "--resume", *args, agent=_Target())
    assert done.exit_code == 0, done.output
    assert f"--chain-queries {cap} covers no attempt at " in done.output


@pytest.mark.parametrize("args", [(), LIMITED])
def test_a_checkpoint_that_contradicts_itself_ends_before_the_target_loads(
    tmp_path: Path, args: tuple[str, ...]
) -> None:
    held = _checkpoint(tmp_path)
    held.attack_results = [{"vector_id": "v"}]
    if not args:
        held.scheduler = None
    CheckpointManager(tmp_path).save(held)
    result = _scan(tmp_path, "--resume", *args)
    assert result.exit_code == 1, result.output
    assert "Error: Failed to load checkpoint from" in result.output


@pytest.mark.parametrize("known", [True, False])
def test_the_prior_of_an_extension_is_compared_once_it_is_loaded(
    tmp_path: Path, known: bool
) -> None:
    prior = read_prior(_Prior().load(), "own")
    _checkpoint(tmp_path, prior_sha256=prior.sha256 if known else None)
    named = f"prior={__name__}:_Prior"
    done = _scan(tmp_path, "--resume", *LIMITED, "--extension", named, agent=_Target())
    assert (done.exit_code == 0) == known, done.output
    if not known:
        assert "different chain scheduler prior (--exploit-prior)" in done.output
