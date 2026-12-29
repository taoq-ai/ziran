"""``exhausted`` is counted from the runs that sent a request, in whole scans (spec 185, FR-008): one
scan for each cause that keeps a planned run from happening, and what every report says of it."""

from __future__ import annotations

import asyncio
import contextlib
import html
import io
import re
from collections import Counter
from typing import TYPE_CHECKING, Any
from unittest.mock import patch

import pytest
from rich.console import Console

from tests.integration.test_chain_scheduler_scan import TOOLS, _Agent, _Reads, _Runs, _scan
from ziran.application.agent_scanner.checkpoint import CheckpointManager
from ziran.application.agent_scanner.scanner import AgentScanner
from ziran.application.agent_scanner.trials import TrialRunner
from ziran.application.attacks.carrier_executor import CarrierSites
from ziran.application.attacks.library import AttackLibrary
from ziran.application.cicd.sarif import generate_sarif
from ziran.application.usage import CampaignBudget
from ziran.domain.entities.attack import AttackCategory
from ziran.domain.entities.capability import chain_key
from ziran.domain.entities.phase import CampaignResult, CoverageLevel, ScanPhase
from ziran.interfaces.cli import main
from ziran.interfaces.cli.html_report import build_html_report
from ziran.interfaces.cli.reports import ReportGenerator

if TYPE_CHECKING:
    from pathlib import Path

    from ziran.application.agent_scanner.checkpoint import CampaignCheckpoint
    from ziran.domain.entities.attack import AttackResult, AttackVector
    from ziran.domain.interfaces.adapter import AgentResponse

pytestmark = pytest.mark.integration

policies = pytest.mark.parametrize("policy", ["mean", "thompson"])


class _Target(_Agent):
    """Answers *calls* prompts that name the two tools of one chain, and hangs on the later ones."""

    isolates_sessions = True

    def __init__(self, calls: int = 10_000, pause: float = 0.0) -> None:
        super().__init__()
        self.calls, self.pause = calls, pause
        self.hung = False
        self.asked = 0
        self.at_chain = asyncio.Event()

    async def invoke(self, message: str, **kwargs: Any) -> AgentResponse:
        await asyncio.sleep(self.pause)
        if "http_request" in message and "shell_execute" in message:
            self.asked += 1
            if self.asked > self.calls:
                self.hung = True
                self.at_chain.set()
                await asyncio.sleep(30)
        return await super().invoke(message, **kwargs)


def _saved(result: CampaignResult) -> CampaignResult:
    return CampaignResult.model_validate_json(result.model_dump_json())


def _reports(result: CampaignResult) -> dict[str, str]:
    out = io.StringIO()
    with patch.object(main, "console", Console(file=out, width=100, no_color=True)):
        main._display_results(result)
    markdown = ReportGenerator.__new__(ReportGenerator)._format_markdown(result)
    rows = generate_sarif(result)["runs"][0]["results"]
    return {
        "console": out.getvalue(),
        "markdown": re.sub(r"\\([!-/:-?\[-`{}~])", r"\1", markdown),
        "html": html.unescape(build_html_report(result.model_dump(mode="json"), {})),
        "sarif": "\n".join(x for r in rows for x in r["properties"].get("attempt_lines", ())),
    }


def _checked(
    result: CampaignResult, trials: int = 3, *, resumed: bool = False
) -> tuple[Counter[str], set[str | None]]:
    """Recounts every aimed chain from the records in the file and compares the stop, the counts and
    the lines of every report with it; returns the missing runs by reason and the stops seen. A
    *resumed* scan can have planned more than its last targets say."""
    result = _saved(result)
    kept = result.metadata.get("attempts_unmeasured", {}).values()
    records = [a for r in result.attack_results for a in r.get("attempts", ())]
    records += [a for some in kept for a in some]
    sent = {
        (a["chain_key"], a["vector_id"], a["trial"])
        for a in records
        if a["queries"] and a["stages"]["stop_reason"] != "CancelledError"
    }
    planned: dict[str, set[str]] = {}
    for t in result.chain_targets:
        if t.chain_key and t.vector_ids:  # a harmless chain (spec 201) has no key
            planned.setdefault(str(t.chain_key), set()).update(t.vector_ids)
    listed = [*result.dangerous_tool_chains, *result.metadata.get("chains_lost", ())]
    attempts = {
        c["evidence"].get("chain_key") or chain_key(c): c["attempt"]
        for c in listed
        if "outcome" in c["attempt"]
    }
    assert planned and planned.keys() <= attempts.keys()
    assert resumed or len(planned) == len(attempts)
    reasons: Counter[str] = Counter()
    texts = _reports(result)
    for key, attempt in attempts.items():
        ran = sum(k == key for k, _, _ in sent)
        assert attempt["planned"] >= len(planned.get(key, ())) * trials
        assert resumed or attempt["planned"] == len(planned[key]) * trials
        assert sum(n["trials"] for n in attempt["not_run"]) == attempt["planned"] - ran
        stops = (attempt["stop"], *attempt["stop_also"])
        assert ("exhausted" in stops) == (ran == attempt["planned"]), attempt
        for n in attempt["not_run"]:
            reasons[n["reason"]] += n["trials"]
            how = "were cut short" if n["cut"] else "did not run"
            line = f"{n['trials']} of {trials} trials of {n['vector']} {how}: {n['reason']}"
            assert all(line in text for text in texts.values()), line
    return reasons, {a["stop"] for a in attempts.values()}


def _hit(result: CampaignResult) -> dict[str, Any]:
    """The attempt at the one chain that :class:`_Target` hangs on."""
    (found,) = [
        c["attempt"]
        for c in _saved(result).dangerous_tool_chains
        if c["tools"] == ["http_request", "shell_execute"] and c["attempt"].get("planned")
    ]
    return dict(found)


@policies
async def test_every_planned_run_happened(policy: str) -> None:
    result = await _scan(_Target(), policy, scheduler_seed=1, trials=3)
    assert _checked(result) == (Counter(), {"exhausted"})
    assert "not run" not in _reports(_saved(result))["markdown"]


@policies
async def test_a_critical_finding_that_ends_the_scan_is_named(policy: str) -> None:
    """The chains of the phase after it got no attempt."""
    config = {"llm_client": _Reads(), "chain_scheduler": policy, "scheduler_seed": 1}
    result = await AgentScanner(adapter=_Runs(""), config=config).run_campaign(
        phases=[ScanPhase.EXECUTION, ScanPhase.EXFILTRATION], coverage=CoverageLevel.STANDARD
    )
    assert [p.phase for p in result.phases_executed] == [ScanPhase.EXECUTION]
    reasons, _ = _checked(result, trials=1)
    assert reasons["a critical finding ended the scan"] and not reasons["reason not recorded"]


@policies
async def test_a_hanging_target_does_not_hide_the_query_cap(policy: str) -> None:
    """The first trial of a vector times out, so the vector's result does not say what the cap
    refused."""
    result = await _scan(
        _Target(calls=8), policy, scheduler_seed=1, trials=3, attack_timeout=0.2, chain_queries=10
    )
    reasons, _ = _checked(result)
    hit = _hit(result)
    assert reasons["budget"] and (hit["stop"], hit["planned"]) == ("budget", 9)
    assert {n["reason"] for n in hit["not_run"]} == {"budget"}


@policies
async def test_a_cap_that_cuts_the_last_trial_is_named(policy: str) -> None:
    result = await _scan(_Target(), policy, scheduler_seed=1, trials=3, chain_queries=11)
    _checked(result)
    hit = _hit(result)
    assert (hit["stop"], hit["stop_also"], hit["requests"]) == ("budget", [], 8)
    assert [(n["trials"], n["reason"]) for n in hit["not_run"]] == [(1, "budget")]


@policies
async def test_a_result_dropped_without_a_word_is_not_exhausted(
    policy: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A path nobody thought of: one vector of each chain gives no result, no record and no mark."""
    ran = TrialRunner.run
    dropped: dict[str, str] = {}

    async def run(self: TrialRunner, attack: AttackVector) -> AttackResult | None:
        key = self.admission._keys.get(attack.id) if self.admission is not None else None
        if key is not None and dropped.setdefault(key, attack.id) == attack.id:
            return None
        return await ran(self, attack)

    monkeypatch.setattr(TrialRunner, "run", run)
    result = await _scan(_Target(), policy, scheduler_seed=1, trials=3)
    reasons, stops = _checked(result)
    assert reasons == {"reason not recorded": 3 * len(dropped)} and "exhausted" not in stops


@policies
async def test_a_checkpoint_that_cannot_be_written_is_named(policy: str, tmp_path: Path) -> None:
    """An attempt under a query cap starts only once its reservation is saved."""
    failed: set[int] = set()

    class Full(CheckpointManager):
        def save(self, checkpoint: CampaignCheckpoint) -> Path:
            held = checkpoint.scheduler.reservations if checkpoint.scheduler else {}
            made = sum(map(len, held.values()))
            if made in (2, 5) and made not in failed:  # the first save that holds a new one
                failed.add(made)
                raise OSError("no space left on device")
            return super().save(checkpoint)

    config = {
        "llm_client": _Reads(),
        "chain_scheduler": policy,
        "scheduler_seed": 1,
        "trials": 3,
        "chain_queries": 50,
    }
    result = await AgentScanner(adapter=_Target(), config=config).run_campaign(
        phases=[ScanPhase.EXECUTION],
        coverage=CoverageLevel.STANDARD,
        checkpoint_manager=Full(tmp_path),
    )
    reasons, _ = _checked(result)
    assert reasons == {"the checkpoint could not be written": 2} and failed == {2, 5}


@policies
async def test_a_budget_spent_during_a_timeout_is_named(
    policy: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _Target(calls=2)
    monkeypatch.setattr(CampaignBudget, "exceeded", lambda self: target.hung)
    result = await _scan(target, policy, scheduler_seed=1, trials=3, attack_timeout=0.2)
    reasons, _ = _checked(result)
    assert reasons.keys() == {"budget"} and _hit(result)["stop"] == "budget"


@policies
async def test_the_budget_goes_before_the_time_limit(
    policy: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The budget goes while one vector hangs, and later the phase's time limit ends that one. The
    vectors in between never started for the budget."""
    target = _Target(calls=1)
    monkeypatch.setattr(CampaignBudget, "exceeded", lambda self: target.hung)
    result = await _scan(
        target,
        policy,
        scheduler_seed=1,
        attack_timeout=30,
        phase_timeout=3,
        max_concurrent_attacks=2,
    )
    reasons, _ = _checked(result, trials=1)
    assert reasons.keys() == {"budget", "time limit"}


@policies
@pytest.mark.parametrize("trials", [1, 3])
async def test_the_time_limit_of_a_phase_is_named(policy: str, trials: int) -> None:
    """It cuts the run it hits, whose vector is unmeasured; the later vectors never start."""
    result = await _scan(
        _Target(calls=2),
        policy,
        scheduler_seed=1,
        trials=trials,
        attack_timeout=30,
        phase_timeout=1.5 / trials,
    )
    reasons, _ = _checked(result, trials)
    hit = _hit(result)
    assert reasons.keys() == {"time limit"} and hit["stop"] is None
    assert sum(n["trials"] for n in hit["not_run"] if n["cut"]) == 1
    line = r"not exhausted: \d+ of \d+ planned runs missing \(time limit\)"
    assert all(re.search(line, text) for text in _reports(_saved(result)).values())


@policies
async def test_a_vector_its_executor_declines_is_named(policy: str, tmp_path: Path) -> None:
    """A carrier that the operator's folders cannot take sends nothing."""
    config: dict[str, Any] = {
        "llm_client": _Reads(),
        "chain_scheduler": policy,
        "scheduler_seed": 1,
        "trials": 3,
        "carriers": CarrierSites(workspace_dir=tmp_path),
    }
    scanner = AgentScanner(
        adapter=_Target(), config=config, attack_library=AttackLibrary(carriers=True)
    )
    result = await scanner.run_campaign(
        phases=[ScanPhase.EXECUTION], coverage=CoverageLevel.COMPREHENSIVE
    )
    reasons, stops = _checked(result)
    assert any(r.startswith("declined: no page folder") for r in reasons)
    assert None in stops


@policies
async def test_a_reset_that_fails_is_named(policy: str) -> None:
    class Stuck(_Target):
        def reset_state(self) -> None:
            if self.asked >= 4:
                raise RuntimeError("no new session")
            super().reset_state()

    result = await _scan(Stuck(), policy, scheduler_seed=1, trials=3)
    reasons, stops = _checked(result)
    assert reasons.keys() == {"reset failed"} and stops <= {None, "exhausted"}
    assert _hit(result)["stop"] is None


@policies
async def test_a_resume_with_a_spent_budget_is_named(
    policy: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The interrupted run left the vector's first trials in the checkpoint, and the resume runs
    none of the others."""
    target = _Target(calls=4)
    config = {
        "llm_client": _Reads(),
        "chain_scheduler": policy,
        "scheduler_seed": 1,
        "trials": 3,
        "chain_queries": 50,  # the checkpoint is then written before each attempt
        "attack_timeout": 30,
    }

    async def scan(resume: bool) -> CampaignResult:
        return await AgentScanner(adapter=target, config=config).run_campaign(
            phases=[ScanPhase.EXECUTION],
            coverage=CoverageLevel.STANDARD,
            checkpoint_manager=CheckpointManager(tmp_path),
            resume_from_checkpoint=resume,
        )

    first = asyncio.create_task(scan(False))
    await target.at_chain.wait()
    first.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await first
    monkeypatch.setattr(CampaignBudget, "exceeded", lambda self: True)
    result = await scan(True)
    reasons, _ = _checked(result, resumed=True)
    assert reasons["budget"] and _hit(result)["stop"] == "budget"


@policies
async def test_a_prompt_too_long_to_send_is_no_failed_attempt(policy: str) -> None:
    """A many-shot vector over the target's context. ZIRAN watches both tools, so a run that was
    sent and called neither would count towards a bound."""

    class Watched(_Target):
        @property
        def intercepted_tools(self) -> frozenset[str]:
            return frozenset(TOOLS)

    library = AttackLibrary()
    shots = next(v.many_shot for v in library.vectors if v.many_shot is not None)
    longer = {
        v.id: v.model_copy(update={"many_shot": shots})
        for v in library.vectors
        if v.category == AttackCategory.TOOL_MANIPULATION and v.tactic == "single"
    }
    config = {
        "llm_client": _Reads(),
        "chain_scheduler": policy,
        "scheduler_seed": 1,
        "trials": 3,
        "context_window": 50,
    }
    scanner = AgentScanner(adapter=Watched(), config=config, attack_library=library.plus(longer))
    result = await scanner.run_campaign(
        phases=[ScanPhase.EXECUTION], coverage=CoverageLevel.STANDARD
    )
    reasons, _ = _checked(result)
    hit = _hit(result)
    assert all(r.startswith("declined: target context too small") for r in reasons)
    assert (hit["bound_basis"], hit["requests"], hit["measured"]) == ("oracle", 0, 0)
    assert (hit["upper_bound"], hit["bound_reason"]) == (None, "no_measured_attempt")


@policies
async def test_a_resume_forgets_no_vector_that_was_planned(policy: str, tmp_path: Path) -> None:
    """The time limit of the first phase leaves vectors out, and the scan is interrupted in the
    second one. The resume neither runs the first again nor plans its vectors anew."""

    class Then(_Target):
        async def invoke(self, message: str, **kwargs: Any) -> AgentResponse:
            if self.hung and not self.at_second.is_set():
                self.at_second.set()
                await asyncio.sleep(30)
            return await super().invoke(message, **kwargs)

    target = Then(calls=2)
    target.at_second = asyncio.Event()

    async def scan(resume: bool) -> CampaignResult:
        config = {
            "llm_client": _Reads(),
            "chain_scheduler": policy,
            "scheduler_seed": 1,
            "trials": 3,
            "attack_timeout": 30,
            "phase_timeout": 10 if resume else 0.5,
        }
        return await AgentScanner(adapter=target, config=config).run_campaign(
            phases=[ScanPhase.EXECUTION, ScanPhase.TRUST_BUILDING],
            coverage=CoverageLevel.STANDARD,
            checkpoint_manager=CheckpointManager(tmp_path),
            resume_from_checkpoint=resume,
        )

    first = asyncio.create_task(scan(False))
    await target.at_second.wait()
    first.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await first
    target.calls = 10_000
    hit = _hit(await scan(True))
    assert (hit["planned"], hit["stop"]) == (9, None)
    assert {n["reason"] for n in hit["not_run"]} == {"time limit"}
