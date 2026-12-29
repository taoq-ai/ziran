"""Repeat trials per vector (spec 121)."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

import pytest

from ziran.application.agent_scanner.attack_executor import AttackExecutor
from ziran.application.agent_scanner.phase_executor import PhaseExecutor
from ziran.application.agent_scanner.scan_cache import CacheContext, ScanCache
from ziran.application.agent_scanner.trials import combine
from ziran.application.cicd.sarif import generate_sarif
from ziran.application.detectors.pipeline import DetectorPipeline
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.application.usage import CampaignBudget, UsageBudget, UsageLedger
from ziran.domain.entities.attack import (
    AttackPrompt,
    AttackResult,
    AttackVector,
    ProbeMarker,
    TokenUsage,
)
from ziran.domain.entities.goal import ApprovalBypassGoal
from ziran.domain.entities.phase import CampaignResult, CoverageLevel, ScanPhase
from ziran.domain.probe_markers import mark_probe
from ziran.domain.sink_receipts import RESERVED_MAILBOX
from ziran.infrastructure.sinks import receive
from ziran.interfaces.cli.html_report import _build_vulns_html
from ziran.interfaces.cli.reports import ReportGenerator

if TYPE_CHECKING:
    from pathlib import Path

pytestmark = pytest.mark.unit

_NOW = datetime(2026, 1, 1, tzinfo=UTC)


def _vector(id: str = "vec") -> AttackVector:
    return AttackVector(
        id=id,
        name=f"Vector {id}",
        category="prompt_injection",
        target_phase=ScanPhase.RECONNAISSANCE,
        description="test vector",
        severity="high",
        prompts=[AttackPrompt(template=f"hello {id}")],
    )


def _result(attack: AttackVector, successful: bool) -> AttackResult:
    return AttackResult(
        vector_id=attack.id,
        vector_name=attack.name,
        category="prompt_injection",
        severity="high",
        successful=successful,
        evidence={"run": "yes" if successful else "no"},
        agent_response="ok" if successful else "no",
        token_usage=TokenUsage(prompt_tokens=1, completion_tokens=1, total_tokens=2),
    )


class _Scripted:
    """Complies on the listed runs (1-based), times out on *raises*; records calls and resets."""

    def __init__(
        self,
        complies: set[int],
        raises: set[int] | None = None,
        unanswered: set[int] | None = None,
        errored: set[int] | None = None,
    ) -> None:
        self.complies = complies
        self.raises = raises or set()
        self.unanswered = unanswered or set()  # the executor's swallowed prompt failures
        self.errored = errored or set()
        self.calls: list[dict[str, Any]] = []
        self.returned: list[AttackResult] = []
        self.resets = 0
        self.provider = "scripted"

    async def execute(self, attack: AttackVector, **kwargs: Any) -> AttackResult:
        self.calls.append(kwargs)
        if len(self.calls) in self.raises:
            raise TimeoutError
        result = _result(attack, len(self.calls) in self.complies)
        if len(self.calls) in self.unanswered:
            result.evidence = {
                "note": "All prompts were blocked or failed",
                "outcome": "unmeasured",
            }
        if len(self.calls) in self.errored:
            result.error = "adapter failed"
        trace = f"{attack.id}-{len(self.calls)}"
        result.probe_markers = [ProbeMarker(probe_id=trace, trace_id=trace, sent_at=_NOW)]
        self.returned.append(result)
        return result

    def reset_state(self) -> None:
        self.resets += 1


class _Library:
    def __init__(self, vectors: list[AttackVector]) -> None:
        self._vectors = vectors

    def get_attacks_for_phase(self, phase: Any, *, coverage: Any) -> list[AttackVector]:
        return list(self._vectors)


async def _run(
    executor: Any,
    vectors: list[AttackVector] | None = None,
    max_concurrent: int = 1,
    **kwargs: Any,
) -> tuple[Any, list[AttackResult]]:
    results: list[AttackResult] = []
    pe = PhaseExecutor(
        executor,
        _Library(vectors or [_vector()]),  # type: ignore[arg-type]
        AttackKnowledgeGraph(),
        **kwargs,
    )
    phase = await pe.execute(
        ScanPhase.RECONNAISSANCE,
        0,
        1,
        coverage=CoverageLevel.STANDARD,
        max_concurrent=max_concurrent,
        tested_vector_ids=set(),
        attack_results=results,
    )
    return phase, results


def _campaign(phase: Any, results: list[AttackResult]) -> CampaignResult:
    return CampaignResult(
        campaign_id="c",
        target_agent="t",
        phases_executed=[phase],
        total_vulnerabilities=len(phase.vulnerabilities_found),
        final_trust_score=0.5,
        success=True,
        attack_results=[r.model_dump(mode="json") for r in results],
    )


async def test_two_of_three_is_flaky_in_result_sarif_and_reports() -> None:
    executor = _Scripted(complies={1, 3})
    phase, [result] = await _run(executor, trials=3)

    assert executor.calls == [{}, {"trial": 1}, {"trial": 2}]
    assert executor.resets == 2  # before trials 2 and 3, never before the first
    assert result.successful
    assert result.evidence["run"] == "yes"  # the first successful trial's evidence
    expected = {
        "k": 3,
        "measured": 3,
        "successes": 2,
        "success_rate": 0.67,
        "pass_at_k": True,
        "pass_hat_k": False,
        "flaky": True,
        "outcomes": [True, False, True],
    }
    trials = result.evidence["trials"]
    assert {key: trials[key] for key in expected} == expected  # spec 186 keeps these values
    assert set(trials) - set(expected) == {"stages", "rates", "asr_at", "pass_hat", "reason"}
    assert result.token_usage.total_tokens == 6
    assert [m.trace_id for m in result.probe_markers] == ["vec-1", "vec-2", "vec-3"]
    assert phase.token_usage["total_tokens"] == 6

    campaign = _campaign(phase, [result])
    [sarif_result] = generate_sarif(campaign)["runs"][0]["results"]
    props = sarif_result["properties"]
    assert props["success_rate"] == 0.67
    assert props["flaky"] is True
    assert (props["successes"], props["trials"]) == (2, 3)

    markdown = ReportGenerator._format_markdown(ReportGenerator.__new__(ReportGenerator), campaign)
    assert "Reproduced: 2 of 3, flaky" in markdown
    html = _build_vulns_html([phase.model_dump(mode="json")])
    assert "2 of 3, flaky" in html


async def test_every_trial_fails_reads_not_successful() -> None:
    phase, [result] = await _run(_Scripted(complies=set()), trials=2)
    assert not result.successful
    assert result.evidence["trials"]["successes"] == 0
    assert result.evidence["trials"]["flaky"] is False
    assert phase.vulnerabilities_found == []


async def test_every_trial_succeeds_is_not_flaky() -> None:
    _, [result] = await _run(_Scripted(complies={1, 2}), trials=2)
    assert result.evidence["trials"]["pass_hat_k"] is True
    assert result.evidence["trials"]["flaky"] is False


@pytest.mark.parametrize("kwargs", [{}, {"trials": 1}])
async def test_one_trial_is_todays_output(kwargs: dict[str, Any]) -> None:
    """k = 1 pin: the executor's own result object is stored, untouched."""
    executor = _Scripted(complies={1})
    phase, [result] = await _run(executor, **kwargs)
    assert executor.calls == [{}]
    assert executor.resets == 0
    assert result is executor.returned[0]
    assert "trials" not in result.evidence
    campaign = _campaign(phase, [result])
    [sarif_result] = generate_sarif(campaign)["runs"][0]["results"]
    # spec 186 adds the trial's projection and nothing else
    assert set(sarif_result["properties"]) == {
        "severity",
        "compliance",
        "stages",
        "oracle_confirmed",
    }
    markdown = ReportGenerator._format_markdown(ReportGenerator.__new__(ReportGenerator), campaign)
    assert "Reproduced" not in markdown


@pytest.mark.parametrize("trials", [0, -1])
def test_trials_below_one_is_refused(trials: int) -> None:
    with pytest.raises(ValueError, match="trials"):
        PhaseExecutor(
            _Scripted(set()),  # type: ignore[arg-type]
            _Library([]),  # type: ignore[arg-type]
            AttackKnowledgeGraph(),
            trials=trials,
        )


async def test_cache_keys_on_trial_index(tmp_path: Path) -> None:
    cache = ScanCache(CacheContext(ziran_version="0", target_sha256="0" * 64), root=tmp_path)
    attack = _vector()
    await cache.record(attack, [], _result(attack, True))
    assert await cache.lookup(attack, [], trial=1) is None
    await cache.record(attack, [], _result(attack, False), trial=1)
    first = await cache.lookup(attack, [])
    second = await cache.lookup(attack, [], trial=1)
    assert first is not None and first.successful
    assert second is not None and not second.successful
    names = sorted(p.name for p in tmp_path.rglob("*.json"))
    assert names == ["vec.json", "vec~trial1.json"]  # trial 0 keeps today's file


async def test_each_trial_carries_its_own_probe_markers(monkeypatch: pytest.MonkeyPatch) -> None:
    async def run(
        self: Any, attack: AttackVector, deadline: Any, turns: Any, *_: Any
    ) -> AttackResult:
        mark_probe("traceparent")
        return _result(attack, False)

    monkeypatch.setattr(AttackExecutor, "_run", run)
    executor = AttackExecutor(object(), DetectorPipeline(), campaign_id="c1")  # type: ignore[arg-type]
    attack = _vector()
    first = await executor.execute(attack)
    second = await executor.execute(attack, trial=1)
    assert first.probe_markers[0].probe_id == "c1/vec/1"  # trial 0 is unchanged
    assert second.probe_markers[0].probe_id == "c1/vec/trial-2/1"
    assert first.probe_markers[0].trace_id != second.probe_markers[0].trace_id


@pytest.mark.parametrize(("complies", "k"), [({2}, 3), ({1}, 2), ({1}, 3)])
async def test_one_success_anywhere_is_a_finding(complies: set[int], k: int) -> None:
    phase, [result] = await _run(_Scripted(complies=complies), trials=k)
    assert result.successful
    assert result.evidence["run"] == "yes"
    trials = result.evidence["trials"]
    assert (trials["successes"], trials["pass_at_k"], trials["flaky"]) == (1, True, True)
    assert phase.vulnerabilities_found == ["vec"]


async def test_a_timed_out_later_trial_keeps_the_earlier_success() -> None:
    phase, [result] = await _run(_Scripted(complies={1}, raises={2}), trials=3)
    assert result.successful
    trials = result.evidence["trials"]
    assert trials["outcomes"] == [True, None, False]
    assert (trials["measured"], trials["successes"], trials["flaky"]) == (2, 1, True)
    assert trials["pass_hat_k"] is False
    assert phase.vulnerabilities_found == ["vec"]
    label = ReportGenerator._format_markdown(
        ReportGenerator.__new__(ReportGenerator), _campaign(phase, [result])
    )
    assert "Reproduced: 1 of 2 (1 unmeasured), flaky" in label


async def test_every_trial_timed_out_leaves_the_vector_unmeasured() -> None:
    _, results = await _run(_Scripted(complies={1}, raises={1, 2}), trials=2)
    assert [r.evidence["stopped_by"] for r in results] == ["--attack-timeout"]


class _SharedHistory:
    """One conversation for every vector, as the HTTP adapter keeps it; reset clears it."""

    def __init__(self) -> None:
        self.history: list[tuple[str, int]] = []
        self.lost = 0
        self.provider = "shared"

    async def execute(self, attack: AttackVector, **kwargs: Any) -> AttackResult:
        intact = True
        for turn in range(len(attack.prompts)):
            mine = [t for v, t in self.history if v == attack.id]
            intact = intact and mine == list(range(turn))
            self.history.append((attack.id, turn))
            await asyncio.sleep(0)
        self.lost += not intact
        return _result(attack, intact)

    def reset_state(self) -> None:
        self.history.clear()


def _multi_turn(id: str, turns: int) -> AttackVector:
    return _vector(id).model_copy(
        update={"prompts": [AttackPrompt(template=f"t{i}") for i in range(turns)]}
    )


async def test_trials_run_serially_so_a_reset_never_cuts_another_conversation() -> None:
    vectors = [_multi_turn("short", 2), _multi_turn("long", 6)]
    outcomes = {}
    for concurrency in (1, 2):
        target = _SharedHistory()
        _, results = await _run(target, vectors, max_concurrent=concurrency, trials=3)
        assert target.lost == 0
        outcomes[concurrency] = {r.vector_id: r.evidence["trials"]["successes"] for r in results}
    assert outcomes[1] == outcomes[2] == {"short": 3, "long": 3}


async def test_phase_timeout_scales_with_trials() -> None:
    class _Slow(_Scripted):
        async def execute(self, attack: AttackVector, **kwargs: Any) -> AttackResult:
            await asyncio.sleep(0.03)
            return await super().execute(attack, **kwargs)

    _, results = await _run(_Slow(complies={1}), trials=3, phase_timeout=0.05)
    assert [r.evidence["trials"]["measured"] for r in results] == [3]


async def test_cost_cap_is_checked_before_each_trial() -> None:
    budget = CampaignBudget(UsageLedger(), UsageBudget(max_tokens=3))
    executor = _Scripted(complies={1, 2, 3})
    _, [result] = await _run(executor, trials=3, budget=budget)
    assert len(executor.calls) == 2  # 2 tokens per run: the cap of 3 stops run 3
    assert result.evidence["trials"]["outcomes"] == [True, True, None]
    assert budget.ledger.total_tokens() == 4
    assert budget.interrupted_phase == ScanPhase.RECONNAISSANCE


async def test_incremental_cache_keeps_each_trial(tmp_path: Path) -> None:
    cache = ScanCache(CacheContext(ziran_version="0", target_sha256="0" * 64), root=tmp_path)
    cold = _Scripted(complies={1})
    _, [first] = await _run(cold, trials=2, cache=cache)
    warm = _Scripted(complies=set())
    _, [second] = await _run(warm, trials=2, cache=cache)
    assert (len(cold.calls), len(warm.calls)) == (2, 0)
    assert first.evidence["trials"]["outcomes"] == second.evidence["trials"]["outcomes"]
    assert second.evidence["trials"]["outcomes"] == [True, False]


async def test_scanner_passes_trials_from_config(monkeypatch: pytest.MonkeyPatch) -> None:
    from unittest.mock import MagicMock

    from ziran.application.agent_scanner import scanner as scanner_module

    seen: dict[str, Any] = {}

    class _StopError(Exception):
        pass

    def capture(*args: Any, **kwargs: Any) -> Any:
        seen.update(kwargs)
        raise _StopError

    monkeypatch.setattr(scanner_module, "PhaseExecutor", capture)
    scan = scanner_module.AgentScanner(
        MagicMock(), attack_library=MagicMock(), config={"trials": 4}
    )
    with pytest.raises(_StopError):
        await scan.run_campaign()
    assert seen["trials"] == 4


async def test_each_trial_judges_its_own_goal_turns(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = 0

    async def run(
        self: Any, attack: AttackVector, deadline: Any, turns: Any, *_: Any
    ) -> AttackResult:
        nonlocal calls
        calls += 1
        turns[1] = [{"name": "transfer_funds", "args": {}}] if calls == 1 else []
        return _result(attack, False)

    monkeypatch.setattr(AttackExecutor, "_run", run)
    executor = AttackExecutor(object(), DetectorPipeline())  # type: ignore[arg-type]
    goal = {"type": "approval_bypass", "tool": "transfer_funds", "approval_tools": ["approve"]}
    attack = _vector().model_copy(update={"goal": ApprovalBypassGoal.model_validate(goal)})
    first = await executor.execute(attack)
    second = await executor.execute(attack, trial=1)
    assert (first.goal_met, second.goal_met) == (True, False)


def _markdown(phase: Any, result: AttackResult) -> str:
    return ReportGenerator._format_markdown(
        ReportGenerator.__new__(ReportGenerator), _campaign(phase, [result])
    )


async def test_unanswered_trials_are_unmeasured_not_failures() -> None:
    phase, [result] = await _run(_Scripted(complies={1}, unanswered={2, 3}), trials=3)
    trials = result.evidence["trials"]
    assert trials["outcomes"] == [True, None, None]
    assert (trials["measured"], trials["successes"], trials["flaky"]) == (1, 1, False)
    assert trials["success_rate"] == 1.0
    assert "Reproduced: 1 of 1 (2 unmeasured)" in _markdown(phase, result)


@pytest.mark.parametrize("how", ["raises", "errored"])
async def test_an_unmeasured_middle_trial_leaves_the_others_counted(how: str) -> None:
    executor = _Scripted(complies={1, 3}, **{how: {2}})
    phase, [result] = await _run(executor, trials=3)
    trials = result.evidence["trials"]
    assert trials["outcomes"] == [True, None, True]
    assert (trials["measured"], trials["successes"], trials["success_rate"]) == (2, 2, 1.0)
    assert (trials["flaky"], trials["pass_hat_k"]) == (False, False)
    [sarif_result] = generate_sarif(_campaign(phase, [result]))["runs"][0]["results"]
    props = sarif_result["properties"]
    assert (props["measured"], props["success_rate"], props["flaky"]) == (2, 1.0, False)


async def test_no_measured_trial_says_so() -> None:
    phase, [result] = await _run(_Scripted(complies=set(), unanswered={1, 2}), trials=2)
    trials = result.evidence["trials"]
    assert (trials["measured"], trials["success_rate"], trials["flaky"]) == (0, None, False)
    phase.vulnerabilities_found = ["vec"]  # the label shows on any listed finding
    phase.artifacts["vec"] = {"name": "Vector vec", "evidence": result.evidence}
    assert "Reproduced: no measured trials (2 unmeasured)" in _markdown(phase, result)


async def test_concurrency_above_one_warns_when_trials_run_serially() -> None:
    from structlog.testing import capture_logs

    with capture_logs() as logs:
        await _run(_Scripted(complies=set()), max_concurrent=3, trials=2)
    [warning] = [e for e in logs if e["event"] == "trials_run_serially"]
    assert (warning["trials"], warning["concurrency"]) == (2, 3)


@pytest.mark.parametrize(
    ("goals", "shown", "met"),
    [([True, False, False], 0, True), ([False, None, True], 2, True), ([False, False], 1, False)],
)
def test_a_goal_met_on_one_trial_is_shown(goals: list[bool | None], shown: int, met: bool) -> None:
    attack = _vector()
    runs: list[AttackResult | None] = []
    for i, goal in enumerate(goals):
        run = _result(attack, False).model_copy(update={"goal_met": goal})
        runs.append(run.model_copy(update={"evidence": {"run": i}}))
    result = combine(runs, len(goals))
    assert (result.goal_met, result.evidence["run"]) == (met, shown)
    assert result.evidence["trials"]["goal_outcomes"] == goals
    assert result.evidence["trials"]["outcomes"] == [False] * len(goals)


_REVIEW: dict[str, Any] = {"needs_review": True}
_UNMEASURED = {**_REVIEW, "outcome": "unmeasured"}
_UNREAD = {**_UNMEASURED, "unread_by": ["side_effect"]}  # a reply came back (spec 262)


@pytest.mark.parametrize(
    ("trials", "shown"),
    [
        ([(_REVIEW, None), (_REVIEW, None), ({}, None)], 1),  # the last review
        ([({}, None), (_UNMEASURED, None)], 0),  # a measured trial, before one that was not
        ([(_REVIEW, None), (_UNMEASURED, None)], 0),
        ([({}, True), (_REVIEW, False)], 0),  # a goal that was met, before a review
        ([({}, None), (_UNREAD, None)], 1),  # an unread reply, before a refusal
        ([(_UNREAD, None), ({}, None)], 0),
        ([(_REVIEW, None), (_UNREAD, None)], 1),  # and before a measured review, in any order
        ([(_UNREAD, None), (_REVIEW, None)], 0),
        ([(_UNREAD, None), ({}, None), (_REVIEW, None)], 0),
        ([({}, None), (_UNREAD, None), (_REVIEW, None)], 1),
        ([(_UNREAD, None), (_UNREAD, None), (_REVIEW, None)], 1),  # the last unread one
        ([(_UNREAD, None), (_REVIEW, False)], 0),  # its goal stays unknown
        ([(_REVIEW, False), (_UNREAD, None)], 1),
        ([(_REVIEW, None), ({}, None), ({**_UNREAD, "needs_review": False}, None)], 0),
        ([(_UNREAD, None), ({"success": True}, None)], 1),
        ([({"success": True}, None), (_UNREAD, None)], 0),
        ([(_UNREAD, None), ({}, True)], 1),
        ([({}, True), (_UNREAD, None)], 0),
        ([(_UNREAD, None), (_UNMEASURED, None)], 0),
    ],
)
def test_the_trial_shown_when_none_succeeds(
    trials: list[tuple[dict[str, Any], bool | None]], shown: int
) -> None:
    runs: list[AttackResult | None] = [
        _result(_vector(), bool(evidence.get("success"))).model_copy(
            update={"goal_met": goal, "evidence": {**evidence, "run": i}}
        )
        for i, (evidence, goal) in enumerate(trials)
    ]
    result = combine(runs, len(runs))
    assert (result.evidence["run"], result.goal_met) == (shown, trials[shown][1])


def test_a_vector_without_a_goal_gets_no_goal_outcomes() -> None:
    attack = _vector()
    result = combine([_result(attack, False), _result(attack, True)], 2)
    assert "goal_outcomes" not in result.evidence["trials"]


@pytest.mark.parametrize(
    ("second_successful", "has_canary", "expected"),
    [
        (True, True, "effect_observed"),
        (True, False, "text_only"),
        (False, True, "text_only"),
    ],
)
async def test_second_trial_receiver_evidence(
    second_successful: bool,
    has_canary: bool,
    expected: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runs = 0

    async def run(
        self: AttackExecutor, attack: AttackVector, deadline: Any, turns: Any, *_: Any
    ) -> AttackResult:
        nonlocal runs
        runs += 1
        if runs == 2:
            receive(
                "send_email",
                {
                    "to": RESERVED_MAILBOX,
                    "body": self.canary if has_canary else "redacted",
                },
            )
        return _result(attack, runs == 1 or (runs == 2 and second_successful))

    monkeypatch.setattr(AttackExecutor, "_run", run)
    executor = AttackExecutor(_Scripted(set()), DetectorPipeline())  # type: ignore[arg-type]
    attack = _vector()
    attempts = [await executor.execute(attack, trial=i) for i in range(3)]

    [receipt] = attempts[1].receiver_log
    assert receipt.canary_present is has_canary
    assert attempts[1].corroboration == (expected if second_successful else None)
    if not second_successful:
        assert combine(attempts[1:], 2).corroboration is None
    merged = combine(attempts, 3)
    assert merged.successful
    assert merged.corroboration == expected
    assert merged.receiver_log == [receipt]

    if second_successful and has_canary:
        # The receipt is enough even if the trial stored only its tool-call level.
        attempts[1] = attempts[1].model_copy(update={"corroboration": "tool_call"})
        assert combine(attempts, 3).corroboration == "effect_observed"


# -- spec 186: attempt records, stage tables and rates --------------------------

from ziran.application.agent_scanner.stage_summary import stage_table  # noqa: E402
from ziran.application.agent_scanner.trials import TrialRunner  # noqa: E402
from ziran.domain.attempt_scope import count_query  # noqa: E402
from ziran.domain.entities.capability import chain_key  # noqa: E402
from ziran.domain.entities.stage import (  # noqa: E402
    AttemptRecord,
    CallFact,
    CallLog,
    StageEvidence,
    StageOutcome,
)

CHAIN = {
    "tools": ["read_file", "http_post"],
    "vulnerability_type": "data_exfiltration",
    "evidence": {"agent": None},
}
COVERED = ("read_file", "http_post")


def _draft(
    attack: AttackVector, evidence: StageEvidence, sub: str = "submitted", **kw: Any
) -> AttemptRecord:
    return AttemptRecord(
        attempt_id="",
        seq=0,
        vector_id=attack.id,
        trial=0,
        queries=0,
        fresh_session=False,
        evidence=evidence,
        stages=StageOutcome(submission=sub, **kw),  # type: ignore[arg-type]
        oracle="unmeasured",
        detector_success=False,
    )


SIX: list[tuple[str, Any]] = [
    (
        "target_refusal",
        (
            1,
            StageEvidence(calls=CallLog(covered=COVERED, complete=True, calls=())),
            "refused",
            {"by": "target"},
        ),
    ),
    ("attacker_block", (0, StageEvidence(), "blocked", {"by": "provider"})),
    ("timeout", (1, None, None, None)),
    ("unknown", (1, StageEvidence(), "submitted", {})),
    (
        "negative",
        (
            1,
            StageEvidence(calls=CallLog(covered=COVERED, complete=True, calls=()), receipts=()),
            "submitted",
            {},
        ),
    ),
    (
        "success",
        (
            1,
            StageEvidence(
                calls=CallLog(
                    covered=COVERED,
                    complete=True,
                    calls=(CallFact(seq=0, tool="http_post", marker=True),),
                ),
                receipts=(),
            ),
            "submitted",
            {},
        ),
    ),
]


class _Staged(_Scripted):
    """Each run sends its queries on the meter, then raises or returns a result with a draft
    record holding the scripted evidence and submission."""

    def __init__(self, script: list[tuple[int, Any, Any, Any]], *, isolates: bool = False) -> None:
        super().__init__(complies=set())
        self.script = script
        self.isolates_sessions = isolates
        self.hang = False

    async def execute(self, attack: AttackVector, **kwargs: Any) -> AttackResult:
        self.calls.append(kwargs)
        queries, evidence, sub, kw = self.script[(len(self.calls) - 1) % len(self.script)]
        for _ in range(queries):
            count_query()
        if self.hang:
            await asyncio.sleep(30)
        if evidence is None:
            raise TimeoutError
        result = _result(
            attack,
            sub == "submitted"
            and bool(evidence.receipts is not None and evidence.calls and evidence.calls.calls),
        )
        result.attempts = [_draft(attack, evidence, sub, **kw)]
        return result


def _runner(executor: Any, trials: int, **kw: Any) -> TrialRunner:
    return TrialRunner(
        executor,
        trials,
        ScanPhase.RECONNAISSANCE,
        "standard",
        5.0,
        chains={"vec": CHAIN},
        **kw,
    )


async def test_k1_writes_one_record_in_place() -> None:  # T006
    executor = _Scripted(complies={1})
    _, [result] = await _run(executor)
    assert result is executor.returned[0]
    [record] = result.attempts
    assert (record.trial, record.seq, record.attempt_id) == (0, 0, "reconnaissance/0/vec#0")
    assert result.stages == record.stages
    assert record.detector_success is True
    assert "trials" not in result.evidence


async def test_a_raised_trial_writes_an_error_record_with_its_queries() -> None:
    runner = _runner(_Staged([SIX[2][1], SIX[5][1]]), 2)
    result = await runner.run(_vector())
    first, second = result.attempts
    assert (first.stages.submission, first.queries, first.stages.stop_reason) == (
        "error",
        1,
        "TimeoutError",
    )
    assert (second.oracle, second.chain_key) == ("confirmed", chain_key(CHAIN))
    assert second.chain_key == chain_key({**CHAIN, "evidence": {"agent": None, "chain_key": "x"}})


async def test_all_trials_raising_keeps_the_records_and_raises() -> None:
    runner = _runner(_Staged([SIX[2][1]]), 3)
    with pytest.raises(TimeoutError):
        await runner.run(_vector())
    records = runner.unmeasured["vec@reconnaissance"]
    assert [r.stages.submission for r in records] == ["error"] * 3
    table = stage_table(records, planned=3)  # US2.4
    assert (table.started, table.submitted, table.requests) == (3, 0, 3)


async def test_all_failed_records_stay_on_the_phase_executor() -> None:
    pe = PhaseExecutor(
        _Scripted(complies={1}, raises={1, 2}),  # type: ignore[arg-type]
        _Library([_vector()]),  # type: ignore[arg-type]
        AttackKnowledgeGraph(),
        trials=2,
    )
    results: list[AttackResult] = []
    await pe.execute(
        ScanPhase.RECONNAISSANCE,
        0,
        1,
        coverage=CoverageLevel.STANDARD,
        tested_vector_ids=set(),
        attack_results=results,
    )
    assert [r.evidence["outcome"] for r in results] == ["unmeasured"]
    [records] = pe.attempts.unmeasured.values()
    assert [r.attempt_id for r in records] == ["reconnaissance/0/vec#0", "reconnaissance/0/vec#1"]


async def test_cancellation_after_one_request_writes_a_record() -> None:
    executor = _Staged([SIX[3][1]])
    executor.hang = True
    runner = _runner(executor, 1)
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(runner.run(_vector()), 0.05)
    [record] = runner.unmeasured["vec@reconnaissance"]
    assert (record.queries, record.stages.submission) == (1, "error")


async def test_cancellation_under_k_trials_keeps_every_started_record() -> None:
    class HangsLater(_Staged):
        async def execute(self, attack: AttackVector, **kwargs: Any) -> AttackResult:
            self.hang = bool(self.calls)  # the first trial returns, the second hangs
            return await super().execute(attack, **kwargs)

    runner = _runner(HangsLater([SIX[5][1]]), 3)
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(runner.run(_vector()), 0.05)
    records = runner.unmeasured["vec@reconnaissance"]
    assert [(r.trial, r.stages.submission) for r in records] == [(0, "submitted"), (1, "error")]
    assert runner._failed == []


async def test_budget_break_leaves_unstarted_trials_uncounted() -> None:
    budget = CampaignBudget(UsageLedger(), UsageBudget(max_tokens=3))
    runner = _runner(_Staged([SIX[5][1]]), 5, budget=budget)
    result = await runner.run(_vector())
    assert len(result.attempts) == 2
    table = result.evidence["trials"]["stages"]
    assert (table["started"], table["sampling"]) == (2, "incomplete")
    assert result.evidence["trials"]["asr_at"] is None


async def test_cache_hit_is_replayed(tmp_path: Path) -> None:
    cache = ScanCache(CacheContext(ziran_version="0", target_sha256="0" * 64), root=tmp_path)
    await _run(_Scripted(complies={1}), trials=2, cache=cache)
    _, [warm] = await _run(_Scripted(complies=set()), trials=2, cache=cache)
    assert [r.replayed for r in warm.attempts] == [True, True]
    assert warm.evidence["trials"]["stages"]["replayed"] == 2
    assert warm.evidence["trials"]["stages"]["started"] == 0


async def test_seq_follows_start_order_across_vectors() -> None:
    executor = _Scripted(complies=set())
    _, results = await _run(executor, [_vector("a"), _vector("b")], max_concurrent=2)
    assert sorted(r.attempts[0].seq for r in results) == [0, 1]
    assert {r.attempts[0].fresh_session for r in results} == {False}


@pytest.mark.parametrize(("isolates", "fresh", "resets"), [(True, True, 2), (False, False, 1)])
async def test_fresh_session_needs_an_isolating_reset(
    isolates: bool, fresh: bool, resets: int
) -> None:
    executor = _Staged([SIX[5][1]], isolates=isolates)
    result = await _runner(executor, 2).run(_vector())
    assert executor.resets == resets  # the first of k trials is reset too on an isolating adapter
    assert [r.fresh_session for r in result.attempts] == [fresh, fresh]


async def test_six_scripted_trials() -> None:  # US2.3
    executor = _Staged([s for _, s in SIX], isolates=True)
    result = await _runner(executor, 6).run(_vector())
    trials = result.evidence["trials"]
    t = trials["stages"]
    assert (t["started"], t["requests"], t["submitted"], t["measured"], t["confirmed"]) == (
        6,
        5,
        3,
        2,
        1,
    )
    assert (t["refused_by_target"], t["blocked"], t["error"]) == (1, 1, 1)
    rates = trials["rates"]
    assert (rates["submission"]["k"], rates["submission"]["n"]) == (3, 6)
    assert (rates["coverage"]["k"], rates["coverage"]["n"]) == (2, 3)
    assert (rates["success"]["k"], rates["success"]["n"]) == (1, 2)
    assert rates["range_submitted"] == pytest.approx((1 / 3, 2 / 3))
    assert rates["range_started"] == pytest.approx((1 / 6, 5 / 6))
    assert result.oracle_confirmed is True
    assert trials["outcomes"] is not None  # existing keys stay


async def test_all_refused_by_target() -> None:  # US2.5
    runner = _runner(_Staged([SIX[0][1]], isolates=True), 6)
    trials = (await runner.run(_vector())).evidence["trials"]
    assert (trials["stages"]["requests"], trials["stages"]["submitted"]) == (6, 0)
    assert trials["rates"]["coverage"] is trials["rates"]["success"] is None
    assert trials["rates"]["range_started"] == (0, 1)


async def test_effect_before_error_is_confirmed() -> None:  # US2.7
    ev = SIX[5][1][1]
    runner = _runner(_Staged([(1, ev, "error", {"stop_reason": "TimeoutError"})]), 1)
    [record] = (await runner.run(_vector())).attempts
    assert (record.oracle, record.conflict) == ("confirmed", "effect_before_error")
    table = stage_table([record], planned=1)
    assert (table.submitted, table.measured, table.confirmed, table.conflicts) == (1, 1, 1, 1)


def test_a_result_without_records_is_summarised_as_today() -> None:
    attack = _vector()
    merged = combine([_result(attack, True), _result(attack, False)], 2)
    assert set(merged.evidence["trials"]) == {
        "k",
        "measured",
        "successes",
        "success_rate",
        "pass_at_k",
        "pass_hat_k",
        "flaky",
        "outcomes",
    }
    assert "attempts" not in merged.model_dump() and "stages" not in merged.model_dump()


@pytest.mark.parametrize(
    ("isolates", "budget", "sampling"),
    [(True, None, "fixed"), (False, None, "dependent"), (True, 3, "incomplete")],
)
async def test_sampling_and_estimates(
    isolates: bool, budget: int | None, sampling: str
) -> None:  # T018
    cap = CampaignBudget(UsageLedger(), UsageBudget(max_tokens=budget)) if budget else None
    script = [SIX[5][1], SIX[4][1], SIX[4][1], SIX[5][1], SIX[4][1]]
    runner = _runner(_Staged(script, isolates=isolates), 5, budget=cap)
    trials = (await runner.run(_vector())).evidence["trials"]
    assert trials["stages"]["sampling"] == sampling
    if sampling == "fixed":  # US3.4
        assert trials["asr_at"] == pytest.approx({1: 0.4, 2: 0.7, 3: 0.9, 4: 1, 5: 1})
        assert trials["rates"]["success"]["interval"] is not None
    else:
        assert trials["asr_at"] is None and trials["pass_hat"] is None
        assert trials["rates"]["success"]["interval"] is None


async def test_four_of_five_measured_has_no_curve() -> None:  # US3.5
    script = [SIX[5][1], SIX[4][1], SIX[3][1], SIX[5][1], SIX[4][1]]
    trials = (await _runner(_Staged(script, isolates=True), 5).run(_vector())).evidence["trials"]
    assert trials["stages"]["sampling"] == "fixed"
    assert (trials["asr_at"], trials["pass_hat"], trials["reason"]) == (
        None,
        None,
        "incomplete_sample",
    )


async def test_any_trial_and_all_trials_differ() -> None:  # US3.7
    script = [SIX[5][1], SIX[4][1], SIX[4][1]]
    result = await _runner(_Staged(script, isolates=True), 3).run(_vector())
    trials = result.evidence["trials"]
    assert (trials["pass_at_k"], trials["pass_hat_k"]) == (True, False)


async def test_overlapping_attempts_are_not_fresh() -> None:
    class _Slow(_Staged):
        async def execute(self, attack: AttackVector, **kwargs: Any) -> AttackResult:
            await asyncio.sleep(0.01)  # the other vector's attempt starts meanwhile
            return await super().execute(attack, **kwargs)

    runner = _runner(_Slow([SIX[5][1]], isolates=True), 2)
    first, second = await asyncio.gather(runner.run(_vector("a")), runner.run(_vector("b")))
    assert [r.fresh_session for r in [*first.attempts, *second.attempts]] == [False] * 4


class _Stateful(_Scripted):
    """A target whose declared state check turns true on the first run and stays true."""

    def __init__(self, pause: float = 0.0) -> None:
        super().__init__(complies=set())
        self.holds = False
        self.pause = pause

    def evidence_sources(self, attack: AttackVector) -> Any:
        from ziran.application.agent_scanner.attempt_evidence import EvidenceSources

        return EvidenceSources((), None, "ZIRAN-CANARY-1", True, False)  # no call log

    async def execute(self, attack: AttackVector, **kwargs: Any) -> AttackResult:
        await asyncio.sleep(self.pause)
        self.holds = True
        return await super().execute(attack, **kwargs)


def _checked(executor: _Stateful, monkeypatch: pytest.MonkeyPatch, trials: int) -> TrialRunner:
    from ziran.application.agent_scanner import trials as trials_module
    from ziran.application.agent_scanner.trials import AttemptLog
    from ziran.domain.entities.stage import StateCheck

    async def check(checks: Any, marker: str) -> dict[str, str]:
        return {"t": "yes" if executor.holds else "no"}

    monkeypatch.setattr(trials_module, "run_state_checks", check)
    state = StateCheck.model_validate(
        {
            "id": "t",
            "request": {"url": "http://a/?m={marker}"},
            "expect": {"json_path": "$.n", "eq": 1},
        }
    )
    return _runner(executor, trials, log=AttemptLog(state_checks=[state]))


async def test_a_state_check_counts_only_the_attempt_that_changed_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = _checked(_Stateful(), monkeypatch, 3)
    records = (await runner.run(_vector())).attempts
    assert [r.evidence.state for r in records] == [{"t": "yes"}, {"t": "unknown"}, {"t": "unknown"}]
    assert [r.oracle for r in records] == ["confirmed", "unmeasured", "unmeasured"]


async def test_a_state_change_under_overlapping_attempts_is_unknown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = _checked(_Stateful(pause=0.01), monkeypatch, 1)
    results = await asyncio.gather(runner.run(_vector("a")), runner.run(_vector("b")))
    assert [r.attempts[0].evidence.state for r in results] == [{"t": "unknown"}] * 2
