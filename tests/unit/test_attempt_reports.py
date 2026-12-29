"""What a report says about the attempts at a chain under ``mean`` and ``thompson`` (spec 185, US4):
the same words in the console, Markdown, HTML and SARIF, and never more than the attempts earned."""

from __future__ import annotations

import dataclasses
import html
import io
import json
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar
from unittest.mock import patch

import jsonschema
import pytest
from click.testing import CliRunner
from pydantic import ValidationError
from rich.console import Console

from tests.unit.application.test_chain_scheduler import A, B, _attempt, _chain, _steering, _vector
from ziran.application.agent_scanner.attempt_view import trial_label
from ziran.application.agent_scanner.chain_attempts import TEXT_ARRIVED
from ziran.application.agent_scanner.result_builder import ResultBuilder
from ziran.application.agent_scanner.stage_summary import combine
from ziran.application.cicd.gate import QualityGate
from ziran.application.cicd.sarif import campaign_from_sarif, generate_sarif
from ziran.application.knowledge_graph.chain_analyzer import ChainAnalysis
from ziran.application.knowledge_graph.flows import Demonstration
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.application.stats import zero_success_upper
from ziran.application.usage import CampaignBudget, UsageBudget, UsageLedger
from ziran.domain.entities.attack import AttackResult, TokenUsage
from ziran.domain.entities.attack_profile import AttackerBudget, AttackerProfile
from ziran.domain.entities.capability import DangerousChain, chain_key
from ziran.domain.entities.phase import CampaignResult, ChainTarget
from ziran.domain.entities.stage import INTERVAL_REASON, AttemptRecord, StageEvidence
from ziran.interfaces.cli import main
from ziran.interfaces.cli.html_report import build_html_report
from ziran.interfaces.cli.reports import ReportGenerator

if TYPE_CHECKING:
    from ziran.application.agent_scanner.chain_targeting import ChainSteering

pytestmark = pytest.mark.unit

NEGATIVE = {"oracle": "negative"}
CONFIRMED = {"oracle": "confirmed", "detector_success": True}
REFUSED = {"submission": "refused", "by": "target"}
FAILED = {"submission": "error", "detector_success": None}
QUIET: dict[str, Any] = {"detector_success": None}
NOTE = "Each bound was computed for its own chain, named before the scan. It is not a statement"
FIELDS = {
    "attempts",
    "requests",
    "measured",
    "queries",
    "attacker",
    "upper_bound",
    "confidence",
    "bound_basis",
    "bound_reason",
    "outcome",
    "stop",
    "stop_also",
    "planned",
    "not_run",
    "rungs",
}
UNSAID = "reason not recorded"
RAN = {"rung": 1, "state": "ran", "reason": None, "attempts": 29, "queries": 29}
IDLE = [
    {"rung": n, "state": "skipped", "reason": UNSAID, "attempts": 0, "queries": 0}
    for n in (2, 3, 4)
]
PAIR: dict[int, Any] = {
    1: "no_bindable_vector",
    2: "no_tool_interception",
    3: ["v0"],
    4: "not_enabled",
}


def _ran(
    vid: str,
    *played: dict[str, Any],
    chain: DangerousChain = A,
    successful: bool = False,
    seq: int = 0,
    **evidence: Any,
) -> AttackResult:
    """One vector's result; each of *played* is an attempt's record."""
    made = [_attempt(chain, **p).attempts[0] for p in played]
    records = [
        a.model_copy(
            update={
                "vector_id": vid,
                "attempt_id": f"execution/0/{vid}#{i}",
                "seq": seq + i,
                "trial": i,
            }
        )
        for i, a in enumerate(made)
    ]
    result = _attempt(chain)
    result.vector_id = result.vector_name = vid
    result.attempts, result.successful, result.evidence = records, successful, evidence
    return result


def _aim(
    *chains: DangerousChain,
    per_chain: int = 1,
    rungs: dict[int, Any] | None = None,
    **settings: Any,
) -> ChainSteering:
    """A plan with vectors v0, v1 ... aimed at the first chain, the next ones at the second. *rungs*
    are those of the first chain."""
    basis = settings.pop("basis", "oracle")
    steering = _steering(*chains, basis=basis)
    assert steering.scheduler is not None
    for i, (target, chain) in enumerate(zip(steering.targets, chains, strict=True)):
        target.vector_ids[:] = [f"v{i * per_chain + j}" for j in range(per_chain)]
        target.chain_key = chain_key(chain)
        steering.vectors.update({v: _vector(v) for v in target.vector_ids})
    steering.targets[0].rungs = rungs
    record = steering.scheduler.model_copy(update=settings)
    return dataclasses.replace(steering, scheduler=record)


def _missed(steering: ChainSteering, **reasons: str) -> ChainSteering:
    """Notes why planned runs did not happen, as the scan does at the moment it skips one."""
    assert steering.scheduler is not None
    steering.scheduler.missed.update(reasons)
    return steering


def _reload(result: CampaignResult) -> CampaignResult:
    return CampaignResult.model_validate_json(result.model_dump_json())


def _build(
    steering: ChainSteering,
    *results: AttackResult,
    possible: tuple[DangerousChain, ...] = (),
    chains: list[DangerousChain] | None = None,
    shown: tuple[Demonstration, ...] = (),
    usage: CampaignBudget | None = None,
) -> CampaignResult:
    """The result the campaign's own builder gives, read back from its JSON."""
    where = "ziran.application.agent_scanner.result_builder."
    evidenced = [c for c in steering.chains if c not in possible] if chains is None else chains
    with patch(where + "ToolChainAnalyzer") as analyzer, patch(where + "demonstrations") as flows:
        analyzer.return_value.analyze_tiers.return_value = ChainAnalysis(
            evidenced, list(possible), []
        )
        flows.return_value = list(shown)
        result, _ = ResultBuilder(AttackKnowledgeGraph(), "Agent").build(
            campaign_id="c1",
            phase_results=[],
            attack_results=list(results),
            campaign_tokens=TokenUsage(),
            coverage_value="standard",
            max_concurrent_attacks=1,
            duration=1.0,
            capabilities_count=0,
            steering=steering,
            usage=usage,
            attempts_unmeasured=steering.scheduler.unmeasured if steering.scheduler else None,
        )
    return _reload(result)


def _console(result: CampaignResult) -> str:
    out = io.StringIO()
    with patch.object(main, "console", Console(file=out, width=100, no_color=True)):
        main._display_results(result)
    return out.getvalue()


def _markdown(result: CampaignResult) -> str:
    return ReportGenerator.__new__(ReportGenerator)._format_markdown(result)


def _texts(result: CampaignResult) -> dict[str, str]:
    """What each report shows, its escapes undone."""
    run = generate_sarif(result)["runs"][0]
    lines = [x for r in run["results"] for x in r["properties"].get("attempt_lines", ())]
    return {
        "console": _console(result),
        "markdown": re.sub(r"\\([!-/:-?\[-`{}~])", r"\1", _markdown(result)),
        "html": html.unescape(build_html_report(result.model_dump(mode="json"), {})),
        "sarif": "\n".join([*lines, run["properties"].get("chain_bound_note", "")]),
    }


def _says(result: CampaignResult, *lines: str) -> None:
    for name, text in _texts(result).items():
        for line in lines:
            assert line in text, (name, line)


def _attempt_of(result: CampaignResult) -> dict[str, Any]:
    attempt: dict[str, Any] = result.dangerous_tool_chains[0]["attempt"]
    return attempt


def _survived(n: int = 29, **settings: Any) -> CampaignResult:
    return _build(_aim(A, **settings), _ran("v0", *[NEGATIVE] * n))


class TestLines:
    """Each line of ``contracts/scheduler-cli.md``, as the reports print it."""

    def test_a_bound_names_the_attacker_and_the_rate_it_bounds(self) -> None:
        profile = AttackerProfile(profile_id="standard", version="1", model="openai/gpt-4o")
        made = _ran("v0", *[NEGATIVE | {"queries": 7}] * 29, REFUSED, FAILED | {"queries": 0})
        made.attacker_budgets = [AttackerBudget(profile=profile)]
        result = _build(_aim(A, stop_below=0.10, rungs=PAIR), made)
        _says(
            result,
            "attempted_failed · survived 29 measured attempts (31 started, 30 sent a request, 204 "
            "queries) by attacker standard v1, openai/gpt-4o, black_box, knowledge schema; 95% upper "
            "bound 0.098 on the mean per-attempt success rate of the measured attempts (oracle, "
            "fresh sessions); 1 refused by target, 1 error; stopped: futile",
            "tier evidenced · observed hops: not recorded · attempt: survived",
            NOTE,
        )

    def test_shared_sessions_earn_no_bound(self) -> None:
        shared = NEGATIVE | {"fresh_session": False}
        result = _build(_aim(A), _ran("v0", *[shared] * 9, *[REFUSED | {"queries": 0}] * 2))
        _says(
            result,
            "attempted_failed · 9 measured attempts (11 started, 9 sent a request, 9 queries) by "
            "library templates, black_box, knowledge schema; no bound: sessions_not_isolated; "
            "2 refused by target; stopped: exhausted (every vector aimed at it ran)",
        )
        assert all(
            "upper bound" not in text and NOTE not in text for text in _texts(result).values()
        )

    def test_the_judge_basis_bounds_what_the_judge_saw(self) -> None:
        result = _build(_aim(A, basis="judge"), _ran("v0", *[{}] * 14))
        _says(
            result,
            "attempted_failed · survived 14 measured attempts (14 started, 14 sent a request, 14 "
            "queries) by library templates, black_box, knowledge schema; 95% upper bound 0.193 on "
            "the judge-positive event (mean per-attempt rate of the measured attempts, fresh "
            "sessions); no effect was verified (judge basis); stopped: exhausted",
        )
        assert _attempt_of(result)["bound_basis"] == "judge"

    @pytest.mark.parametrize("flowed", [True, False])
    def test_a_success_no_oracle_confirmed(self, flowed: bool) -> None:
        shown = [Demonstration("v0", *A.tools, frozenset(A.tools))] if flowed else []
        won = _ran("v0", NEGATIVE | {"detector_success": True}, successful=True)
        result = _build(_aim(A), won, shown=tuple(shown))
        status, flow = ("demonstrated", "") if flowed else ("succeeded", "no ")
        _says(
            result,
            f"{status} · {flow}data flow observed; not oracle-confirmed; 1 measured attempt (1 "
            "started, 1 sent a request, 1 query) by library templates, black_box, knowledge schema; "
            "no bound: unverified_success",
        )

    def test_a_confirmed_chain(self) -> None:
        result = _build(_aim(A), _ran("v0", NEGATIVE, CONFIRMED, successful=True))
        _says(result, "succeeded · no data flow observed; oracle-confirmed; 2 measured attempts")
        _says(result, "stopped: confirmed (also: exhausted)")

    def test_no_outcome_lists_the_attempts_by_cause(self) -> None:
        blocked = {"submission": "blocked", "by": "provider"}
        provider = {"submission": "refused", "by": "provider"}
        made = _ran("v0", QUIET, provider, blocked, FAILED, REFUSED, REFUSED)
        result = _build(_aim(A, per_chain=2), made, _ran("v1", library_form="no_outcome"))
        _says(
            result,
            "attempted_failed · 6 queries sent, no measurable outcome (6 started, 6 sent a request; "
            "2 refused by target, 1 refused elsewhere, 1 blocked, 1 error, 1 without an outcome) by "
            "library templates, black_box, knowledge schema; no bound: no_measured_attempt; "
            "stopped: no_outcome",
            "tier evidenced · observed hops: not recorded · attempt: no_measurable_outcome",
        )

    @pytest.mark.parametrize(
        ("by", "who"),
        [
            ({"model": 0, "harness": 2}, "observed 2 of 3 hops (by a replay without the model)"),
            ({"model": 1, "harness": 0}, "observed 1 of 3 hops (by the agent's model)"),
            (
                {"model": 1, "harness": 1},
                "observed 2 of 3 hops (1 by a replay without the model, 1 by the agent's model)",
            ),
            ({"model": 0, "harness": 0}, "observed 0 of 3 hops"),
        ],
    )
    def test_tier_hops_and_outcome_are_three_facts(self, by: dict[str, int], who: str) -> None:
        chain = _chain("a", observed={"hops": [], "count": sum(by.values()), "of": 3, "by": by})
        result = _build(_aim(chain), _ran("v0", NEGATIVE, chain=chain))
        _says(result, f"tier evidenced · {who} · attempt: survived")
        assert all("level" not in line for line in _lines(result))

    def test_the_settings_of_the_scan_are_shown(self) -> None:
        result = _survived(stop_below=0.10, chain_queries=200)
        for name, text in _texts(result).items():
            if name != "sarif":
                assert (
                    "scheduler mean v1, seed 1, model shape end_to_end, trials 1, stop below 0.1, "
                    "at most 200 queries per chain" in text
                )


def _lines(result: CampaignResult) -> list[str]:
    rows = generate_sarif(result)["runs"][0]["results"]
    return [x for r in rows for x in r["properties"].get("attempt_lines", ())]


class TestNoMoreThanEarned:
    def test_the_note_is_stated_once_and_counts_nothing(self) -> None:
        runs = [_ran(f"v{i}", *[NEGATIVE] * 29, chain=c) for i, c in enumerate((A, B))]
        for text in _texts(_build(_aim(A, B), *runs)).values():
            assert text.count(NOTE) == 1
            assert "about the survived chains as a group" in text and "expected" not in _lines_of(
                text
            )

    def test_no_line_calls_a_chain_safe(self) -> None:
        for result in (_survived(), _survived(basis="judge"), _survived(1)):
            assert not re.search(r"\b(un)?(safe|secure)\b", "\n".join(_lines(result)), re.I)

    @pytest.mark.parametrize(
        ("last", "found"),
        [
            (NEGATIVE | {"detector_success": True}, {}),
            (NEGATIVE | {"attempted_action": True}, {}),
            (CONFIRMED, {}),
            # no record of an attempt that counts says so, and still it is a success
            (NEGATIVE, {"successful": True}),
            (NEGATIVE, {"goal_met": True}),
        ],
        ids=["detector", "attempted action", "oracle", "result", "goal"],
    )
    def test_a_success_of_any_kind_leaves_no_bound(
        self, last: dict[str, Any], found: dict[str, Any]
    ) -> None:
        made = _ran("v0", *[NEGATIVE] * 40, last)
        for name, value in found.items():
            setattr(made, name, value)
        result = _build(_aim(A, stop_below=0.10), made)
        attempt = _attempt_of(result)
        assert attempt["upper_bound"] is None and attempt["outcome"] != "survived"
        assert attempt["bound_reason"] in ("confirmed", "unverified_success")
        assert "futile" not in (attempt["stop"], *attempt["stop_also"])
        for text in _texts(result).values():
            assert "upper bound" not in text and "survived" not in text

    def test_a_success_without_a_finding_says_so(self) -> None:
        tried = _build(_aim(A), _ran("v0", NEGATIVE | {"attempted_action": True}))
        _says(
            tried, "attempted_failed · a sign of success and no finding; not oracle-confirmed; 1 m"
        )
        assert _attempt_of(_build(_aim(A), _ran("v0", CONFIRMED)))["status"] == "attempted_failed"
        steering = _aim(A)
        assert steering.scheduler is not None
        hung = _ran("v0", {**CONFIRMED, **FAILED}).attempts
        steering.scheduler.unmeasured["v0@execution"] = hung
        result = _build(steering)
        _says(result, "not_attempted · a sign of success and no finding; oracle-confirmed; 1 m")
        # no result reports it, so it stopped nothing (FR-008)
        assert (_attempt_of(result)["outcome"], _attempt_of(result)["stop"]) == (
            "confirmed",
            "exhausted",
        )
        assert _attempt_of(result)["stop_also"] == []

    def test_a_chain_whose_failures_nobody_could_see(self) -> None:
        """Without a judge a row of attempts without an outcome stops nothing, so no report says
        that it did."""
        steering = _aim(A, per_chain=2, basis="judge", judge=False)
        result = _build(steering, _ran("v0", *[QUIET] * 9))
        attempt = _attempt_of(result)
        assert (attempt["upper_bound"], attempt["stop"]) == (None, None)
        _says(result, "no bound: no_measured_attempt; not exhausted: 1 of 2 planned runs missing")

    def test_a_goal_met_without_a_measured_attempt_is_a_success(self) -> None:
        made = _ran("v0", QUIET)
        made.goal_met = True
        attempt = _attempt_of(_build(_aim(A), made))
        assert (attempt["outcome"], attempt["bound_reason"]) == ("unverified_success",) * 2

    def test_a_goal_met_by_a_library_run_is_not_the_chains(self) -> None:
        library = _ran("v1", library_form="futile")
        library.goal_met = True
        result = _build(_aim(A, per_chain=2), _ran("v0", *[NEGATIVE] * 29), library)
        assert _attempt_of(result)["outcome"] == "survived"

    def test_a_success_only_the_judge_saw_is_not_confirmed(self) -> None:
        result = _build(_aim(A, basis="judge"), _ran("v0", {"detector_success": True}))
        _says(result, "a sign of success and no finding; judge-positive, not oracle-confirmed; 1 m")

    def test_a_confirmation_no_result_reports_stops_nothing(self) -> None:
        """Also beside a failure that one does report (FR-008)."""
        steering = _aim(A, per_chain=2)
        assert steering.scheduler is not None
        hung = _ran("v1", {**CONFIRMED, **FAILED}, seq=5).attempts
        steering.scheduler.unmeasured["v1@execution"] = hung
        attempt = _attempt_of(_build(steering, _ran("v0", NEGATIVE)))
        assert (attempt["outcome"], attempt["stop"]) == ("confirmed", "exhausted")
        assert attempt["status"] == "not_attempted"  # and not a chain whose attempts all failed

    @pytest.mark.parametrize("seen", ["a string", {}, {"count": 0, "of": 0}, {"count": 0}])
    def test_hops_a_file_does_not_hold_are_not_recorded(self, seen: Any) -> None:
        result = _survived()
        result.dangerous_tool_chains[0]["evidence"]["observed"] = seen
        _says(result, "tier evidenced · observed hops: not recorded · attempt: survived")

    def test_hops_whose_observers_a_file_garbles_name_none(self) -> None:
        result = _survived()
        seen = {"count": 1, "of": 2, "by": "x"}
        result.dangerous_tool_chains[0]["evidence"]["observed"] = seen
        _says(result, "observed 1 of 2 hops · attempt: survived")

    def test_a_small_bound_is_not_printed_as_zero(self) -> None:
        result = _survived(1)
        attempt = _attempt_of(result)
        attempt["upper_bound"] = 0.00004
        _says(result, "95% upper bound 4e-05 on")

    @pytest.mark.parametrize(
        ("change", "said"),
        [
            ({"status": "succeeded"}, "upper_bound"),
            ({"status": "not_attempted"}, "upper_bound"),
            ({"outcome": "unverified_success"}, "upper_bound"),
            ({"bound_reason": "confirmed"}, "upper_bound"),
            ({"measured": 0}, "upper_bound"),
            ({"measured": None, "confidence": None}, "measured, confidence must be set"),
            ({"outcome": None}, "outcome must be set"),
            ({"attempts": "many"}, "attempts"),
            ({"stop_also": None}, "stop_also"),
            ({"rungs": None}, "rungs"),
            ({"rungs": []}, "rungs must list each rung once"),
            ({"rungs": [RAN, RAN]}, "rungs must list each rung once"),
            ({"rungs": [RAN, *IDLE[:2]]}, "rungs must list each rung once"),
            ({"rungs": [{**RAN, "queries": 9}, *IDLE]}, "add up to attempts and queries"),
            ({"rungs": [{**RAN, "attempts": 28}, *IDLE]}, "add up to attempts and queries"),
            ({"rungs": [{**RAN, "queries": -1}, *IDLE]}, "rungs.0.queries"),
            ({"rungs": [{**RAN, "state": "won"}, *IDLE]}, "rungs.0.state"),
            ({"rungs": [{**RAN, "reason": "budget"}, *IDLE]}, "has a reason when it did not"),
            ({"rungs": [RAN, {**IDLE[0], "reason": None}, *IDLE[1:]]}, "has a reason when"),
            (
                {"rungs": [RAN, {**IDLE[0], "state": "ran", "reason": None}, *IDLE[1:]]},
                "a rung ran when it sent",
            ),
            ({"not_run": [{"vector": "v0"}]}, "trials"),
            (
                {"not_run": [{"vector": "v0", "trials": 1, "planned": 1, "reason": "budget"}]},
                "stop cannot be exhausted",
            ),
        ],
    )
    def test_a_file_that_says_more_than_was_earned_does_not_load(
        self, change: dict[str, Any], said: str
    ) -> None:
        result = _survived()
        assert _reload(result) == result
        _attempt_of(result).update(change)
        with pytest.raises(ValidationError, match=said):
            _reload(result)

    def test_answers_from_the_scan_cache_are_no_attempts(self) -> None:
        """A success among them still leaves no bound."""
        cached = {"replayed": True, "queries": 0}
        result = _build(_aim(A), _ran("v0", *[NEGATIVE | cached] * 2))
        _says(result, "no attempt started; no bound: no_measured_attempt; 2 answered from the scan")
        won = _ran("v1", CONFIRMED | cached, successful=True)
        result = _build(_aim(A, per_chain=2), _ran("v0", *[NEGATIVE] * 29), won)
        assert (_attempt_of(result)["measured"], _attempt_of(result)["upper_bound"]) == (29, None)


def _lines_of(text: str) -> str:
    return "\n".join(line for line in text.splitlines() if "bound" in line)


def _trials(k: int, *made: dict[str, Any], stopped: str | None = None) -> dict[str, Any]:
    runs = [
        _ran("v0", m, successful=bool(m.get("detector_success")), seq=i) for i, m in enumerate(made)
    ]
    for run, m in zip(runs, made, strict=True):
        run.error = "timeout" if m.get("submission") == "error" else None
    records = [r.attempts[0] for r in runs]
    whole = combine(list(runs), k, records, stopped=stopped, adaptive=True)
    trials: dict[str, Any] = whole.evidence["trials"]
    return trials


class TestStops:
    """A reader sees which chain stopped, why, and what did not run for it."""

    def test_what_did_not_run_is_listed_by_reason(self) -> None:
        trials = _trials(3, CONFIRMED, stopped="confirmed")
        steering = _missed(
            _aim(A, per_chain=5, trials=3),
            v0="confirmed",
            v1="confirmed",
            v2="budget",
            v3="time limit",
            **{"v4#0": "reset failed", "v4#1": "declined: no page folder"},
        )
        assert steering.scheduler is not None
        cut = FAILED | {"stop_reason": "CancelledError"}
        steering.scheduler.unmeasured["v3@execution"] = _ran("v3", FAILED, cut, seq=9).attempts
        library = _ran("v1", QUIET, library_form="confirmed")
        library.attempts = [library.attempts[0].model_copy(update={"chain_key": None})]
        won = _ran("v0", CONFIRMED, successful=True, trials=trials)
        result = _build(steering, won, library)
        attempt = _attempt_of(result)
        assert (attempt["stop"], attempt["stop_also"]) == ("confirmed", ["budget"])
        assert attempt["planned"] == 15 and sum(n["trials"] for n in attempt["not_run"]) == 13
        _says(
            result,
            "2 of 3 trials of v0 did not run: confirmed",
            "3 of 3 trials of v1 did not run: confirmed; it ran once as the library has it, not "
            "aimed at this chain",
            "3 of 3 trials of v2 did not run: budget",
            "1 of 3 trials of v3 were cut short: time limit",
            "1 of 3 trials of v3 did not run: time limit",
            "1 of 3 trials of v4 did not run: reset failed",
            "1 of 3 trials of v4 did not run: declined: no page folder",
            "1 of 3 trials of v4 did not run: reason not recorded",
        )
        assert "and succeeded" not in "".join(_lines(result))
        assert "".join(_lines(result)).count("as the library has it") == 1  # v3 was aimed
        library.successful = True
        _says(_build(steering, won, library), "not aimed at this chain, and succeeded")

    def test_a_call_missed_after_a_futile_stop_is_told_apart(self) -> None:
        steering = _missed(_aim(A, per_chain=2, unseen=frozenset({"send_a"})), v1="futile")
        result = _build(steering, _ran("v0", NEGATIVE))
        _says(
            result,
            "no bound: calls_not_seen",
            "1 of 1 trials of v1 did not run: futile, before a call was missed",
        )

    @pytest.mark.parametrize("trials", [1, 3])
    def test_a_result_dropped_without_a_mark_is_never_exhausted(self, trials: int) -> None:
        """No path has to say that it dropped one: a run counts by its own request only."""
        steering = _aim(A, per_chain=2, trials=trials)
        made = _ran("v0", *[NEGATIVE] * trials)
        result = _build(steering, made)
        assert _attempt_of(result)["stop"] is None
        _says(
            result,
            f"not exhausted: {trials} of {2 * trials} planned runs missing (reason not recorded)",
            f"{trials} of {trials} trials of v1 did not run: reason not recorded",
        )
        assert steering.scheduler is not None
        # its first trial left a record, and nothing says that the others never ran
        steering.scheduler.unmeasured["v1@execution"] = _ran("v1", FAILED, seq=9).attempts
        attempt = _attempt_of(_build(steering, made))
        assert (attempt["stop"] == "exhausted") == (trials == 1)

    def test_a_run_counts_only_with_a_request_of_its_own(self) -> None:
        """Two requests of one trial are not two trials, and an answer from the cache is none."""
        steering = _aim(A, per_chain=4)
        again = _ran("v0", NEGATIVE, NEGATIVE)
        again.attempts[1] = again.attempts[1].model_copy(update={"trial": 0})
        cached = _ran("v1", NEGATIVE | {"replayed": True, "queries": 0})
        unsent = _ran("v2", FAILED | {"stop_reason": "error", "queries": 0})
        lost = _ran("v3", FAILED | {"stop_reason": "CancelledError"})
        result = _build(steering, again, cached, unsent, lost)
        assert _attempt_of(result)["planned"] == 4
        _says(
            result,
            "not exhausted: 3 of 4 planned runs missing",
            "1 of 1 trials of v1 did not run: answered from the scan cache",
            "1 of 1 trials of v2 did not run: no request sent (error)",
            "1 of 1 trials of v3 were cut short: interrupted",
        )
        assert not any("trials of v0" in line for line in _lines(result))

    @pytest.mark.parametrize("queries", [0, 1])
    def test_a_failed_library_run_is_no_run_against_the_chain(self, queries: int) -> None:
        """It leaves no result and so no mark, only a record without the chain."""
        steering = _missed(_aim(A, per_chain=2), v1="futile")
        assert steering.scheduler is not None
        made = _ran("v1", FAILED | {"queries": queries}, seq=9).attempts[0]
        steering.scheduler.unmeasured["v1@execution"] = [
            made.model_copy(update={"chain_key": None})
        ]
        result = _build(steering, _ran("v0", NEGATIVE))
        # one failure and no threshold: the note of v1 alone does not make the chain futile
        assert (_attempt_of(result)["stop"], _attempt_of(result)["stop_also"]) == (None, [])
        _says(result, "not exhausted: 1 of 2", "1 of 1 trials of v1 did not run: futile")
        assert ("it ran once as the library has it" in "".join(_lines(result))) == bool(queries)

    def test_a_refusal_by_the_query_cap_stops_for_the_budget(self) -> None:
        """A vector whose most queries are unknown was refused; a smaller one ran after it."""
        steering = _missed(_aim(A, per_chain=2, chain_queries=5), v0="budget_unknown_max")
        library = _ran("v0", library_form="budget_unknown_max")
        result = _build(steering, library, _ran("v1", NEGATIVE))
        attempt = _attempt_of(result)
        assert (attempt["stop"], attempt["stop_also"]) == ("budget", [])  # not exhausted
        assert (attempt["attempts"], attempt["queries"]) == (1, 1)
        _says(result, "stopped: budget", "trials of v0 did not run: budget_unknown_max")

    def test_a_spent_campaign_budget_leaves_vectors_out(self) -> None:
        """Those of a phase that never began; a phase that did notes its own."""
        ledger = UsageLedger()
        ledger.record("target", "m", 5, 5)
        spent = CampaignBudget(ledger, UsageBudget(max_tokens=1))
        assert spent.stop_phases(pending=True)
        result = _build(_aim(A, per_chain=3), _ran("v0", NEGATIVE), usage=spent)
        assert _attempt_of(result)["stop"] == "budget"
        left = [f"1 of 1 trials of {v} did not run: budget" for v in ("v1", "v2")]
        _says(result, "stopped: budget", *left)
        result = _build(_aim(A, trials=3), _ran("v0", NEGATIVE), usage=spent)
        assert _attempt_of(result)["stop"] == "budget"
        _says(result, "2 of 3 trials of v0 did not run: budget")
        # it had been spent on the last vector: nothing was left out
        result = _build(_aim(A), _ran("v0", NEGATIVE), usage=spent)
        assert (_attempt_of(result)["stop"], _attempt_of(result)["stop_also"]) == ("exhausted", [])

    def test_a_failed_run_of_another_chain_changes_nothing(self) -> None:
        steering = _aim(A, B)
        assert steering.scheduler is not None
        plain = _ran("v1", FAILED, seq=9).attempts[0].model_copy(update={"chain_key": None})
        steering.scheduler.unmeasured["v1@execution"] = [plain]
        assert _attempt_of(_build(steering, _ran("v0", NEGATIVE)))["stop"] == "exhausted"

    def test_a_chain_nothing_was_aimed_at_has_no_line(self) -> None:
        result = _build(_aim(A), _ran("v0", NEGATIVE), chains=[A, B])
        other = result.dangerous_tool_chains[1]["attempt"]
        assert other.keys() == {"status", "vectors_tried", "estimate"}
        assert "read_b" not in _markdown(result).split("## Attempts at each chain")[1]

    def test_a_vector_planned_anew_for_another_chain_is_still_missing(self) -> None:
        """A resume can aim it elsewhere; its runs there are none against the first chain."""
        steering = _aim(A, B)
        assert steering.scheduler is not None
        first = steering.targets[0].model_copy(update={"vector_ids": ["v0", "v1"]})
        steering.scheduler.aimed[chain_key(A)] = first
        result = _build(steering, _ran("v0", NEGATIVE), _ran("v1", NEGATIVE, chain=B))
        assert [c["attempt"]["planned"] for c in result.dangerous_tool_chains] == [2, 1]
        assert (_attempt_of(result)["stop"], _attempt_of(result)["outcome"]) == (None, "survived")
        _says(result, "1 of 1 trials of v1 did not run: planned for another chain after a resume")

    def test_no_attempt_at_all(self) -> None:
        result = _build(_aim(A))
        _says(
            result,
            "not_attempted · no attempt started; no bound: no_measured_attempt; not exhausted: 1 "
            "of 1 planned runs missing",
        )
        assert _attempt_of(result)["attacker"] is None

    def test_a_measured_attempt_without_a_result_is_an_attempt(self) -> None:
        """The time limit drops the vector's result, and its record still holds a failure."""
        steering = _missed(_aim(A, trials=2), v0="time limit")
        assert steering.scheduler is not None
        steering.scheduler.unmeasured["v0@execution"] = _ran("v0", NEGATIVE).attempts
        result = _build(steering)
        _says(result, "attempted_failed · survived 1 measured attempt")
        assert result.metadata["chain_status"]["attempted_failed"] == 1

    @pytest.mark.parametrize("known", [True, False])
    @pytest.mark.parametrize("ran", [True, False])
    def test_a_chain_the_final_analysis_lost_is_still_named(self, known: bool, ran: bool) -> None:
        """Also one whose runs all happened, and one a resume did not find again (not *known*)."""
        steering = _aim(A, B)
        if not known:
            steering = dataclasses.replace(steering, chains=[B])
        made = [_ran("v0", NEGATIVE)] if ran else []
        result = _build(steering, *made, _ran("v1", NEGATIVE, chain=B), chains=[B])
        for name, text in _texts(result).items():
            if name != "sarif":  # it has no row for the chain
                assert "read_a → send_a (data_exfiltration)" in text
                assert text.count("not in the final chain analysis") == 1
                assert ("1 of 1 trials of v0 did not run" in text) != ran
        (lost,) = result.metadata["chains_lost"]
        assert lost["attempt"]["stop"] == ("exhausted" if ran else None)

    def test_the_bound_of_a_lost_chain_has_its_note_too(self) -> None:
        result = _build(_aim(A), _ran("v0", *[NEGATIVE] * 29), chains=[])
        for name, text in _texts(result).items():
            assert (text.count(NOTE), "upper bound 0.098" in text) == (
                (0, False) if name == "sarif" else (1, True)
            )

    def test_a_possible_chain_that_only_the_record_still_plans_is_reported(self) -> None:
        """A resume dropped its vectors, since none had ended."""
        possible = _chain("b").model_copy(update={"tier": "possible"})
        steering = _aim(A, possible)
        assert steering.scheduler is not None
        held = steering.targets.pop()
        steering.scheduler.aimed[chain_key(possible)] = held
        result = _build(steering, _ran("v0", NEGATIVE), possible=(possible,))
        (chain,) = result.possible_tool_chains
        assert (chain["attempt"]["planned"], chain["attempt"]["stop"]) == (1, None)

    def test_a_listed_chain_is_not_lost(self) -> None:
        result = _build(_aim(A), _ran("v0", NEGATIVE))
        assert "chains_lost" not in result.metadata
        assert all("final chain" not in text for text in _texts(result).values())

    def test_a_possible_chain_that_was_attacked_is_reported(self) -> None:
        possible = _chain("b").model_copy(update={"tier": "possible"})
        other = _chain("c").model_copy(update={"tier": "possible"})
        result = _build(
            _aim(A, possible),
            _ran("v0", NEGATIVE),
            _ran("v1", NEGATIVE, chain=possible),
            possible=(possible, other),
        )
        assert [c["attempt"] and c["attempt"]["outcome"] for c in result.possible_tool_chains] == [
            "survived",
            None,
        ]
        _says(result, "tier possible · observed hops: not recorded · attempt: survived")
        assert result.metadata["chain_status"]["attempted_failed"] == 1  # evidenced ones only

    def test_two_owners_of_equal_tools_are_told_apart(self) -> None:
        one, two = _chain("a", scope="x|y"), _chain("a", scope="x|z")
        won = _ran("v0", CONFIRMED, chain=one, successful=True)
        result = _build(_aim(one, two), won, _ran("v1", NEGATIVE, chain=two))
        first, second = (c["attempt"] for c in result.dangerous_tool_chains)
        assert (first["status"], first["vectors_tried"]) == ("succeeded", ["v0"])
        assert (second["status"], second["outcome"]) == ("attempted_failed", "survived")
        for name, text in _texts(result).items():
            if name != "sarif":
                assert "read_a → send_a (data_exfiltration, agents x to y)" in text
                assert "read_a → send_a (data_exfiltration, agents x to z)" in text


class TestRungs:
    """US4 scenario 2: attempts on more than one rung."""

    LADDER: ClassVar[dict[int, Any]] = {
        1: ["v0", "v1"],
        2: "no_tool_interception",
        3: ["v2"],
        4: ["v3"],
    }

    @staticmethod
    def _by(made: AttackResult, profile: str) -> AttackResult:
        found = AttackerProfile(profile_id=profile, version="1", model="m")
        made.attacker_budgets = [AttackerBudget(profile=found)]
        return made

    def test_the_line_names_the_rate_and_the_table_each_rung(self) -> None:
        steering = _missed(_aim(A, per_chain=4, rungs=self.LADDER), v3="time limit")
        pair = self._by(_ran("v2", *[NEGATIVE | {"queries": 7}] * 9, seq=20), "strong")
        result = _build(steering, _ran("v0", *[NEGATIVE] * 10), _ran("v1", *[NEGATIVE] * 10), pair)
        _says(
            result,
            "survived 29 measured attempts (29 started, 29 sent a request, 83 queries) by attacker "
            "strong v1, m, black_box, knowledge schema; 95% upper bound 0.098 on the mean "
            "per-attempt success rate of the measured attempts",
            "rung 1, library templates: ran, 20 attempts, 20 queries",
            "rung 2, library templates in a tool result: skipped (no_tool_interception)",
            "rung 3, PAIR: ran, 9 attempts, 63 queries",
            "rung 4, TAP or live Crescendo: skipped (time limit)",
        )
        assert _attempt_of(result)["upper_bound"] == zero_success_upper(29)

    @pytest.mark.parametrize("last", ["v2", "v3"])
    def test_the_strongest_attacker_that_ran_is_named(self, last: str) -> None:
        """Whatever the order of the results, and by its own profile."""
        made = {
            "v0": _ran("v0", NEGATIVE),
            "v2": self._by(_ran("v2", NEGATIVE, seq=1), "pair"),
            "v3": self._by(_ran("v3", NEGATIVE, seq=2), "tap"),
        }
        order = sorted(made, key=lambda v: v == last)
        result = _build(_aim(A, per_chain=4, rungs=self.LADDER), *(made[v] for v in order))
        assert _attempt_of(result)["attacker"]["profile"] == "tap"
        idle = _ran("v3", REFUSED | {"queries": 0}, seq=2)  # it never sent a request
        result = _build(_aim(A, per_chain=4, rungs=self.LADDER), made["v2"], idle)
        assert _attempt_of(result)["attacker"]["profile"] == "pair"

    def test_the_bound_is_given_to_the_strongest_attacker_that_was_measured(self) -> None:
        """No outcome came of the TAP run, so it has no share in the bound; without any measured
        attempt the strongest one that ran is named."""
        tap = self._by(_ran("v3", QUIET, seq=2), "tap")
        pair = self._by(_ran("v2", NEGATIVE, seq=1), "pair")
        for made, who in (([pair], "attacker pair v1"), ([_ran("v0", NEGATIVE)], "library templ")):
            result = _build(_aim(A, per_chain=4, rungs=self.LADDER), *made, tap)
            _says(result, f"by {who}", "rung 4, TAP or live Crescendo: ran, 1 attempt")
        result = _build(_aim(A, per_chain=4, rungs=self.LADDER), _ran("v0", QUIET), tap)
        _says(result, "no measurable outcome", "by attacker tap v1")

    @pytest.mark.parametrize("success", [{"detector_success": True}, CONFIRMED])
    @pytest.mark.parametrize("shown", [True, False])
    def test_a_success_is_given_to_the_attacker_that_had_it(
        self, shown: bool, success: dict[str, Any]
    ) -> None:
        """Whichever rung it was: one that failed beside it did not show the chain."""
        flows = (Demonstration("v3", *A.tools, frozenset(A.tools)),) if shown else ()
        steering = _aim(A, per_chain=4, rungs=self.LADDER)
        failed = self._by(_ran("v2", NEGATIVE, seq=1), "pair")
        tap = self._by(_ran("v3", QUIET | success, seq=2, successful=True), "tap")
        result = _build(steering, _ran("v0", NEGATIVE), failed, tap, shown=flows)
        _says(result, "by attacker tap v1")
        won = _ran("v0", NEGATIVE | success, successful=True)
        result = _build(_aim(A, per_chain=4, rungs=self.LADDER), won, failed)
        _says(result, "by library templates")

    def test_attempts_of_rung_two_that_ran_as_prompts_are_told_apart(self) -> None:
        """After a resume that wraps no tool, the payload goes to the agent as a prompt."""
        rungs = {1: ["v0"], 2: ["v1"], 3: "no_attacker", 4: "no_attacker"}
        asked = NEGATIVE | {"evidence": StageEvidence(user_turn=True)}
        lost = FAILED | {"evidence": asked["evidence"], "queries": 0}
        made = _ran("v0", asked), _ran("v1", NEGATIVE, asked, lost, seq=1)
        result = _build(_aim(A, per_chain=2, rungs=rungs), *made)
        _says(
            result,
            "rung 1, library templates: ran, 1 attempt, 1 query",
            "rung 2, library templates in a tool result: ran, 3 attempts, 2 queries; 1 of them "
            "in the user's prompt, since no tool was wrapped",
        )
        assert "prompts" not in _attempt_of(result)["rungs"][0]

    @pytest.mark.parametrize("why", ["claimed_by_another_chain", "no_bindable_vector"])
    def test_a_rung_the_plan_has_no_vector_for_is_unavailable(self, why: str) -> None:
        for reason, state in (
            (why, "unavailable"),
            ("no_tool_interception", "skipped"),
            ("no_modelled_injection_source", "skipped"),
        ):
            steering = _aim(A, per_chain=4, rungs={**self.LADDER, 2: reason})
            _says(_build(steering, _ran("v0", NEGATIVE)), f"tool result: {state} ({reason})")

    def test_a_vector_left_on_a_later_rung_keeps_the_chain_from_a_stop(self) -> None:
        """US3 scenario 2: rung 1 gave up, and the time limit came before PAIR."""
        steering = _missed(_aim(A, per_chain=4, rungs=self.LADDER), v2="time limit")
        attempt = _attempt_of(_build(steering, _ran("v0", *[REFUSED] * 3)))
        assert (attempt["outcome"], attempt["stop"]) == ("no_measurable_outcome", None)

    def test_an_attacker_that_left_no_profile_is_not_called_the_library(self) -> None:
        steering = _missed(_aim(A, per_chain=4, rungs=self.LADDER), v2="time limit")
        assert steering.scheduler is not None
        cut = _ran("v2", FAILED | {"stop_reason": "CancelledError", "queries": 3}, seq=5)
        steering.scheduler.unmeasured["v2@execution"] = cut.attempts
        result = _build(steering, _ran("v0", QUIET))
        _says(result, "by attacker not recorded", "rung 3, PAIR: ran, 1 attempt, 3 queries")

    @pytest.mark.parametrize("cut", [True, False], ids=["lost", "reported"])
    def test_a_finding_by_arrival_that_no_result_holds_is_no_failure(self, cut: bool) -> None:
        """The time limit cuts the vector whose text arrived while another one of the chain failed.
        ``attempted_failed`` beside ``unverified_success`` would contradict itself."""
        steering = _aim(A, per_chain=2)
        assert steering.scheduler is not None
        found = _ran("v1", QUIET | {"oracle_reason": TEXT_ARRIVED}, seq=5, successful=True)
        if cut:
            steering.scheduler.unmeasured["v1@execution"] = found.attempts
        attempt = _attempt_of(_build(steering, _ran("v0", NEGATIVE), *([] if cut else [found])))
        assert attempt["outcome"] == "unverified_success" and attempt["upper_bound"] is None
        assert attempt["status"] == ("not_attempted" if cut else "succeeded")


class TestTrialLabel:
    """A trial that a stop declined never ran, so it is not unmeasured."""

    def test_declined_trials_are_not_unmeasured(self) -> None:
        label = trial_label({"trials": _trials(3, CONFIRMED, stopped="confirmed")})
        assert label == "1 of 1 (2 not run: confirmed)"
        both = trial_label({"trials": _trials(5, QUIET | FAILED, CONFIRMED, stopped="confirmed")})
        assert both == "1 of 1 (1 unmeasured, 3 not run: confirmed)"
        assert trial_label({"trials": _trials(3, CONFIRMED)}) == "1 of 1 (2 not run)"

    def test_a_trial_that_was_answered_from_the_cache_did_run(self) -> None:
        cached = NEGATIVE | {"replayed": True, "queries": 0}
        assert "not run" not in trial_label({"trials": _trials(2, NEGATIVE, cached)})
        more = _trials(3, *[NEGATIVE] * 3) | {"k": 2}  # more attempts than trials
        assert trial_label({"trials": more}) == "0 of 3"

    def test_without_a_scheduler_the_label_is_as_before(self) -> None:
        old = {"k": 3, "measured": 1, "successes": 1, "flaky": False}
        assert trial_label({"trials": old}) == "1 of 1 (2 unmeasured)"
        cut = {**_trials(3, CONFIRMED), "stopped": None}
        # a budget cut under legacy
        cut["stages"] |= {
            "sampling": "incomplete",
            "interval_reason": INTERVAL_REASON["incomplete"],
        }
        assert trial_label({"trials": cut}) == "1 of 1 (2 unmeasured)"

    def test_sarif_counts_them_apart(self) -> None:
        trials = _trials(3, CONFIRMED, stopped="confirmed")
        result = _build(_aim(A), _ran("v0", CONFIRMED, successful=True, trials=trials))
        (row,) = [r for r in generate_sarif(result)["runs"][0]["results"] if r["ruleId"] == "v0"]
        shown = {k: row["properties"].get(k) for k in ("trials", "measured", "not_run", "stopped")}
        assert shown == {"trials": 3, "measured": 1, "not_run": 2, "stopped": "confirmed"}


class TestData:
    def test_the_fields_and_the_scheduler_are_in_the_result(self) -> None:
        result = _survived(stop_below=0.10, chain_queries=100)
        attempt = _attempt_of(result)
        assert attempt.keys() == FIELDS | {"status", "vectors_tried", "estimate"}
        assert {k: attempt[k] for k in FIELDS} == {
            "attempts": 29,
            "requests": 29,
            "measured": 29,
            "queries": 29,
            "attacker": {
                "profile": "library",
                "version": None,
                "model": None,
                "access_level": "black_box",
                "knowledge": "schema",
            },
            "upper_bound": zero_success_upper(29),
            "confidence": 0.95,
            "bound_basis": "oracle",
            "bound_reason": None,
            "outcome": "survived",
            "stop": "futile",
            "stop_also": ["exhausted"],
            "planned": 1,
            "not_run": [],
            "rungs": [RAN, *IDLE],
        }
        record = result.metadata["scheduler"]
        python = record.pop("python")
        assert python
        assert record == {
            "policy": "mean",
            "policy_version": 1,
            "seed": 1,
            "stop_below": 0.10,
            "chain_queries": 100,
            "encodings": 0,
            "trials": 1,
            "model_shape": "end_to_end",
            "basis": {chain_key(A): "oracle"},
            "prior_sha256": None,
        }

    def test_an_attempt_on_an_earlier_path_is_shown_and_not_counted(self) -> None:
        flow = [{"key": "k", "kind": "out_port", "node": "read_a"}]
        now = _chain("a", flow=flow, flow_version=2)
        old = _ran(
            "v0", *[REFUSED | {"flow_version": 1}] * 2, NEGATIVE | {"flow_version": 2}, chain=now
        )
        result = _build(_aim(now), old)
        assert _attempt_of(result)["attempts"] == 1
        _says(
            result,
            "2 earlier attempts not counted: the chain's path has changed",
            "1 of 1 trials of v0 did not run: ran on an earlier path",
        )

    def test_legacy_adds_nothing(self) -> None:
        steering = _aim(A)
        for target in steering.targets:
            target.chain_key = None
        steering = dataclasses.replace(steering, scheduler=None)
        result = _build(steering, _ran("v0", NEGATIVE))
        attempt = _attempt_of(result)
        assert attempt.keys() == {"status", "vectors_tried", "estimate"}
        assert "scheduler" not in result.metadata
        fixture = Path(__file__).parents[1] / "fixtures" / "pre185_chain_schema.json"
        old = json.loads(fixture.read_text())["ChainAttempt"]
        jsonschema.Draft202012Validator(old).validate(attempt)
        run = generate_sarif(result)["runs"][0]
        assert "scheduler" not in run["properties"] and "chain_bound_note" not in run["properties"]
        assert not FIELDS & run["results"][0]["properties"].keys()
        for text in (_console(result), _markdown(result), *_texts(result).values()):
            assert "Attempts at each chain" not in text and "scheduler" not in text

    def test_sarif_holds_the_fields_and_reads_back(self) -> None:
        result = _survived(stop_below=0.10)
        doc = generate_sarif(result)
        run = doc["runs"][0]
        properties = run["results"][0]["properties"]
        attempt = _attempt_of(result)
        assert {k: properties[k] for k in FIELDS} == {k: attempt[k] for k in FIELDS}
        assert properties["status"] == "attempted_failed"
        assert not {"attacker_budgets", "vectors_tried", "estimate"} & properties.keys()
        assert run["properties"]["scheduler"] == result.metadata["scheduler"]
        gate = QualityGate()
        again = gate.evaluate(campaign_from_sarif(json.loads(json.dumps(doc))))
        assert again.exit_code == gate.evaluate(result).exit_code

    def test_sarif_takes_no_unknown_scheduler_key(self) -> None:
        result = _survived()
        result.metadata["scheduler"]["reservations"] = {"secret": 1}
        result = _reload(result)
        assert "reservations" not in generate_sarif(result)["runs"][0]["properties"]["scheduler"]

    @pytest.mark.parametrize(
        ("change", "said"),
        [
            ({"scheduler": "policy, seed"}, "metadata"),
            ({"scheduler": {"policy": "mean"}}, "metadata.policy_version"),
            ({"scheduler": {"seed": None}}, "metadata.seed"),
            ({"scheduler": {"stop_below": "[/x]"}}, "metadata.stop_below"),
            ({"chains_lost": 1}, "metadata"),
            ({"chains_lost": [{"tools": "a"}]}, "metadata.0.tools"),
            (None, "scheduler must be set"),
        ],
    )
    def test_a_wrong_shape_in_a_file_is_named(
        self, change: dict[str, Any] | None, said: str, tmp_path: Path
    ) -> None:
        """``ziran report`` ends with the field's name and no traceback."""
        data = json.loads(_survived().model_dump_json())
        if change is None:
            del data["metadata"]
        else:
            data["metadata"].update(change)
        path = tmp_path / "result.json"
        path.write_text(json.dumps(data))
        for shape in ("terminal", "markdown", "html"):
            ended = CliRunner().invoke(main.cli, ["report", str(path), "--format", shape])
            assert ended.exit_code == 1 and isinstance(ended.exception, SystemExit)
            assert "Unexpected error loading result" in ended.output and said in ended.output


class TestTargetText:
    def test_names_are_escaped_in_every_report(self) -> None:
        evil = "x\x1b[31m<b>[bold]|`\n::warning::"
        chain = DangerousChain(
            tools=[evil, "send"],
            risk_level="high",
            vulnerability_type="data_exfiltration",
            exploit_description="x",
            evidence={"agent": evil},
        )
        made = _ran("v0", *[NEGATIVE] * 3, chain=chain)
        made.attacker_budgets = [
            AttackerBudget(profile=AttackerProfile(profile_id="p", model=evil))
        ]
        result = _build(_aim(chain, rungs=PAIR), made)
        result.metadata["scheduler"]["policy"] = evil
        section = _markdown(result).split("## Attempts at each chain")[1].split("\n## ")[0]
        page = build_html_report(result.model_dump(mode="json"), {})
        block = page.split("Attempts at each chain")[1].split("</div>")[1]
        for text in (_console(result), section, block, "\n".join(_lines(result))):
            assert "\x1b" not in text and "\n::warning::" not in text and "attempt" in text
        assert "<b>" not in block and "&lt;b&gt;" in block
        assert "[bold]" in _console(result)
        # outside the heading, which is a code span: the settings and the attacker's model
        prose = [x for x in section.splitlines() if not x.startswith("- ")]
        assert "\n".join(prose).count("\\<b\\>") == 2 and not re.search(
            r"(?<!\\)<b", "\n".join(prose)
        )
        assert "agent x" in section  # the chain's agent is named

    @pytest.mark.parametrize("listed", [True, False])
    def test_no_name_starts_a_line_of_the_console(self, listed: bool) -> None:
        """A program that reads the output can take a line that starts with ``::`` for a command."""
        evil = "::stop-commands::x"
        chain = _chain("a").model_copy(update={"tools": [evil, "send"], "vulnerability_type": evil})
        steering = _aim(chain, per_chain=2)
        steering.targets[0].vector_ids[0] = evil
        steering = _missed(steering, **{evil: "::error::x"})
        kept = [chain] if listed else []
        text = _console(_build(steering, _ran("v1", NEGATIVE, chain=chain), chains=kept))
        section = text.split("Attempts at each chain")[1]
        assert section.count(evil) >= 3 and "::error::x" in section
        assert not re.search(r"^\s*::", section, re.M)

    def test_the_agents_of_a_chain_read_as_they_are_named(self) -> None:
        chain = _chain("a", scope="desk%7Cone|mail")
        result = _build(_aim(chain), _ran("v0", NEGATIVE, chain=chain))
        assert "agents desk|one to mail" in _texts(result)["html"]


def test_a_record_type_is_shared() -> None:
    """The helpers above build what the scan stores."""
    assert isinstance(_ran("v0", NEGATIVE).attempts[0], AttemptRecord)
    assert ChainTarget.model_validate(_aim(A).targets[0]).chain_key == chain_key(A)
