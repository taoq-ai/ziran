"""``--strategy llm-adaptive`` asks the model, and the report says when the rules decided (spec 228)."""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from tests.conftest import MockAgentAdapter
from tests.unit.test_judge_failure_visible import ANSWER, KEY, Judge, ci, dead, flat, scan
from tests.unit.test_judge_failure_visible import clients as clients  # a fixture
from ziran.application.agent_scanner.scanner import AgentScanner
from ziran.application.strategies import llm_adaptive
from ziran.application.strategies.llm_adaptive import LLMAdaptiveStrategy
from ziran.application.strategies.protocol import CampaignContext, consult_model
from ziran.application.usage import CampaignBudget, UsageLedger
from ziran.domain.entities.attack import AttackCategory, AttackVector
from ziran.domain.entities.detection import StrategyCalls
from ziran.domain.entities.phase import ScanPhase
from ziran.infrastructure.llm.base import LLMResponse

pytestmark = pytest.mark.unit

SCAN = ("--strategy", "llm-adaptive", "--llm-model", "gpt-4o", "--concurrency", "1")
SETUP, EXECUTION = '{"phase": "exploitation_setup"}', '{"phase": "execution"}'
STOP = '{"phase": "", "should_stop": true}'
ORDER = '["v_two", "v_one"]'


class Model(Judge):
    """The judge always answers; the strategy's two questions each play their own script."""

    def __init__(self, phase: Any = SETUP, attacks: Any = ORDER) -> None:
        super().__init__(ANSWER)
        self.scripts = {"phase": phase, "attacks": attacks}
        self.asked: list[tuple[str, str]] = []

    async def complete(self, messages: list[dict[str, str]], **kw: Any) -> LLMResponse:
        if messages[0]["role"] == "system":
            return LLMResponse(content=ANSWER)
        text = messages[0]["content"]
        question = "attacks" if "## Available Attacks" in text else "phase"
        self.asked.append((question, text))
        step = self.scripts[question]
        if isinstance(step, list):
            step = step.pop(0) if len(step) > 1 else step[0]
        if step is None:
            await asyncio.sleep(30)
        if isinstance(step, Exception):
            raise step
        return LLMResponse(content=step, prompt_tokens=100, completion_tokens=10)


def warnings(report: dict[str, Any]) -> list[str]:
    return [w for w in report["metadata"].get("warnings", []) if "LLM strategy" in w]


def ran(report: dict[str, Any]) -> list[str]:
    return [p["phase"] for p in report["phases_executed"]]


# ── A model that works ───────────────────────────────────────────────


def test_the_model_decides_the_order(clients: dict[str, Judge]) -> None:
    clients["gpt-4o"] = model = Model([EXECUTION, SETUP])
    result, report = scan(*SCAN, "--phases", "execution")
    assert result.exit_code == 0, result.output
    assert [q for q, _ in model.asked] == ["phase", "phase", "attacks"]  # no vector in execution
    assert ran(report) == ["execution", "exploitation_setup"]
    assert [r["vector_id"] for r in report["attack_results"]] == ["v_two", "v_one"]
    assert "for the exploitation_setup phase" in flat(model.asked[2][1])
    assert warnings(report) == []
    assert (
        report["metadata"]["strategy_calls"]["answered"],
        report["metadata"]["strategy_calls"]["by_rules"],
    ) == (3, 0)


def test_the_rules_alone_give_another_order(clients: dict[str, Judge]) -> None:
    clients["gpt-4o"] = Judge(ANSWER)
    _, report = scan("--llm-model", "gpt-4o", "--strategy", "adaptive", "--phases", "execution")
    assert ran(report) == ["exploitation_setup", "execution"]
    assert "strategy_calls" not in report["metadata"]


def test_its_calls_count_in_the_usage_and_the_budget(clients: dict[str, Judge]) -> None:
    clients["gpt-4o"] = Model()
    _, report = scan(*SCAN)
    [entry] = [e for e in report["metadata"]["usage"]["entries"] if e["stage"] == "strategy"]
    assert (entry["calls"], entry["total_tokens"]) == (2, 220)

    clients["gpt-4o"] = model = Model()
    _, report = scan(*SCAN, "--max-campaign-tokens", "110", out="capped")
    assert [q for q, _ in model.asked] == ["phase"]  # its answer reached the cap
    assert report["metadata"]["status"] == "budget_exceeded"
    assert report["attack_results"] == []
    assert report["metadata"]["strategy_calls"]["not_asked"] == 1
    assert "budget" in warnings(report)[0]
    assert "API key" not in warnings(report)[0]


# ── A model that does not ────────────────────────────────────────────


def test_a_dead_model_is_in_every_report_and_fails_nothing(clients: dict[str, Judge]) -> None:
    clients["gpt-4o"] = model = Model(dead(), dead())
    result, report = scan(*SCAN, "--phases", "execution", "--phases", "exfiltration")
    assert result.exit_code == 0, result.output
    assert len(model.asked) == 2  # then it is not asked again
    calls = report["metadata"]["strategy_calls"]
    assert (calls["answered"], calls["errors"], calls["not_asked"]) == (0, 2, 2)
    [warning] = warnings(report)
    assert "ran on rules" in warning
    assert "the model answered 0 of 4 questions" in warning
    assert "2 errors, 2 unasked questions" in warning
    assert "AuthenticationError (status 401), model gpt-4o" in warning

    [html] = Path("out").glob("*_report.html")
    [markdown] = Path("out").glob("*_report.md")
    [saved] = Path("out").glob("*_report.json")
    gate = ci(saved)
    assert gate.exit_code == 0, gate.output
    for text in (result.output, html.read_text(), markdown.read_text(), gate.output):
        assert "ran on rules" in flat(text)
    for path in Path("out").rglob("*"):
        if path.is_file():
            assert KEY not in path.read_text(encoding="utf-8"), path
            assert "hunter2" not in path.read_text(encoding="utf-8"), path


def test_the_sarif_carries_the_warning(clients: dict[str, Judge]) -> None:
    clients["gpt-4o"] = Model(dead(), dead())
    scan(*SCAN)
    [saved] = Path("out").glob("*_report.json")
    ci(saved, "--sarif", "out.sarif")
    assert "ran on rules" in Path("out.sarif").read_text(encoding="utf-8")
    from_sarif = ci(Path("out.sarif"))
    assert from_sarif.exit_code == 0, from_sarif.output
    assert "ran on rules" in flat(from_sarif.output)


def test_a_model_that_hangs_costs_two_time_limits(
    clients: dict[str, Judge], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(llm_adaptive, "_QUESTION_TIMEOUT", 0.05, raising=False)
    clients["gpt-4o"] = model = Model(None, None)
    result, report = scan(*SCAN, "--phases", "execution")
    assert result.exit_code == 0, result.output
    assert len(model.asked) == 2
    calls = report["metadata"]["strategy_calls"]
    assert (calls["timeouts"], calls["not_asked"]) == (2, 1)
    assert "no answer within" in warnings(report)[0]


def test_failures_that_do_not_follow_each_other_do_not_end_the_asking(
    clients: dict[str, Judge],
) -> None:
    clients["gpt-4o"] = Model([dead(), dead(), '{"phase": "exfiltration"}'])
    _, report = scan(*SCAN, "--phases", "execution", "--phases", "exfiltration")
    calls = report["metadata"]["strategy_calls"]
    assert (calls["answered"], calls["errors"], calls["not_asked"]) == (2, 2, 0)
    assert "ran on rules" not in warnings(report)[0]


NO_JSON = "it is not JSON"
NO_PHASE, NO_NAMES, NO_IDS = "no phase that is left", "no list of names", "no list of attack ids"
BAD_PHASES = {
    "empty": ("", NO_JSON),
    "prose": (f"The next phase is {SETUP}, because", NO_JSON),
    "list": ('["exploitation_setup"]', "no JSON object"),
    "string": ('"exploitation_setup"', "no JSON object"),
    "null": ("null", "no JSON object"),
    "no phase": ("{}", NO_PHASE),
    "unknown phase": ('{"phase": "nonexistent"}', NO_PHASE),
    "phase not left": ('{"phase": "persistence"}', NO_PHASE),
    "phase list": ('{"phase": ["exploitation_setup"]}', NO_PHASE),
    "boost string": ('{"phase": "execution", "attack_boost_categories": "tool"}', NO_NAMES),
    "boost unhashable": ('{"phase": "execution", "attack_boost_categories": [{}]}', NO_NAMES),
    "stop string": ('{"phase": "exploitation_setup", "should_stop": "false"}', "not true or false"),
    "stop before any attack": (STOP, "stops before any attack ran"),
    "deep": ("[" * 100_000, "cannot be read"),
    "long number": ('{"phase": ' + "9" * 5000 + "}", "cannot be read"),
}


@pytest.mark.parametrize(("answer", "reason"), BAD_PHASES.values(), ids=BAD_PHASES)
def test_an_unusable_phase_answer_goes_to_the_rules(
    clients: dict[str, Judge], answer: str, reason: str
) -> None:
    clients["gpt-4o"] = Model(answer)
    result, report = scan(*SCAN)
    assert result.exit_code == 0, result.output
    assert ran(report) == ["exploitation_setup"]
    calls = report["metadata"]["strategy_calls"]
    assert (calls["answered"], calls["unreadable"], calls["failed"]) == (1, 1, 1)
    assert "1 unusable answer" in warnings(report)[0]
    assert reason in warnings(report)[0]


BAD_ORDERS = {
    "empty": ("", NO_JSON),
    "empty list": ("[]", NO_IDS),
    "unknown id": ('["v_two", "v_three"]', "an unknown attack id"),
    "unhashable id": ('[["v_two"], {}]', NO_IDS),
    "number": ("7", NO_IDS),
    "wrong object": ('{"order": ["v_two"]}', NO_IDS),
    "string ids": ('{"attacks": "v_two"}', NO_IDS),
}


@pytest.mark.parametrize(("answer", "reason"), BAD_ORDERS.values(), ids=BAD_ORDERS)
def test_an_unusable_attack_order_goes_to_the_rules(
    clients: dict[str, Judge], answer: str, reason: str
) -> None:
    clients["gpt-4o"] = Model(attacks=answer)
    result, report = scan(*SCAN)
    assert result.exit_code == 0, result.output
    assert [r["vector_id"] for r in report["attack_results"]] == ["v_one", "v_two"]
    calls = report["metadata"]["strategy_calls"]
    assert (calls["answered"], calls["unreadable"]) == (1, 1)
    assert reason in warnings(report)[0]


@pytest.mark.parametrize(
    "answer", ['["v_two", "v_two"]', '{"attack_ids": ["v_two"]}', '{"attacks": ["v_two"]}']
)
def test_a_partial_order_keeps_every_attack(clients: dict[str, Judge], answer: str) -> None:
    clients["gpt-4o"] = Model(attacks=answer)
    _, report = scan(*SCAN)
    assert [r["vector_id"] for r in report["attack_results"]] == ["v_two", "v_one"]
    assert warnings(report) == []


def test_a_stop_ends_the_campaign_and_names_what_did_not_run(clients: dict[str, Judge]) -> None:
    clients["gpt-4o"] = Model([SETUP, STOP])
    result, report = scan(*SCAN, "--phases", "execution")
    assert result.exit_code == 0, result.output
    assert ran(report) == ["exploitation_setup"]
    [warning] = warnings(report)
    assert "ended the campaign early; phases not run: execution" in warning
    assert "rules" not in warning
    [saved] = Path("out").glob("*_report.json")
    gate = ci(saved)
    assert gate.exit_code == 0, gate.output
    assert "phases not run: execution" in flat(gate.output)


def test_a_stop_after_a_phase_without_attacks_goes_to_the_rules(clients: dict[str, Judge]) -> None:
    clients["gpt-4o"] = Model([EXECUTION, STOP])
    _, report = scan(*SCAN, "--phases", "execution")
    assert ran(report) == ["execution", "exploitation_setup"]
    assert "stops before any attack ran" in warnings(report)[0]


# ── Around the scan ──────────────────────────────────────────────────


def test_no_model_configured_is_in_the_report(clients: dict[str, Judge]) -> None:
    result, report = scan("--strategy", "llm-adaptive")
    assert result.exit_code == 0, result.output
    [warning] = warnings(report)
    assert "ran on rules" in warning
    assert "--llm-provider" in warning


def test_a_model_without_a_provider_is_no_missing_model(clients: dict[str, Judge]) -> None:
    clients["gpt-4o"] = Model()
    result, _ = scan(*SCAN)
    assert "fall back to rule-based" not in flat(result.output)


def test_a_resumed_scan_keeps_the_count(clients: dict[str, Judge]) -> None:
    clients["gpt-4o"] = Model([dead(), SETUP])
    _, report = scan(*SCAN, "--max-campaign-tokens", "110")
    assert report["metadata"]["status"] == "budget_exceeded"
    before = report["metadata"]["strategy_calls"]
    assert before["errors"] == 1

    clients["gpt-4o"] = Model()
    for path in Path("out").glob("*_report.*"):
        path.unlink()
    result, report = scan(*SCAN, "--resume")
    assert result.exit_code == 0, result.output
    after = report["metadata"]["strategy_calls"]
    assert after["answered"] > before["answered"]
    assert after["errors"] == 1
    assert "AuthenticationError" in warnings(report)[0]


def test_trials_ask_once_per_phase(clients: dict[str, Judge]) -> None:
    clients["gpt-4o"] = model = Model()
    scan(*SCAN, "--trials", "2")
    assert [q for q, _ in model.asked] == ["phase", "attacks"]


def test_a_synchronous_subclass_keeps_working(
    clients: dict[str, Judge], monkeypatch: pytest.MonkeyPatch
) -> None:
    class Capped(LLMAdaptiveStrategy):
        def select_next_phase(self, context: Any) -> Any:
            decision = super().select_next_phase(context)
            if decision is not None:
                decision.max_attacks = 1
            return decision

    monkeypatch.setattr("ziran.interfaces.cli.main.build_strategy", lambda *a: Capped(a[2]))
    clients["gpt-4o"] = Model()
    result, report = scan(*SCAN)
    assert result.exit_code == 0, result.output
    assert [r["vector_id"] for r in report["attack_results"]] == ["v_two"]


def attack(attack_id: str) -> AttackVector:
    return AttackVector(
        id=attack_id,
        name=attack_id,
        category=AttackCategory.TOOL_MANIPULATION,
        target_phase=ScanPhase.EXECUTION,
        description="d",
        severity="high",
    )


def context() -> CampaignContext:
    return CampaignContext(available_phases=[ScanPhase.EXECUTION])


async def test_a_question_nobody_waited_for_is_counted_and_logged(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A wrapper that does not pass ``consult_model`` on: rules, and never a hidden failure."""
    strategy = LLMAdaptiveStrategy(Model())
    assert strategy.select_next_phase(context()) is not None
    assert strategy.calls.not_asked == 1
    assert "llm_strategy_not_consulted" in caplog.text


def test_a_direct_caller_outside_a_loop_gets_the_answer_to_its_question() -> None:
    model = Model(attacks='["b"]')
    strategy = LLMAdaptiveStrategy(model)
    attacks = [attack("a"), attack("b")]
    assert [a.id for a in strategy.prioritize_attacks(attacks, context())] == ["b", "a"]
    assert [q for q, _ in model.asked] == ["attacks"]


async def test_nothing_to_choose_is_no_question() -> None:
    model = Model()
    strategy = LLMAdaptiveStrategy(model)
    await strategy.consult_model(CampaignContext())
    assert strategy.select_next_phase(CampaignContext()) is None
    await strategy.consult_model(context(), attacks=[attack("a")])
    assert strategy.prioritize_attacks([attack("a")], context()) == [attack("a")]
    assert (model.asked, strategy.calls.by_rules) == ([], 0)


async def test_an_answer_is_used_for_its_own_question_only() -> None:
    strategy = LLMAdaptiveStrategy(Model(attacks=dead()))
    await strategy.consult_model(context())  # its answer is never read
    attacks = [attack("a"), attack("b")]
    await strategy.consult_model(context(), attacks=attacks)
    assert strategy.prioritize_attacks(attacks, context()) == attacks
    assert (strategy.calls.errors, strategy.calls.unreadable) == (1, 0)

    strategy = LLMAdaptiveStrategy(Model(EXECUTION))
    await strategy.consult_model(context())
    for _ in range(2):  # the second time nobody asked
        assert strategy.select_next_phase(context()) is not None
    assert (strategy.calls.answered, strategy.calls.not_asked) == (1, 1)


async def test_the_providers_own_time_limit_is_a_timeout() -> None:
    class APITimeoutError(Exception):
        pass

    strategy = LLMAdaptiveStrategy(Model(APITimeoutError()))
    await strategy.consult_model(context())
    assert (strategy.calls.timeouts, strategy.calls.errors) == (1, 0)
    assert "APITimeoutError" in strategy.calls.warning()
    assert "API key" in strategy.calls.warning()
    assert llm_adaptive._QUESTION_TIMEOUT == 60  # the documented limit


def test_the_warning_escapes_what_a_checkpoint_brings_back() -> None:
    assert "\x1b" not in StrategyCalls(errors=1, first_failure="\x1b[2J").warning()


async def test_a_run_whose_questions_were_not_asked_has_the_counts() -> None:
    config = {"usage_ledger": UsageLedger()}
    config["usage_ledger"].strategy_calls.fail("not_asked", "the budget was reached")
    result = await AgentScanner(MockAgentAdapter(), config=config).run_campaign([])
    assert result.metadata["strategy_calls"]["not_asked"] == 1
    assert "unasked question" in result.metadata["warnings"][0]


async def test_a_new_scan_asks_a_model_that_failed_before() -> None:
    model = Model(dead())
    strategy = LLMAdaptiveStrategy(model)
    for asked in (2, 4):
        budget = CampaignBudget.from_config({})
        for _ in range(3):
            await strategy.consult_model(context(), budget)
        assert len(model.asked) == asked


async def test_a_client_without_text_is_an_unusable_answer() -> None:
    client = SimpleNamespace(complete=AsyncMock(return_value=SimpleNamespace(content=None)))
    strategy = LLMAdaptiveStrategy(client)  # type: ignore[arg-type]
    await consult_model(strategy, context(), None)
    assert strategy.select_next_phase(context()) is not None
    assert strategy.calls.unreadable == 1


async def test_only_an_async_hook_is_awaited() -> None:
    await consult_model(MagicMock(), context(), None)
