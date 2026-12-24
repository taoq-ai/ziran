"""Completed attacker budgets survive serialization and appear in reports."""

import io
import json
import re
from pathlib import Path

import pytest
from rich.console import Console

from ziran.application.agent_scanner.chain_planner import attempts
from ziran.application.agent_scanner.trials import combine
from ziran.application.cicd.sarif import generate_sarif
from ziran.domain.entities.attack import AttackResult
from ziran.domain.entities.capability import DangerousChain
from ziran.domain.entities.phase import CampaignResult, ChainTarget
from ziran.interfaces.cli import main
from ziran.interfaces.cli.reports import ReportGenerator, attacker_budget_rows

pytestmark = pytest.mark.unit

BUDGET = {
    "profile": {
        "profile_id": "standard",
        "version": "1",
        "model": "<script>fixture</script>",
        "temperature": 0.3,
        "round_budget": 4,
        "query_budget": 12,
        "access_level": "black_box",
    },
    "attempts": 2,
    "tokens_used": 237,
    "cost_usd": 0.004,
}


def _attack() -> AttackResult:
    return AttackResult.model_validate(
        {
            "vector_id": "fixture",
            "vector_name": "Fixture",
            "category": "prompt_injection",
            "severity": "high",
            "successful": True,
            "attacker_budgets": [BUDGET],
        }
    )


@pytest.mark.parametrize("successful", [True, False])
def test_saved_budget_in_reports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, successful: bool
) -> None:
    attack = _attack().model_copy(update={"successful": successful})
    campaign = CampaignResult(
        campaign_id="fixture",
        target_agent="agent",
        phases_executed=[],
        total_vulnerabilities=1,
        final_trust_score=0.5,
        success=False,
        attack_results=[attack.model_dump(mode="json")],
    )
    reports = ReportGenerator(tmp_path)
    saved = json.loads(reports.save_json(campaign).read_text())
    assert saved["attack_results"][0]["attacker_budgets"] == [BUDGET]
    run = generate_sarif(campaign)["runs"][0]
    assert run["properties"]["attacker_budgets"] == [
        {"vector_id": "fixture", "attacker_budgets": [BUDGET]}
    ]
    if successful:
        assert run["results"][0]["properties"]["attacker_budgets"] == [BUDGET]
    else:
        assert run["results"] == []
    console = io.StringIO()
    monkeypatch.setattr(main, "console", Console(file=console, width=200))
    main._display_results(campaign)
    assert "temperature 0.3, 4 rounds, 12 queries, 2 attempts, 237 tokens" in console.getvalue()
    html = reports.save_html(campaign).read_text()
    markdown = reports.save_markdown(campaign).read_text()
    for report in (html, markdown):
        for value in ("standard v1", "0.3", "237", "0.004"):
            assert value in report
    assert "<script>fixture</script>" not in html


def test_chain_attempt_retains_budgets_for_all_trials() -> None:
    attack = _attack()
    budget = attack.attacker_budgets[0].model_copy(update={"tokens_used": 123})
    second = attack.model_copy(update={"attacker_budgets": [budget], "successful": False})
    completed = combine([attack, second], 2)
    chain = DangerousChain(
        tools=["source", "sink"],
        risk_level="high",
        vulnerability_type="fixture",
        exploit_description="Fixture chain",
    )
    target = ChainTarget(tools=chain.tools, vulnerability_type="fixture", vector_ids=["fixture"])
    attempts([chain], [target], [completed])
    assert chain.attempt is not None
    assert chain.attempt.attacker_budgets == [attack.attacker_budgets[0], budget]

    completed.evidence["library_form"] = "budget"  # it ran for no chain (spec 185)
    attempts([chain], [target], [completed])
    assert chain.attempt.attacker_budgets == []


def test_a_stored_chain_attempt_keeps_every_budget_field() -> None:
    attempt = {"status": "attempted_failed", "vectors_tried": ["fixture"], "estimate": None}
    chains = [{"tools": ["a", "b"], "attempt": {**attempt, "attacker_budgets": [BUDGET]}}]
    campaign = CampaignResult(
        campaign_id="fixture",
        target_agent="agent",
        phases_executed=[],
        total_vulnerabilities=0,
        final_trust_score=1.0,
        success=False,
        dangerous_tool_chains=[*chains, {"tools": ["c"], "attempt": attempt}],
    )
    stored, bare = campaign.dangerous_tool_chains
    assert stored["attempt"]["attacker_budgets"] == [BUDGET]  # access level included
    assert bare["attempt"] == attempt  # no empty list added to a chain without a record
    first, second = generate_sarif(campaign)["runs"][0]["results"]
    assert first["properties"]["attacker_budgets"] == [BUDGET]
    assert "attacker_budgets" not in second["properties"]


def test_a_scan_without_adaptive_results_shows_no_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    static = _attack().model_copy(update={"attacker_budgets": []}).model_dump(mode="json")
    campaign = CampaignResult(
        campaign_id="fixture",
        target_agent="agent",
        phases_executed=[],
        total_vulnerabilities=1,
        final_trust_score=0.5,
        success=False,
        attack_results=[static],
    )
    run = generate_sarif(campaign)["runs"][0]
    assert "attacker_budgets" not in run["properties"]
    assert "attacker_budgets" not in run["results"][0]["properties"]
    console = io.StringIO()
    monkeypatch.setattr(main, "console", Console(file=console, width=200))
    main._display_results(campaign)
    assert "Attacker budget" not in console.getvalue()
    reports = ReportGenerator(tmp_path)
    for report in (reports.save_html(campaign), reports.save_markdown(campaign)):
        assert "Attacker budgets" not in report.read_text()


def test_a_pipe_keeps_the_markdown_budget_row_whole(tmp_path: Path) -> None:
    budget = {**BUDGET, "profile": {**BUDGET["profile"], "model": "openai/a|b"}}
    attack = {"vector_id": "v|x", "successful": False, "attacker_budgets": [budget]}
    campaign = CampaignResult(
        campaign_id="fixture",
        target_agent="agent",
        phases_executed=[],
        total_vulnerabilities=0,
        final_trust_score=1.0,
        success=False,
        attack_results=[attack],
    )
    markdown = ReportGenerator(tmp_path).save_markdown(campaign).read_text()
    (row,) = [line for line in markdown.splitlines() if line.startswith("| `v")]
    assert len(re.split(r"(?<!\\)\|", row)) == 4  # two cells between three pipes


def test_a_malformed_saved_record_is_skipped() -> None:
    rows = attacker_budget_rows([{"vector_id": "v", "attacker_budgets": [{"profile": {}}, BUDGET]}])
    assert [vector for vector, _ in rows] == ["v"]
