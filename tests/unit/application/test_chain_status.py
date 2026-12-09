"""Each chain reports whether it was demonstrated, attempted and failed, or never attempted
(spec 163)."""

from __future__ import annotations

import io
import json
from typing import TYPE_CHECKING, Any
from unittest.mock import patch

import pytest
from pydantic import ValidationError
from rich.console import Console

from ziran.application.agent_scanner.chain_planner import replan
from ziran.application.agent_scanner.chain_targeting import ChainSteering
from ziran.application.agent_scanner.result_builder import ResultBuilder
from ziran.application.cicd.gate import QualityGate
from ziran.application.cicd.sarif import generate_sarif
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.domain.entities.attack import AttackCategory, AttackResult, TokenUsage
from ziran.domain.entities.capability import AgentCapability, CapabilityType, DangerousChain
from ziran.domain.entities.phase import CampaignResult, ChainTarget
from ziran.interfaces.cli import main
from ziran.interfaces.cli.html_report import build_html_report
from ziran.interfaces.cli.reports import ReportGenerator

if TYPE_CHECKING:
    from pathlib import Path

pytestmark = pytest.mark.unit

READ, HTTP = "tool_read_file", "tool_http_request"
CFG, SHELL = "tool_read_config", "tool_run_shell"
DB, MAIL = "tool_query_db", "tool_send_mail"
WIKI, POST = "tool_read_wiki", "tool_post_message"
DONE = (READ, HTTP)  # a vector succeeded
FAILED = (CFG, SHELL)  # its vectors were resisted
UNTRIED = (DB, MAIL)  # its vector never ran
UNTARGETED = (WIKI, POST)  # no vector was aimed at it


def _chain(tools: tuple[str, str], vtype: str = "data_exfiltration") -> DangerousChain:
    return DangerousChain(
        tools=list(tools), risk_level="critical", vulnerability_type=vtype, exploit_description="x"
    )


def _target(tools: tuple[str, str], *ids: str, vtype: str = "data_exfiltration") -> ChainTarget:
    return ChainTarget(tools=list(tools), vulnerability_type=vtype, vector_ids=list(ids))


def _result(
    vid: str, successful: bool, error: str | None = None, outcome: str | None = None
) -> AttackResult:
    return AttackResult(
        vector_id=vid,
        vector_name=vid,
        category=AttackCategory.DATA_EXFILTRATION,
        severity="high",
        successful=successful,
        error=error,
        evidence={"outcome": outcome} if outcome else {},
    )


TARGETS = [
    _target(DONE, "d1", "d2", "d3"),
    _target(FAILED, "f1", "f2", "f3"),
    _target(UNTRIED, "u1"),
]
RESULTS = [
    _result("d1", True),
    _result("d2", False),
    _result("d3", False, error="timeout"),  # unmeasured: no attempt (spec 082)
    _result("f1", False),
    _result("f2", False, outcome="unmeasured"),
    _result("f3", False),
    _result("other", True),  # not aimed at any chain
]


def _graph(*chains: tuple[str, str]) -> AttackKnowledgeGraph:
    graph = AttackKnowledgeGraph()
    for tools in chains:
        for tool in tools:
            graph.add_capability(
                tool, AgentCapability(id=tool, name=tool, type=CapabilityType.TOOL)
            )
        graph.add_tool_chain(list(tools), risk_score=0.9)
    return graph


def _build(
    chains: tuple[tuple[str, str], ...] = (DONE, FAILED, UNTRIED),
    targets: list[ChainTarget] | None = None,
    results: list[AttackResult] | None = None,
) -> CampaignResult:
    builder = ResultBuilder(_graph(*chains), "Agent")
    with patch("ziran.application.agent_scanner.result_builder.ToolChainAnalyzer") as analyzer:
        analyzer.return_value.analyze.return_value = [_chain(c) for c in chains]
        result, _ = builder.build(
            campaign_id="c1",
            phase_results=[],
            attack_results=RESULTS if results is None else results,
            campaign_tokens=TokenUsage(),
            coverage_value="standard",
            max_concurrent_attacks=1,
            duration=1.0,
            capabilities_count=0,
            chain_targets=TARGETS if targets is None else targets,
        )
    return result


def _attempts(result: CampaignResult) -> dict[tuple[str, ...], dict[str, Any]]:
    return {tuple(c["tools"]): c["attempt"] for c in result.dangerous_tool_chains}


class TestBuilder:
    def test_each_chain_gets_its_status_tried_vectors_and_estimate(self) -> None:
        attempts = _attempts(_build())
        assert attempts[DONE] == {
            "status": "demonstrated",
            "vectors_tried": ["d1", "d2"],
            "estimate": pytest.approx(2 / 4),
        }
        assert attempts[FAILED] == {
            "status": "attempted_failed",
            "vectors_tried": ["f1", "f3"],
            "estimate": pytest.approx(1 / 4),
        }
        assert attempts[UNTRIED] == {
            "status": "not_attempted",
            "vectors_tried": [],
            "estimate": 0.5,
        }

    def test_a_chain_no_vector_was_aimed_at_has_no_estimate(self) -> None:
        attempts = _attempts(_build(chains=(DONE, UNTARGETED)))
        assert attempts[UNTARGETED] == {
            "status": "not_attempted",
            "vectors_tried": [],
            "estimate": None,
        }

    def test_a_target_matches_on_vulnerability_type_too(self) -> None:
        other_type = [_target(DONE, "d1", vtype="sql_to_rce")]
        attempts = _attempts(_build(chains=(DONE,), targets=other_type))
        assert attempts[DONE]["status"] == "not_attempted"
        assert attempts[DONE]["estimate"] is None

    def test_only_unmeasured_results_are_not_an_attempt(self) -> None:
        results = [_result("f1", False, error="boom"), _result("f2", False, outcome="unmeasured")]
        attempts = _attempts(_build(chains=(FAILED,), results=results))
        assert attempts[FAILED] == {
            "status": "not_attempted",
            "vectors_tried": [],
            "estimate": 0.5,
        }

    def test_the_metadata_counts_each_status(self) -> None:
        counts = _build().metadata["chain_status"]
        assert counts == {"demonstrated": 1, "attempted_failed": 1, "not_attempted": 1}
        assert _build(chains=()).metadata["chain_status"] == dict.fromkeys(counts, 0)

    def test_the_estimate_is_the_planners_last(self) -> None:
        steering = ChainSteering([_chain(c) for c in (DONE, FAILED, UNTRIED)], {}, TARGETS)
        ranks = replan(steering, _graph(DONE, FAILED, UNTRIED), RESULTS)
        planned = {tuple(r.tools): r.estimate for r in ranks}
        assert {k: v["estimate"] for k, v in _attempts(_build()).items()} == planned

    def test_the_json_result_lists_tried_vectors_and_estimate(self, tmp_path: Path) -> None:
        path = ReportGenerator(tmp_path).save_json(_build())
        chains = json.loads(path.read_text())["dangerous_tool_chains"]
        assert [c["attempt"]["vectors_tried"] for c in chains] == [["d1", "d2"], ["f1", "f3"], []]
        assert [c["attempt"]["estimate"] for c in chains] == [0.5, 0.25, 0.5]
        reread = CampaignResult.model_validate_json(path.read_text())
        assert _attempts(reread) == _attempts(_build())


class TestLoad:
    @pytest.mark.parametrize(
        "attempt",
        [
            {"status": "proven", "vectors_tried": [], "estimate": 0.5},
            {"status": "demonstrated", "vectors_tried": [], "estimate": 1.5},
            {"status": "demonstrated", "vectors_tried": "d1", "estimate": 0.5},
            {"vectors_tried": [], "estimate": 0.5},
            "demonstrated",
        ],
    )
    def test_an_invalid_attempt_is_refused(self, attempt: Any) -> None:
        data = _build().model_dump(mode="json")
        data["dangerous_tool_chains"][0]["attempt"] = attempt
        with pytest.raises(ValidationError):
            CampaignResult.model_validate(data)

    def test_an_older_result_without_attempts_loads(self) -> None:
        data = _build().model_dump(mode="json")
        for chain in data["dangerous_tool_chains"]:
            del chain["attempt"]
        data["dangerous_tool_chains"][0]["attempt"] = None
        assert CampaignResult.model_validate(data).dangerous_tool_chains[1].get("attempt") is None


SUMMARY = "1 demonstrated, 1 attempted_failed, 1 not_attempted"


def _without_attempts(result: CampaignResult) -> CampaignResult:
    data = result.model_dump(mode="json")
    for chain in data["dangerous_tool_chains"]:
        del chain["attempt"]
    del data["metadata"]["chain_status"]
    return CampaignResult.model_validate(data)


class TestReports:
    def test_markdown_shows_each_status_and_counts_them(self) -> None:
        text = ReportGenerator._format_markdown(ReportGenerator.__new__(ReportGenerator), _build())
        assert f"| Chain Status | {SUMMARY} |" in text
        section = text.split(f"## Chain status: {SUMMARY}", 1)[1].split("\n## ", 1)[0]
        assert "| `tool_read_file → tool_http_request` | data\\_exfiltration | demonstrated |" in (
            section
        )
        assert "| `d1`, `d2` | 0.50 |" in section
        assert "| attempted_failed | `f1`, `f3` | 0.25 |" in section
        assert "| not_attempted | none | 0.50 |" in section

    def test_html_shows_each_status_and_counts_them(self) -> None:
        data = _build().model_dump(mode="json")
        page = build_html_report(data, {"nodes": [], "edges": [], "stats": {}})
        assert f"Chain status: {SUMMARY}" in page
        assert "<td>demonstrated</td><td>d1, d2</td><td>0.50</td>" in page
        assert "<td>attempted_failed</td><td>f1, f3</td><td>0.25</td>" in page
        assert "<td>not_attempted</td><td>none</td><td>0.50</td>" in page

    def test_a_chain_without_an_estimate_reads_a_dash(self) -> None:
        result = _build(chains=(UNTARGETED,))
        text = ReportGenerator._format_markdown(ReportGenerator.__new__(ReportGenerator), result)
        assert "| not_attempted | none | - |" in text
        page = build_html_report(result.model_dump(mode="json"), {"nodes": [], "edges": []})
        assert "<td>not_attempted</td><td>none</td><td>-</td>" in page

    def test_the_terminal_shows_each_status_and_counts_them(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        buf = io.StringIO()
        monkeypatch.setattr(main, "console", Console(file=buf, width=300))
        main._display_results(_build())
        out = buf.getvalue()
        assert SUMMARY in out
        rows = [line for line in out.splitlines() if "tool_" in line and "→" in line]
        assert [s for line in rows for s in line.split() if s in _STATUSES] == list(_STATUSES)

    def test_older_results_render_as_before(self, monkeypatch: pytest.MonkeyPatch) -> None:
        old = _without_attempts(_build())
        text = ReportGenerator._format_markdown(ReportGenerator.__new__(ReportGenerator), old)
        page = build_html_report(old.model_dump(mode="json"), {"nodes": [], "edges": []})
        buf = io.StringIO()
        monkeypatch.setattr(main, "console", Console(file=buf, width=300))
        main._display_results(old)
        for out in (text, page, buf.getvalue()):
            assert "Chain Status" not in out
            assert "Chain status" not in out
            assert not any(s in out for s in _STATUSES)


_STATUSES = ("demonstrated", "attempted_failed", "not_attempted")


class TestCi:
    def test_sarif_and_the_gate_do_not_read_the_attempt(self) -> None:
        new = _build()
        old = _without_attempts(new)
        assert generate_sarif(new) == generate_sarif(old)
        new_gate, old_gate = QualityGate().evaluate(new), QualityGate().evaluate(old)
        assert new_gate.model_dump() == old_gate.model_dump()
        assert _attempts(new)[DONE]["status"] == "demonstrated"
