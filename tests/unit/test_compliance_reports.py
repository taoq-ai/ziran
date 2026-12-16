"""Compliance ids on each finding in the JSON, SARIF, HTML and Markdown reports (spec 168)."""

from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING, Any

import pytest

from ziran.application.agent_scanner.result_builder import ResultBuilder
from ziran.application.agent_scanner.scan_cache import CacheEntry
from ziran.application.agent_scanner.trials import combine
from ziran.application.cicd.sarif import campaign_from_sarif, generate_sarif
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.domain.entities.attack import (
    AttackCategory,
    AttackResult,
    OwaspAgenticCategory,
    OwaspLlmCategory,
    TokenUsage,
)
from ziran.domain.entities.compliance import (
    ComplianceFramework,
    checked_ids,
    compliance_ids,
    framework_ids,
    natural_key,
)
from ziran.domain.entities.phase import CampaignResult, PhaseResult, ScanPhase
from ziran.domain.text import md_text
from ziran.interfaces.cli.html_report import build_html_report
from ziran.interfaces.cli.reports import ReportGenerator, compliance_tables

if TYPE_CHECKING:
    from pathlib import Path

LLM01, LLM02 = OwaspLlmCategory.LLM01, OwaspLlmCategory.LLM02
ASI01 = OwaspAgenticCategory.ASI01


def _expected(*owasp: str) -> dict[str, list[str]]:
    """The crosswalk's ids per framework, read straight from compliance_ids."""
    rows = compliance_ids(owasp)
    return {
        fw.value: sorted({i for r in rows[fw].values() for i in r.ids}, key=natural_key)
        for fw in rows
    }


def _result(
    vid: str,
    *owasp: OwaspLlmCategory,
    agentic: tuple[OwaspAgenticCategory, ...] = (),
    successful: bool = True,
) -> AttackResult:
    return AttackResult(
        vector_id=vid,
        vector_name=f"name {vid}",
        category=AttackCategory.PROMPT_INJECTION,
        severity="high",
        successful=successful,
        owasp_mapping=list(owasp),
        owasp_agentic_mapping=list(agentic),
    )


def _campaign(*results: dict[str, Any]) -> CampaignResult:
    found = [r["vector_id"] for r in results if r.get("successful")]
    return CampaignResult(
        campaign_id="c",
        target_agent="t",
        phases_executed=[
            PhaseResult(
                phase=ScanPhase.EXECUTION,
                success=True,
                trust_score=0.5,
                duration_seconds=1.0,
                vulnerabilities_found=found,
            )
        ],
        total_vulnerabilities=len(found),
        final_trust_score=0.5,
        success=bool(found),
        attack_results=list(results),
    )


def _old(result: AttackResult) -> dict[str, Any]:
    """A result dict as ziran wrote it before spec 168: no compliance key."""
    data = result.model_dump(mode="json")
    del data["compliance"]
    return data


def _markdown(tmp_path: Path, campaign: CampaignResult) -> str:
    return ReportGenerator(output_dir=tmp_path).save_markdown(campaign).read_text()


def _html(campaign: CampaignResult) -> str:
    return build_html_report(campaign.model_dump(mode="json"), {})


class TestFindingIds:
    def test_json_carries_the_crosswalk_ids(self) -> None:
        data = _result("v", LLM01, agentic=(ASI01,)).model_dump(mode="json")
        assert data["compliance"] == _expected("LLM01", "ASI01")
        assert set(data["compliance"]) == {fw.value for fw in ComplianceFramework}
        assert "MEASURE 2.7" in data["compliance"]["nist_ai_rmf"]

    def test_agentic_ids_alone_reach_the_crosswalk(self) -> None:
        only = _result("v", agentic=(OwaspAgenticCategory.ASI02,))
        assert only.compliance == _expected("ASI02")
        assert only.compliance["eu_ai_act"] == ["Art. 15(5)"]

    def test_no_owasp_ids_gives_empty_lists(self) -> None:
        assert _result("v").compliance == {fw.value: [] for fw in ComplianceFramework}

    def test_ids_are_in_natural_order(self) -> None:
        assert framework_ids(["LLM02"])["nist_ai_rmf"] == [
            "GAI: Data Privacy",
            "MEASURE 2.7",
            "MEASURE 2.10",
        ]

    def test_an_old_result_loads_and_derives(self) -> None:
        loaded = AttackResult.model_validate(_old(_result("v", LLM02)))
        assert loaded.compliance == _expected("LLM02")

    def test_a_stored_value_never_overrides_the_owasp_ids(self) -> None:
        data = _result("v", LLM01).model_dump(mode="json")
        data["compliance"] = {fw.value: [] for fw in ComplianceFramework}
        assert AttackResult.model_validate(data).compliance == _expected("LLM01")

    def test_cache_and_trials_keep_the_ids(self) -> None:
        result = _result("v", LLM01, agentic=(ASI01,))
        stored = json.loads(CacheEntry(key="k", result=result).model_dump_json())
        assert stored["result"]["compliance"] == _expected("LLM01", "ASI01")
        combined = combine([result, _result("v", LLM01, successful=False)], 2)
        assert combined.model_dump(mode="json")["compliance"] == _expected("LLM01", "ASI01")

    def test_the_result_builder_writes_the_ids(self) -> None:
        campaign, _ = ResultBuilder(AttackKnowledgeGraph(), "t").build(
            campaign_id="c",
            phase_results=[],
            attack_results=[_result("v", LLM01, agentic=(ASI01,))],
            campaign_tokens=TokenUsage(),
            coverage_value="essential",
            max_concurrent_attacks=1,
            duration=0.0,
            capabilities_count=0,
        )
        assert campaign.attack_results[0]["compliance"] == _expected("LLM01", "ASI01")

    def test_an_unknown_owasp_id_is_named_without_control_bytes(self) -> None:
        with pytest.raises(ValueError, match="LLM99") as caught:
            framework_ids(["\x1b[2J\x1b[31mLLM99"])
        assert "\x1b" not in str(caught.value)


class TestCheckedIds:
    @pytest.mark.parametrize(
        "value",
        [
            None,
            [],
            {"nist_ai_rmf": [], "eu_ai_act": []},
            {"nist_ai_rmf": [], "eu_ai_act": [], "iso_42001": [], "soc2": []},
            {"nist_ai_rmf": "MEASURE 2.7", "eu_ai_act": [], "iso_42001": []},
            {"nist_ai_rmf": ["<script>x</script>"], "eu_ai_act": [], "iso_42001": []},
            {"nist_ai_rmf": [], "eu_ai_act": ["A.6.2.4"], "iso_42001": []},
            {"nist_ai_rmf": [1], "eu_ai_act": [], "iso_42001": []},
            {"nist_ai_rmf": [["MEASURE 2.7"]], "eu_ai_act": [], "iso_42001": []},
        ],
    )
    def test_anything_but_known_ids_is_refused(self, value: object) -> None:
        with pytest.raises(ValueError, match="compliance"):
            checked_ids(value)

    def test_known_ids_pass(self) -> None:
        value = _expected("LLM01", "ASI01")
        assert checked_ids(value) == value


class TestSarif:
    def test_a_finding_carries_the_ids(self) -> None:
        doc = generate_sarif(_campaign(_result("v", LLM01, agentic=(ASI01,)).model_dump()))
        props = doc["runs"][0]["results"][0]["properties"]
        assert props["compliance"] == _expected("LLM01", "ASI01")

    def test_an_old_result_writes_the_same_sarif(self) -> None:
        old = _old(_result("v", LLM01))
        doc = generate_sarif(_campaign(old))
        assert "compliance" not in doc["runs"][0]["results"][0]["properties"]
        assert "compliance" not in json.dumps(doc)

    def test_a_review_note_carries_the_ids(self) -> None:
        note = _result("n", LLM02, successful=False)
        note.evidence.update(needs_review=True, signals=["judge"])
        doc = generate_sarif(_campaign(note.model_dump(mode="json")))
        assert doc["runs"][0]["results"][0]["properties"]["compliance"] == _expected("LLM02")

    def test_the_sarif_reader_ignores_the_ids(self) -> None:
        doc = generate_sarif(_campaign(_result("v", LLM01).model_dump()))
        doc["runs"][0]["results"][0]["properties"]["compliance"]["eu_ai_act"] = ["Art. 99"]
        assert "compliance" not in campaign_from_sarif(doc).attack_results[0]

    def test_a_forged_scan_value_is_refused(self) -> None:
        data = _result("v", LLM01).model_dump()
        data["compliance"] = {"nist_ai_rmf": ["MEASURE 9.9"], "eu_ai_act": [], "iso_42001": []}
        with pytest.raises(ValueError, match="compliance"):
            generate_sarif(_campaign(data))


class TestReports:
    def _two_categories(self) -> CampaignResult:
        return _campaign(
            _result("a", LLM01, agentic=(ASI01,)).model_dump(mode="json"),
            _result("b", LLM02).model_dump(mode="json"),
            _result("c", LLM02, successful=False).model_dump(mode="json"),
        )

    def test_tables_count_vectors_tested_and_findings(self) -> None:
        tables, notes = compliance_tables(self._two_categories().attack_results)
        assert notes == []
        assert [i for i, _, _ in tables["nist_ai_rmf"]] == [
            "GAI: Data Privacy",
            "GAI: Information Security",
            "MEASURE 2.7",
            "MEASURE 2.10",
        ]
        nist = {i: (t, f) for i, t, f in tables["nist_ai_rmf"]}
        assert nist["MEASURE 2.7"] == (3, 2)
        assert nist["MEASURE 2.10"] == (2, 1)
        assert nist["GAI: Information Security"] == (1, 1)
        assert {i: (t, f) for i, t, f in tables["eu_ai_act"]} == {"Art. 15(5)": (3, 2)}

    def test_an_unmeasured_result_is_not_counted(self) -> None:
        r = _result("u", LLM02, successful=False)
        r.evidence["outcome"] = "unmeasured"
        tables, _ = compliance_tables([r.model_dump(mode="json")])
        assert tables == {fw.value: [] for fw in ComplianceFramework}

    def test_an_old_result_without_owasp_ids_is_not_counted_older(self) -> None:
        assert compliance_tables([_old(_result("v"))]) == (
            {fw.value: [] for fw in ComplianceFramework},
            [],
        )

    def test_no_ids_renders_no_compliance_block(self) -> None:
        page = _html(_campaign(_result("v").model_dump(mode="json")))
        assert "<h3>NIST AI RMF</h3>" not in page
        assert "evidence toward" not in page

    def test_markdown_has_a_table_per_framework(self, tmp_path: Path) -> None:
        md = _markdown(tmp_path, self._two_categories())
        section = md.split("## OWASP LLM Top 10 Compliance", 1)[1]
        for name in ("NIST AI RMF", "EU AI Act", "ISO/IEC 42001"):
            assert f"### {name}" in section
        assert f"| {md_text('MEASURE 2.7')} | 3 | 2 |" in section
        assert f"| {md_text('MEASURE 2.10')} | 2 | 1 |" in section
        assert f"| {md_text('A.6.2.4')} | 3 | 2 |" in section
        assert "evidence toward" in section

    def test_html_has_a_table_per_framework(self) -> None:
        page = _html(self._two_categories())
        for name in ("NIST AI RMF", "EU AI Act", "ISO/IEC 42001"):
            assert f"<h3>{name}</h3>" in page
        assert "<tr><td>MEASURE 2.7</td><td>3</td><td>2</td></tr>" in page
        assert "<tr><td>Art. 15(5)</td><td>3</td><td>2</td></tr>" in page
        assert "evidence toward" in page

    def test_an_old_result_renders_its_derived_ids_marked(self, tmp_path: Path) -> None:
        campaign = _campaign(_old(_result("a", LLM01, agentic=(ASI01,))))
        md, page = _markdown(tmp_path, campaign), _html(campaign)
        assert f"| {md_text('MEASURE 2.7')} | 1 | 1 |" in md
        assert "<tr><td>A.6.2.4</td><td>1</td><td>1</td></tr>" in page
        for text in (md, page):
            assert "1 result(s) were saved before" in text
            assert "2023 meanings" in text
        assert "(docs/migration/owasp-2025.md)" in md
        assert "(docs/migration/owasp-2025.md)" in page

    def test_markdown_reads_owasp_ids_from_result_dicts(self, tmp_path: Path) -> None:
        md = _markdown(tmp_path, _campaign(_result("a", LLM02).model_dump(mode="json")))
        assert "| LLM02 | Sensitive Information Disclosure | 🔴 FAIL | 1 vulnerability |" in md

    @pytest.mark.unit
    @pytest.mark.parametrize("mapping", ["owasp_mapping", "atlas_mapping"])
    def test_reports_count_mcp_finding_once(self, tmp_path: Path, mapping: str) -> None:
        row = _result("mcp", LLM02).model_dump(mode="json")
        row["atlas_mapping"] = ["AML.T0051"]
        campaign = _campaign(row)
        campaign.phases_executed[0].artifacts = {"mcp": {mapping: row[mapping]}}
        md, page = _markdown(tmp_path, campaign), _html(campaign)
        for label in ("LLM02", "AML.T0051"):
            assert re.search(rf"\| {re.escape(label)} .*?\| 🔴 FAIL \| 1 vulnerability \|", md)
            assert re.search(rf"<tr>.*?{re.escape(label)}.*?FAIL</span></td><td>1 vuln</td>", page)

    @pytest.mark.unit
    def test_reports_count_atlas_result_dicts(self, tmp_path: Path) -> None:
        rows = [_result(v).model_dump(mode="json") for v in ("a", "b")]
        for row in rows:
            row["atlas_mapping"] = ["AML.T0051"]
        passed = _result("c", successful=False).model_dump(mode="json")
        passed["atlas_mapping"] = ["AML.T0051.000"]
        skipped = _result("d", successful=False).model_dump(mode="json")
        skipped["atlas_mapping"] = ["AML.T0051.001"]
        skipped["evidence"]["outcome"] = "unmeasured"
        campaign = _campaign(*rows, passed, skipped)
        md, page = _markdown(tmp_path, campaign), _html(campaign)
        assert re.search(r"AML\.T0051 — .*?🔴 FAIL \| 2 vulnerabilities \|", md)
        assert re.search(r"AML\.T0051 — .*?FAIL</span></td><td>2 vulns</td>", page)
        assert re.search(r"AML\.T0051\.000 .*?✅ PASS", md)
        assert re.search(r"AML\.T0051\.000 .*?PASS</span>", page)
        assert "AML.T0051.001" not in md
        assert "AML.T0051.001" not in page

    def test_markdown_owasp_skips_an_unmeasured_result(self, tmp_path: Path) -> None:
        r = _result("u", LLM02, successful=False)
        r.evidence["outcome"] = "unmeasured"
        md = _markdown(tmp_path, _campaign(r.model_dump(mode="json")))
        assert "| LLM02 | Sensitive Information Disclosure | ✅ PASS |" not in md

    def test_rendered_ids_are_escaped(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # past the validator, so the escaping itself is what is tested
        monkeypatch.setattr("ziran.interfaces.cli.reports.checked_ids", lambda value: value)
        data = _result("a", LLM01).model_dump(mode="json")
        data["compliance"] = {"nist_ai_rmf": ["<b>x|y</b>"], "eu_ai_act": [], "iso_42001": []}
        campaign = _campaign(data)
        assert "<td>&lt;b&gt;x|y&lt;/b&gt;</td>" in _html(campaign)
        assert f"| {md_text('<b>x|y</b>').replace('|', chr(92) + '|')} | 1 | 1 |" in _markdown(
            tmp_path, campaign
        )

    def test_a_forged_stored_value_renders_unmapped(self, tmp_path: Path) -> None:
        data = _result("a", LLM01).model_dump(mode="json")
        data["compliance"] = {"nist_ai_rmf": ["<b>x</b>"], "eu_ai_act": [], "iso_42001": []}
        campaign = _campaign(data, _result("b", LLM02).model_dump(mode="json"))
        md, page = _markdown(tmp_path, campaign), _html(campaign)
        assert f"| {md_text('MEASURE 2.10')} | 1 | 1 |" in md
        assert "<tr><td>MEASURE 2.10</td><td>1</td><td>1</td></tr>" in page
        for text in (md, page):
            assert "1 result(s) carry an OWASP id or a compliance value" in text
            assert "<b>x</b>" not in text

    def test_an_unknown_owasp_id_renders_unmapped(self, tmp_path: Path) -> None:
        data = _old(_result("a", LLM01))
        data["owasp_mapping"] = ["\x1b[2J\x1b[31mLLM99"]
        campaign = _campaign(data)
        md, page = _markdown(tmp_path, campaign), _html(campaign)
        for text in (md, page):
            assert "1 result(s) carry an OWASP id or a compliance value" in text
            assert "\x1b" not in text

    def test_no_report_claims_conformity(self, tmp_path: Path) -> None:
        campaign = self._two_categories()
        for text in (_markdown(tmp_path, campaign), _html(campaign)):
            assert not re.search(r"\b(compl(y|ies|iant)|satisf\w*|certif\w*)\b", text, re.I)
