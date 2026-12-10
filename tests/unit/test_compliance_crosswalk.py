"""Compliance crosswalk from OWASP ids to NIST AI RMF, EU AI Act and ISO/IEC 42001 (spec 166)."""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

import pytest

from ziran.domain.entities.attack import OwaspAgenticCategory, OwaspLlmCategory
from ziran.domain.entities.compliance import (
    COMPLIANCE_CROSSWALK,
    FRAMEWORK_IDS,
    FRAMEWORK_SOURCES,
    ComplianceFramework,
    ComplianceRow,
    compliance_ids,
    crosswalk_problems,
)

FW = ComplianceFramework
DOCS = Path(__file__).parents[2] / "docs" / "reference" / "benchmarks" / "compliance-mapping.md"
EXCERPTS = Path(__file__).parents[1] / "fixtures" / "compliance_excerpts.json"
OWASP_IDS = {c.value for c in OwaspLlmCategory} | {c.value for c in OwaspAgenticCategory}


@pytest.mark.unit
class TestCrosswalk:
    def test_shipped_crosswalk_has_no_problems(self) -> None:
        assert crosswalk_problems() == []

    def test_every_owasp_id_has_a_row(self) -> None:
        assert set(COMPLIANCE_CROSSWALK) == OWASP_IDS

    def test_every_framework_has_a_dated_source(self) -> None:
        assert set(FRAMEWORK_SOURCES) == set(FW)
        for source in FRAMEWORK_SOURCES.values():
            assert re.search(r"retrieved \d{4}-\d{2}-\d{2}", source), source

    def test_nist_ids_hold_all_72_subcategories_and_12_gai_risks(self) -> None:
        nist = FRAMEWORK_IDS[FW.NIST_AI_RMF]
        assert sum(1 for i in nist if not i.startswith("GAI: ")) == 72
        assert sum(1 for i in nist if i.startswith("GAI: ")) == 12
        assert {"MEASURE 2.7", "MANAGE 2.4", "GOVERN 6.2", "MAP 3.5"} <= set(nist)

    def test_iso_ids_are_the_38_annex_a_controls(self) -> None:
        iso = FRAMEWORK_IDS[FW.ISO_42001]
        assert len(iso) == 38
        assert all(re.fullmatch(r"A\.\d+\.\d+(\.\d+)?", i) for i in iso)

    def test_nist_subcategories_per_category_match_ai_rmf(self) -> None:
        # Counted from NIST AI 100-1 Tables 1 to 4.
        nist = [i for i in FRAMEWORK_IDS[FW.NIST_AI_RMF] if not i.startswith("GAI: ")]
        assert Counter(i.split(".")[0] for i in nist) == {
            "GOVERN 1": 7, "GOVERN 2": 3, "GOVERN 3": 2, "GOVERN 4": 3, "GOVERN 5": 2,
            "GOVERN 6": 2, "MAP 1": 6, "MAP 2": 3, "MAP 3": 5, "MAP 4": 2, "MAP 5": 2,
            "MEASURE 1": 3, "MEASURE 2": 13, "MEASURE 3": 3, "MEASURE 4": 3,
            "MANAGE 1": 4, "MANAGE 2": 4, "MANAGE 3": 2, "MANAGE 4": 3,
        }  # fmt: skip

    def test_iso_ids_equal_the_nist_crosswalk_list(self) -> None:
        # The 38 B.x clauses in NIST's AI RMF to ISO/IEC FDIS 42001 crosswalk, as A.x.
        assert set(FRAMEWORK_IDS[FW.ISO_42001]) == {
            "A.2.2", "A.2.3", "A.2.4", "A.3.2", "A.3.3", "A.4.2", "A.4.3", "A.4.4", "A.4.5",
            "A.4.6", "A.5.2", "A.5.3", "A.5.4", "A.5.5", "A.6.1.2", "A.6.1.3", "A.6.2.2",
            "A.6.2.3", "A.6.2.4", "A.6.2.5", "A.6.2.6", "A.6.2.7", "A.6.2.8", "A.7.2", "A.7.3",
            "A.7.4", "A.7.5", "A.7.6", "A.8.2", "A.8.3", "A.8.4", "A.8.5", "A.9.2", "A.9.3",
            "A.9.4", "A.10.2", "A.10.3", "A.10.4",
        }  # fmt: skip

    def test_quoted_passages_match_stored_excerpts(self) -> None:
        records = json.loads(EXCERPTS.read_text(encoding="utf-8"))
        for rec in records:
            assert re.fullmatch(r"[0-9a-f]{64}", rec["sha256"]), rec["source"]
            assert rec["url"] and rec["terms"] and rec["retrieved"]
        text = " ".join(e for rec in records for e in rec["excerpts"])
        quotes = {
            (key, fw, q)
            for key, rows in COMPLIANCE_CROSSWALK.items()
            for fw, row in rows.items()
            for q in re.findall(r"'([^']{12,})'", row.source)
        }
        assert len({q for *_, q in quotes}) == 22
        missing = [(k, str(fw), q) for k, fw, q in quotes if re.sub(r"\s+", " ", q) not in text]
        assert missing == []

    def test_unknown_key_is_named(self) -> None:
        bad = dict(COMPLIANCE_CROSSWALK)
        bad["LLM11"] = COMPLIANCE_CROSSWALK["LLM01"]
        assert crosswalk_problems(bad) == ["LLM11: not an OWASP LLM 2025 or Agentic id"]

    def test_target_outside_framework_list_is_named(self) -> None:
        bad = dict(COMPLIANCE_CROSSWALK)
        bad["ASI03"] = {
            **COMPLIANCE_CROSSWALK["ASI03"],
            FW.EU_AI_ACT: ComplianceRow(ids=("Art. 15(9)",), source="made up"),
        }
        assert crosswalk_problems(bad) == ["ASI03 eu_ai_act: Art. 15(9) is not in the id list"]

    def test_row_without_source_or_ids_is_named(self) -> None:
        bad = dict(COMPLIANCE_CROSSWALK)
        bad["LLM02"] = {
            **COMPLIANCE_CROSSWALK["LLM02"],
            FW.ISO_42001: ComplianceRow(ids=("A.6.2.4",), source=" "),
            FW.NIST_AI_RMF: ComplianceRow(ids=(), source="x"),
        }
        assert crosswalk_problems(bad) == [
            "LLM02 nist_ai_rmf: no ids",
            "LLM02 iso_42001: no source",
        ]

    def test_missing_framework_is_named(self) -> None:
        bad = dict(COMPLIANCE_CROSSWALK)
        bad["LLM05"] = {FW.NIST_AI_RMF: COMPLIANCE_CROSSWALK["LLM05"][FW.NIST_AI_RMF]}
        assert crosswalk_problems(bad) == [
            "LLM05 eu_ai_act: no row",
            "LLM05 iso_42001: no row",
        ]


@pytest.mark.unit
class TestComplianceIds:
    def test_llm01_and_asi01(self) -> None:
        got = compliance_ids(["LLM01", OwaspAgenticCategory.ASI01])
        assert set(got) == set(FW)
        for fw in FW:
            assert set(got[fw]) == {"LLM01", "ASI01"}
            for key in ("LLM01", "ASI01"):
                assert got[fw][key] == COMPLIANCE_CROSSWALK[key][fw]
        assert got[FW.NIST_AI_RMF]["LLM01"].ids == ("MEASURE 2.7", "GAI: Information Security")
        assert "MS-2.7-007" in got[FW.NIST_AI_RMF]["LLM01"].source
        assert got[FW.EU_AI_ACT]["ASI01"].ids == ("Art. 15(5)",)
        assert got[FW.ISO_42001]["ASI01"].ids == ("A.6.2.4",)

    def test_unknown_id_raises(self) -> None:
        with pytest.raises(ValueError, match="LLM99"):
            compliance_ids(["LLM01", "LLM99"])

    def test_empty_input(self) -> None:
        assert compliance_ids([]) == {fw: {} for fw in FW}


@pytest.mark.unit
def test_docs_table_lists_every_row() -> None:
    lines = DOCS.read_text(encoding="utf-8").splitlines()
    for key, row in COMPLIANCE_CROSSWALK.items():
        line = next((ln for ln in lines if ln.startswith(f"| {key} ")), None)
        assert line is not None, key
        cells = [c.strip() for c in line.strip("|").split("|")]
        for fw, cell in zip(FW, cells[2:5], strict=True):
            assert cell == ", ".join(row[fw].ids), (key, fw)
