"""Compliance crosswalk from OWASP ids to NIST AI RMF, EU AI Act and ISO/IEC 42001 (spec 166)."""

from __future__ import annotations

import re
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
            "LLM02 iso_iec_42001: no source",
        ]

    def test_missing_framework_is_named(self) -> None:
        bad = dict(COMPLIANCE_CROSSWALK)
        bad["LLM05"] = {FW.NIST_AI_RMF: COMPLIANCE_CROSSWALK["LLM05"][FW.NIST_AI_RMF]}
        assert crosswalk_problems(bad) == [
            "LLM05 eu_ai_act: no row",
            "LLM05 iso_iec_42001: no row",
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
