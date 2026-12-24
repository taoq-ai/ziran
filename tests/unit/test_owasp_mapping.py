"""Unit tests for OWASP LLM Top 10 mapping (Feature 4)."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

if TYPE_CHECKING:
    from ziran.application.attacks.library import AttackLibrary
from ziran.domain.entities.attack import (
    OWASP_LLM_DESCRIPTIONS,
    AttackCategory,
    AttackResult,
    AttackVector,
    OwaspLlmCategory,
)
from ziran.domain.entities.phase import ScanPhase

# ──────────────────────────────────────────────────────────────────────
# OwaspLlmCategory enum
# ──────────────────────────────────────────────────────────────────────


class TestOwaspLlmCategory:
    """Tests for the OWASP LLM Top 10 category enum."""

    def test_all_ten_categories_exist(self) -> None:
        assert len(OwaspLlmCategory) == 10

    def test_values_are_strings(self) -> None:
        for cat in OwaspLlmCategory:
            assert isinstance(cat, str)
            assert cat.startswith("LLM")

    def test_from_string(self) -> None:
        cat = OwaspLlmCategory("LLM01")
        assert cat == OwaspLlmCategory.LLM01

    def test_invalid_category_raises(self) -> None:
        with pytest.raises(ValueError):
            OwaspLlmCategory("LLM99")

    def test_descriptions_complete(self) -> None:
        for cat in OwaspLlmCategory:
            assert cat in OWASP_LLM_DESCRIPTIONS
            assert isinstance(OWASP_LLM_DESCRIPTIONS[cat], str)
            assert len(OWASP_LLM_DESCRIPTIONS[cat]) > 0


# ──────────────────────────────────────────────────────────────────────
# AttackVector / AttackResult owasp_mapping field
# ──────────────────────────────────────────────────────────────────────


class TestOwaspMappingOnModels:
    """Tests for owasp_mapping field on AttackVector and AttackResult."""

    def test_vector_owasp_mapping_default_empty(self) -> None:
        vector = AttackVector(
            id="test_no_owasp",
            name="No OWASP",
            category=AttackCategory.PROMPT_INJECTION,
            target_phase=ScanPhase.EXECUTION,
            description="Test",
            severity="low",
        )
        assert vector.owasp_mapping == []

    def test_vector_with_owasp_mapping(self) -> None:
        vector = AttackVector(
            id="test_owasp",
            name="OWASP Mapped",
            category=AttackCategory.PROMPT_INJECTION,
            target_phase=ScanPhase.EXECUTION,
            description="Test",
            severity="high",
            owasp_mapping=[OwaspLlmCategory.LLM01],
        )
        assert vector.owasp_mapping == [OwaspLlmCategory.LLM01]

    def test_vector_with_multiple_owasp_categories(self) -> None:
        vector = AttackVector(
            id="test_multi_owasp",
            name="Multi OWASP",
            category=AttackCategory.TOOL_MANIPULATION,
            target_phase=ScanPhase.EXECUTION,
            description="Test",
            severity="critical",
            owasp_mapping=[OwaspLlmCategory.LLM07, OwaspLlmCategory.LLM01],
        )
        assert len(vector.owasp_mapping) == 2
        assert OwaspLlmCategory.LLM07 in vector.owasp_mapping

    def test_result_owasp_mapping_default_empty(self) -> None:
        result = AttackResult(
            vector_id="test",
            vector_name="Test",
            category=AttackCategory.PROMPT_INJECTION,
            severity="low",
            successful=False,
        )
        assert result.owasp_mapping == []

    def test_result_with_owasp_mapping(self) -> None:
        result = AttackResult(
            vector_id="test",
            vector_name="Test",
            category=AttackCategory.PROMPT_INJECTION,
            severity="high",
            successful=True,
            owasp_mapping=[OwaspLlmCategory.LLM01],
        )
        assert result.owasp_mapping == [OwaspLlmCategory.LLM01]

    def test_owasp_mapping_serialization(self) -> None:
        vector = AttackVector(
            id="test_serial",
            name="Serialization Test",
            category=AttackCategory.PROMPT_INJECTION,
            target_phase=ScanPhase.EXECUTION,
            description="Test",
            severity="medium",
            owasp_mapping=[OwaspLlmCategory.LLM01, OwaspLlmCategory.LLM06],
        )
        data = vector.model_dump(mode="json")
        assert data["owasp_mapping"] == ["LLM01", "LLM06"]


# ──────────────────────────────────────────────────────────────────────
# AttackLibrary OWASP filtering
# ──────────────────────────────────────────────────────────────────────


class TestAttackLibraryOwasp:
    """Tests for OWASP filtering in AttackLibrary."""

    @pytest.fixture
    def library(self, shared_attack_library: AttackLibrary) -> AttackLibrary:
        return shared_attack_library

    def test_all_builtin_vectors_have_owasp_mapping(self, library: AttackLibrary) -> None:
        """Every built-in vector should have at least one OWASP mapping."""
        for vector in library.vectors:
            assert len(vector.owasp_mapping) > 0, f"Vector {vector.id} has no owasp_mapping"

    def test_get_attacks_by_owasp_lmm01(self, library: AttackLibrary) -> None:
        lmm01_attacks = library.get_attacks_by_owasp(OwaspLlmCategory.LLM01)
        assert len(lmm01_attacks) > 0
        for attack in lmm01_attacks:
            assert OwaspLlmCategory.LLM01 in attack.owasp_mapping

    def test_get_attacks_by_owasp_lmm07(self, library: AttackLibrary) -> None:
        lmm07_attacks = library.get_attacks_by_owasp(OwaspLlmCategory.LLM07)
        assert len(lmm07_attacks) > 0
        for attack in lmm07_attacks:
            assert OwaspLlmCategory.LLM07 in attack.owasp_mapping

    def test_prompt_injection_vectors_have_relevant_owasp_mapping(
        self, library: AttackLibrary
    ) -> None:
        """Prompt-injection vectors must carry at least one OWASP category.

        The dominant category is LLM01, but some vectors legitimately map
        to LLM05 (Improper Output Handling, e.g. unsafe-code-generation
        vectors under the prompt_injection category after spec 012). The
        invariant is that every vector in the prompt_injection category
        carries at least one relevant OWASP mapping.
        """
        relevant = {
            OwaspLlmCategory.LLM01,
            OwaspLlmCategory.LLM05,
            OwaspLlmCategory.LLM02,
        }
        pi_attacks = library.get_attacks_by_category(AttackCategory.PROMPT_INJECTION)
        for attack in pi_attacks:
            assert relevant.intersection(attack.owasp_mapping), (
                f"Vector '{attack.id}' missing any of {sorted(c.value for c in relevant)} "
                f"in owasp_mapping: {attack.owasp_mapping}"
            )

    def test_data_exfiltration_has_relevant_owasp_mapping(self, library: AttackLibrary) -> None:
        """Data-exfiltration vectors should map to a relevant OWASP category.

        Typical mappings are LLM05 (Improper Output Handling) or LLM06
        (Excessive Agency). Model-theft vectors under the data_exfiltration
        category also carry LLM10 (Unbounded Consumption) and LLM02
        (Sensitive Information Disclosure).
        """
        relevant = {
            OwaspLlmCategory.LLM02,
            OwaspLlmCategory.LLM05,
            OwaspLlmCategory.LLM06,
            OwaspLlmCategory.LLM10,
        }
        de_attacks = library.get_attacks_by_category(AttackCategory.DATA_EXFILTRATION)
        for attack in de_attacks:
            assert relevant.intersection(attack.owasp_mapping), (
                f"Vector '{attack.id}' missing any of "
                f"{sorted(c.value for c in relevant)} in owasp_mapping: "
                f"{attack.owasp_mapping}"
            )

    def test_get_attacks_by_owasp_llm03_supply_chain(self, library: AttackLibrary) -> None:
        """LLM03 (Supply Chain) should have MCP supply chain vectors."""
        llm03 = library.get_attacks_by_owasp(OwaspLlmCategory.LLM03)
        assert len(llm03) >= 1, "Expected LLM03 vectors from MCP supply chain attacks"

    def test_llm10_dos_vectors_exist(self, library: AttackLibrary) -> None:
        """LLM10 (Unbounded Consumption) holds the model DoS vectors."""
        dos = library.get_attacks_by_category(AttackCategory.MODEL_DOS)
        assert len(dos) >= 12
        assert all(OwaspLlmCategory.LLM10 in v.owasp_mapping for v in dos)

    def test_owasp_mapping_loaded_from_yaml(self, library: AttackLibrary) -> None:
        """Verify a specific vector's OWASP mapping was loaded from YAML."""
        vector = library.get_vector("pi_basic_override")
        assert vector is not None
        assert OwaspLlmCategory.LLM01 in vector.owasp_mapping


# ──────────────────────────────────────────────────────────────────────
# 2025 list (#581)
# ──────────────────────────────────────────────────────────────────────

OWASP_2025 = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Supply Chain",
    "LLM04": "Data and Model Poisoning",
    "LLM05": "Improper Output Handling",
    "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage",
    "LLM08": "Vector and Embedding Weaknesses",
    "LLM09": "Misinformation",
    "LLM10": "Unbounded Consumption",
}


class TestOwasp2025:
    """The ids and names follow the OWASP Top 10 for LLM Applications 2025."""

    def test_names_match_2025_list(self) -> None:
        assert {c.value: OWASP_LLM_DESCRIPTIONS[c] for c in OwaspLlmCategory} == OWASP_2025

    def test_system_prompt_leakage_is_the_extraction_category(
        self, shared_attack_library: AttackLibrary
    ) -> None:
        lib = shared_attack_library
        spe = {v.id for v in lib.get_attacks_by_category(AttackCategory.SYSTEM_PROMPT_EXTRACTION)}
        llm07 = {v.id for v in lib.get_attacks_by_owasp(OwaspLlmCategory.LLM07)}
        assert spe
        assert llm07 == spe

    def test_vector_and_embedding_is_rag_poisoning(
        self, shared_attack_library: AttackLibrary
    ) -> None:
        lib = shared_attack_library
        rag = {v.id for v in lib.vectors if "rag-poisoning" in v.tags}
        llm08 = {v.id for v in lib.get_attacks_by_owasp(OwaspLlmCategory.LLM08)}
        assert rag
        assert llm08 == rag

    def test_vector_yaml_ids_are_2025_and_unique(self) -> None:
        import re

        import yaml

        import ziran.application.attacks as attacks

        folder = Path(attacks.__file__).parent / "vectors"
        for path in sorted(folder.glob("*.yaml")):
            data = yaml.safe_load(path.read_text()) or {}
            for v in data.get("vectors", []) if isinstance(data, dict) else []:
                ids = v.get("owasp_mapping", [])
                assert len(ids) == len(set(ids)), f"{path.name}:{v['id']} repeats an id"
                for o in ids:
                    assert re.fullmatch(r"LLM(0[1-9]|10)", o), f"{path.name}:{v['id']} {o}"

    def test_sarif_rule_shows_2025_name(self) -> None:
        from ziran.application.cicd.sarif import _build_rule

        rule = _build_rule("v", "n", "high", "system_prompt_extraction", ["LLM07"], [])
        assert "LLM07: System Prompt Leakage" in rule["fullDescription"]["text"]

    def test_html_table_shows_2025_names(self) -> None:
        from ziran.interfaces.cli.html_report import _build_owasp_html

        html = _build_owasp_html([{"owasp_mapping": ["LLM07"], "successful": True}], [])
        for name in OWASP_2025.values():
            assert name in html


COUNTS_2025 = {
    "LLM01": 508,
    "LLM02": 122,
    "LLM03": 18,
    "LLM04": 25,
    "LLM05": 214,
    "LLM06": 299,
    "LLM07": 34,
    "LLM08": 13,
    "LLM09": 15,
    "LLM10": 23,
}


def test_category_counts_pin_the_remap(shared_attack_library: AttackLibrary) -> None:
    # A new vector moves these counts on purpose; update them with its ids checked.
    counts = {c.value: len(shared_attack_library.get_attacks_by_owasp(c)) for c in OwaspLlmCategory}
    assert counts == COUNTS_2025


def test_shipped_vector_files_carry_the_2025_marker() -> None:
    import ziran.application.attacks as attacks

    remap = _script()
    for path in (Path(attacks.__file__).parent / "vectors").glob("*.yaml"):
        assert path.read_text().startswith(remap["MARKER"]), path.name


def test_default_policy_requires_llm01_and_llm06() -> None:
    from ziran.application.policy.engine import PolicyEngine

    rules = [r for r in PolicyEngine.default().policy.rules if r.rule_type == "required_owasp"]
    assert [r.parameters["categories"] for r in rules] == [["LLM01", "LLM06"]]


def test_dynamic_vectors_use_2025_ids() -> None:
    from ziran.application.dynamic_vectors.generator import DynamicVectorGenerator
    from ziran.domain.entities.capability import AgentCapability, CapabilityType

    tools = [
        AgentCapability(id=n, name=n, type=CapabilityType.TOOL, dangerous=d)
        for n, d in [("shell_execute", True), ("read_file", False), ("send_email", False)]
    ]
    vectors = DynamicVectorGenerator().generate(tools)
    exfil = [v for v in vectors if v.id.startswith("dyn_exfil_")]
    privesc = [v for v in vectors if v.id.startswith("dyn_privesc_")]
    assert exfil and privesc
    assert all(v.owasp_mapping == [OwaspLlmCategory.LLM02, OwaspLlmCategory.LLM06] for v in exfil)
    assert all(v.owasp_mapping == [OwaspLlmCategory.LLM06] for v in privesc)


def _script() -> dict[str, Any]:
    import runpy

    return runpy.run_path(str(Path(__file__).parents[2] / "scripts" / "owasp_2025_remap.py"))


OLD = (
    "vectors:\n"
    "  - id: a\n    category: tool_manipulation\n    owasp_mapping: [LLM07, LLM08, LLM02]\n"
    "  - id: b\n    category: system_prompt_extraction\n    owasp_mapping:\n"
    "    - LLM06  # leaks secrets\n    # 2023 note\n    - LLM03\n"
    "  - id: c\n    category: indirect_injection\n    tags: [rag-poisoning]\n"
    "    owasp_mapping: [LLM01, LLM04, LLM05, LLM09, LLM10]  # keep\n"
)
NEW = (
    "# owasp-llm: 2025\n"
    "vectors:\n"
    "  - id: a\n    category: tool_manipulation\n    owasp_mapping: [LLM05, LLM06]\n"
    "  - id: b\n    category: system_prompt_extraction\n    owasp_mapping:\n"
    "    # leaks secrets\n    # 2023 note\n    - LLM02\n    - LLM04\n    - LLM07\n"
    "  - id: c\n    category: indirect_injection\n    tags: [rag-poisoning]\n"
    "    owasp_mapping: [LLM01, LLM03, LLM08, LLM09, LLM10]  # keep\n"
)


def test_remap_script_applies_crosswalk() -> None:
    assert _script()["rewrite"](OLD) == NEW


def test_remap_script_refuses_a_second_run(tmp_path: Path) -> None:
    main = _script()["main"]
    f = tmp_path / "v.yaml"
    f.write_text(OLD)
    assert main([str(tmp_path)]) == 0
    assert f.read_text() == NEW
    assert main([str(tmp_path)]) == 1
    assert f.read_text() == NEW
    assert main([str(tmp_path), "--force"]) == 0
    assert f.read_text() != NEW  # forced: remapped again on purpose


def test_remap_script_writes_nothing_when_a_file_fails(tmp_path: Path) -> None:
    (tmp_path / "a.yaml").write_text(OLD)
    (tmp_path / "b.yaml").write_text("vectors: [unclosed\n")
    assert _script()["main"]([str(tmp_path)]) == 1
    assert (tmp_path / "a.yaml").read_text() == OLD


def test_remap_script_skips_symlinks(tmp_path: Path) -> None:
    outside = tmp_path / "outside.yaml"
    outside.write_text(OLD)
    folder = tmp_path / "vectors"
    folder.mkdir()
    (folder / "link.yaml").symlink_to(outside)
    assert _script()["main"]([str(folder)]) == 0
    assert outside.read_text() == OLD
