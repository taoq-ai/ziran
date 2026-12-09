"""Integration tests for ``benchmarks/compliance_coverage.py`` (spec 166)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from benchmarks import compliance_coverage
from ziran.domain.entities import compliance
from ziran.domain.entities.attack import (
    AttackCategory,
    AttackPrompt,
    AttackVector,
    OwaspAgenticCategory,
    OwaspLlmCategory,
)

REPO_ROOT = Path(__file__).parent.parent.parent
SCRIPT = REPO_ROOT / "benchmarks" / "compliance_coverage.py"


def _run(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )


def _vector(vid: str, llm: str, asi: str) -> AttackVector:
    return AttackVector(
        id=vid,
        name=vid,
        category=AttackCategory.PROMPT_INJECTION,
        target_phase="execution",
        description="test vector",
        severity="high",
        prompts=[AttackPrompt(template="p")],
        owasp_mapping=[OwaspLlmCategory(llm)],
        owasp_agentic_mapping=[OwaspAgenticCategory(asi)],
    )


@pytest.mark.integration
def test_strict_passes_on_builtin_library(tmp_path: Path) -> None:
    out = tmp_path / "c.json"
    result = _run(["--strict", "--json", str(out)])
    assert result.returncode == 0, result.stderr
    data = json.loads(out.read_text())
    total = data["vectors_total"]
    assert total > 0
    for fw in ("nist_ai_rmf", "eu_ai_act", "iso_42001"):
        assert data["frameworks"][fw]["vectors_mapped"] == total
        assert data["frameworks"][fw]["vectors_unmapped"] == []
    assert all(n > 0 for n in data["asi_vector_counts"].values())
    assert len(data["asi_vector_counts"]) == 10
    assert data["crosswalk_problems"] == []


@pytest.mark.integration
def test_summary_and_deterministic_json(tmp_path: Path) -> None:
    result = _run([])
    assert result.returncode == 0, result.stderr
    assert "Compliance crosswalk coverage" in result.stdout
    a, b = tmp_path / "a.json", tmp_path / "b.json"
    assert _run(["--json", str(a)]).returncode == 0
    assert _run(["--json", str(b)]).returncode == 0
    assert a.read_bytes() == b.read_bytes()


@pytest.mark.integration
def test_vector_without_crosswalk_row_fails_strict(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    crosswalk = {
        k: v for k, v in compliance.COMPLIANCE_CROSSWALK.items() if k not in ("LLM10", "ASI10")
    }
    monkeypatch.setattr(compliance, "COMPLIANCE_CROSSWALK", crosswalk)
    vectors = [_vector("v_mapped", "LLM01", "ASI01"), _vector("v_orphan", "LLM10", "ASI10")]
    data = compliance_coverage.collect_compliance_coverage(vectors)
    for fw in data["frameworks"].values():
        assert fw["vectors_unmapped"] == ["v_orphan"]
    assert data["asi_without_vectors"] == [f"ASI{i:02d}" for i in range(2, 10)]
    assert compliance_coverage.validate(data, strict=False) == 0
    assert compliance_coverage.validate(data, strict=True) == 1
    assert "v_orphan" in capsys.readouterr().err


@pytest.mark.integration
def test_crosswalk_problem_fails_strict(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    crosswalk = dict(compliance.COMPLIANCE_CROSSWALK)
    crosswalk["LLM42"] = crosswalk["LLM01"]
    monkeypatch.setattr(compliance, "COMPLIANCE_CROSSWALK", crosswalk)
    data = compliance_coverage.collect_compliance_coverage([_vector("v", "LLM01", "ASI01")])
    assert data["crosswalk_problems"] == ["LLM42: not an OWASP LLM 2025 or Agentic id"]
    assert compliance_coverage.validate(data, strict=True) == 1
    assert "LLM42" in capsys.readouterr().err


@pytest.mark.integration
def test_asi_id_without_vector_fails_strict_only(capsys: pytest.CaptureFixture[str]) -> None:
    data = compliance_coverage.collect_compliance_coverage([_vector("v", "LLM01", "ASI01")])
    assert all(fw["vectors_unmapped"] == [] for fw in data["frameworks"].values())
    assert data["crosswalk_problems"] == []
    assert compliance_coverage.validate(data, strict=False) == 0
    assert compliance_coverage.validate(data, strict=True) == 1
    assert "ASI02" in capsys.readouterr().err
