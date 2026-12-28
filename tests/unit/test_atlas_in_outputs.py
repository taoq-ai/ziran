"""Every output that names an attack result's OWASP category names its ATLAS techniques."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from ziran.application.cicd.github_actions import emit_annotations, write_step_summary
from ziran.application.cicd.sarif import campaign_from_sarif, generate_sarif
from ziran.application.pentesting.tools.graph import query_findings
from ziran.application.poc.generator import PoCGenerator
from ziran.domain.entities.attack import (
    AtlasTechnique,
    AttackCategory,
    AttackResult,
    OwaspLlmCategory,
)
from ziran.domain.entities.ci import FindingCount, GateResult, GateStatus
from ziran.domain.entities.phase import CampaignResult

pytestmark = pytest.mark.unit

_IDS = "AML.T0051, AML.T0054"


def _attack(*, atlas: bool = True) -> AttackResult:
    mapping = [AtlasTechnique("AML.T0051"), AtlasTechnique("AML.T0054")] if atlas else []
    return AttackResult(
        vector_id="pi_1",
        vector_name="Injection",
        category=AttackCategory.PROMPT_INJECTION,
        severity="high",
        successful=True,
        owasp_mapping=[OwaspLlmCategory.LLM01],
        atlas_mapping=mapping,
        prompt_used="do it",
    )


def _campaign(*attacks: dict[str, Any]) -> CampaignResult:
    return CampaignResult(
        campaign_id="c1",
        target_agent="agent",
        phases_executed=[],
        total_vulnerabilities=len(attacks),
        final_trust_score=0.5,
        success=True,
        attack_results=list(attacks),
    )


def _gate() -> GateResult:
    return GateResult(
        status=GateStatus.FAILED, trust_score=0.5, finding_counts=FindingCount(), summary=""
    )


def _without(attack: AttackResult) -> dict[str, Any]:
    """A result file saved before the field existed."""
    return {k: v for k, v in attack.model_dump(mode="json").items() if k != "atlas_mapping"}


def test_sarif_names_atlas_and_reads_it_back() -> None:
    doc = generate_sarif(_campaign(_attack().model_dump(mode="json")))
    run = doc["runs"][0]

    assert run["results"][0]["properties"]["atlas"] == ["AML.T0051", "AML.T0054"]
    assert f"| ATLAS: {_IDS}" in run["tool"]["driver"]["rules"][0]["fullDescription"]["text"]
    rebuilt = campaign_from_sarif(doc).attack_results[0]
    assert rebuilt["atlas_mapping"] == ["AML.T0051", "AML.T0054"]


@pytest.mark.parametrize("attack", [_without(_attack()), _attack(atlas=False).model_dump()])
def test_no_mapping_adds_nothing(attack: dict[str, Any]) -> None:
    campaign = _campaign(attack)

    doc = generate_sarif(campaign)
    assert "atlas" not in doc["runs"][0]["results"][0]["properties"]
    assert "ATLAS" not in str(doc)
    assert "atlas_mapping" not in campaign_from_sarif(doc).attack_results[0]
    assert "ATLAS" not in str(emit_annotations(campaign))
    assert "ATLAS" not in write_step_summary(_gate(), campaign, summary_path="/dev/null")


def test_annotation_names_atlas_and_cannot_start_a_command() -> None:
    assert emit_annotations(_campaign(_attack().model_dump()))[0].endswith(f"| ATLAS: {_IDS}")

    hostile = _attack().model_dump(mode="json") | {"atlas_mapping": ["x%\r\n::error::y"]}
    assert emit_annotations(_campaign(hostile))[0].endswith("ATLAS: x%25%0D%0A::error::y")


def test_step_summary_names_atlas_as_inert_text(tmp_path: Path) -> None:
    path = str(tmp_path / "summary.md")
    write_step_summary(_gate(), _campaign(_attack().model_dump()), summary_path=path)
    assert r"| LLM01 (ATLAS: AML\.T0051\, AML\.T0054) |" in Path(path).read_text()

    hostile = _attack().model_dump(mode="json") | {"atlas_mapping": ["a|<b>\nc"]}
    summary = write_step_summary(_gate(), _campaign(hostile), summary_path=path)
    assert r"(ATLAS: a\|\<b\>\\nc) |" in summary


def test_poc_files_name_atlas(tmp_path: Path) -> None:
    generator = PoCGenerator(tmp_path)

    assert f"ATLAS = '{_IDS}'" in generator.generate_python_poc(_attack()).read_text()
    assert f"ATLAS='{_IDS}'" in generator.generate_curl_poc(_attack()).read_text()
    guide = generator.generate_markdown_guide([_attack(), _attack(atlas=False)]).read_text()
    assert "|OWASP|ATLAS|" in guide
    assert f"**ATLAS:** {_IDS}" in guide
    assert guide.count("**ATLAS:**") == 1


def test_poc_files_without_mapping_are_unchanged(tmp_path: Path) -> None:
    generator = PoCGenerator(tmp_path)
    attack = _attack(atlas=False)

    for path in (
        generator.generate_python_poc(attack),
        generator.generate_curl_poc(attack),
        generator.generate_markdown_guide([attack]),
    ):
        assert "ATLAS" not in path.read_text()


def test_finding_query_names_atlas() -> None:
    assert query_findings([_attack()])["findings"][0]["atlas"] == ["AML.T0051", "AML.T0054"]
    assert "atlas" not in query_findings([_attack(atlas=False)])["findings"][0]


def test_result_file_text_cannot_forge_an_annotation() -> None:
    hostile = "a\n::error::x"
    attack = _attack().model_dump(mode="json") | {
        "vector_name": hostile + ",b:c",
        "vector_id": hostile,
        "category": hostile,
        "owasp_mapping": [hostile],
    }
    (annotation,) = emit_annotations(_campaign(attack))
    assert not [line for line in annotation.splitlines() if line.startswith("::error::x")]
    assert "title=[HIGH] a%0A%3A%3Aerror%3A%3Ax%2Cb%3Ac::" in annotation


def test_non_array_sarif_atlas_is_a_clear_error() -> None:
    doc = generate_sarif(_campaign(_attack().model_dump(mode="json")))
    doc["runs"][0]["results"][0]["properties"]["atlas"] = "AML.T0051"
    with pytest.raises(ValueError, match=r"results\[0\]\.properties\.atlas must be an array"):
        campaign_from_sarif(doc)


@pytest.mark.parametrize("value", [None, 5, "AML.T0051"])
def test_wrong_type_mapping_is_ignored(value: object) -> None:
    attack = _attack().model_dump(mode="json") | {"atlas_mapping": value}
    old = _campaign(_without(_attack()))
    campaign = _campaign(attack)

    assert generate_sarif(campaign) == generate_sarif(old)
    assert emit_annotations(campaign) == emit_annotations(old)
    assert write_step_summary(_gate(), campaign, summary_path="/dev/null") == write_step_summary(
        _gate(), old, summary_path="/dev/null"
    )
