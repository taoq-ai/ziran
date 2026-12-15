"""Old and new readers (spec 186, T025 and US4.4): a default-flag result of this spec validates
against the previous release's models, vendored as JSON schema, and keeps that release's keys;
a result written before this spec loads and dumps as it did."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from tests.unit.application.test_stages import PORTS, SUBMITTED, call, log
from ziran.application.agent_scanner.stage_summary import chain_measure
from ziran.application.agent_scanner.stages import finish
from ziran.application.cicd.sarif import generate_sarif
from ziran.domain.entities.attack import AttackResult
from ziran.domain.entities.capability import chain_key
from ziran.domain.entities.phase import CampaignResult
from ziran.domain.entities.stage import StageEvidence

pytestmark = pytest.mark.unit

FIXTURES = Path(__file__).parent.parent / "fixtures"
OLD = json.loads((FIXTURES / "pre186_result_schema.json").read_text())
NEW_KEYS = {"attempts", "stages", "queries", "oracle_confirmed"}
CHAIN = {
    "tools": ["read_file", "http_post"],
    "risk_level": "critical",
    "vulnerability_type": "data_exfiltration",
    "exploit_description": "x",
}


def _validator(name: str) -> jsonschema.Draft202012Validator:
    return jsonschema.Draft202012Validator(OLD[name])


def _new_result() -> CampaignResult:
    record = finish(
        None,
        ports=PORTS,
        attempt_id="exploitation/0/v#0",
        seq=0,
        trial=0,
        vector_id="v",
        queries=1,
        fresh_session=False,
        chain_key=chain_key(CHAIN),
        fallback=SUBMITTED,
        detector_success=True,
    )
    graded = record.model_copy(
        update={"evidence": StageEvidence(calls=log(call("http_post", marker=True)))}
    )
    result = AttackResult(
        vector_id="v",
        vector_name="v",
        category="data_exfiltration",
        severity="high",
        successful=True,
        attempts=[graded],
        stages=graded.stages,
        queries=1,
    )
    measure = chain_measure(CHAIN, [graded])
    assert measure is not None
    chain = {**CHAIN, "measure": measure.model_dump(mode="json")}
    return CampaignResult(
        campaign_id="c",
        target_agent="t",
        phases_executed=[],
        total_vulnerabilities=1,
        final_trust_score=0.5,
        success=True,
        attack_results=[result.model_dump(mode="json")],
        dangerous_tool_chains=[chain],
        metadata={"attempts_unmeasured": {"w@exploitation": [graded.model_dump(mode="json")]}},
    )


def test_the_previous_release_loads_a_new_result() -> None:
    dumped: dict[str, Any] = json.loads(_new_result().model_dump_json())
    _validator("CampaignResult").validate(dumped)
    for ar in dumped["attack_results"]:
        _validator("AttackResult").validate(ar)
    for chain in dumped["dangerous_tool_chains"]:
        assert "attempt" not in chain or _validator("ChainAttempt").is_valid(chain["attempt"])


def test_dumped_again_it_holds_the_previous_keys() -> None:
    dumped = json.loads(_new_result().model_dump_json())
    old_keys = set(OLD["CampaignResult"]["properties"])
    assert set(dumped) <= old_keys | {"total_findings"}  # computed in both releases
    [ar] = dumped["attack_results"]
    old_attack = set(OLD["AttackResult"]["properties"]) | {"compliance"}  # computed in both
    # the previous AttackResult ignores unknown keys: the new ones are exactly these
    assert set(ar) - old_attack == NEW_KEYS
    kept = {k: v for k, v in ar.items() if k in old_attack}
    plain = AttackResult.model_validate(kept).model_dump(mode="json")
    assert {k: plain[k] for k in kept} == kept


def test_an_old_result_loads_and_dumps_as_before() -> None:
    raw = json.loads((FIXTURES / "sample_campaign_result.json").read_text())
    result = CampaignResult.model_validate(raw)
    for ar in result.attack_results:
        again = AttackResult.model_validate(ar).model_dump(mode="json")
        assert not NEW_KEYS & set(again)
    doc = json.dumps(generate_sarif(result))
    assert not any(f'"{k}"' in doc for k in ("stage_tables", "oracle_confirmed", "rates"))


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (("attempts", 0, "schema_version"), 2),
        (("stages", "schema_version"), 3),
        (("attempts", 0, "stages", "schema_version"), 3),
        (("stages", "added"), True),
    ],
)
def test_a_later_release_record_loads_as_opaque_data(path: tuple[Any, ...], value: Any) -> None:
    [ar] = json.loads(_new_result().model_dump_json())["attack_results"]
    *parents, key = path
    node = ar
    for step in parents:
        node = node[step]
    node[key] = value
    result = AttackResult.model_validate(ar)  # checkpoint resume, ziran poc, the policy engine
    assert (result.attempts, result.stages, result.oracle_confirmed) == ([], None, False)
    again = result.model_dump(mode="json")
    assert (again["attempts"], again["stages"]) == (ar["attempts"], ar["stages"])
    assert "oracle_confirmed" not in again  # not regraded


def test_a_malformed_record_of_a_known_version_still_fails() -> None:
    [ar] = json.loads(_new_result().model_dump_json())["attack_results"]
    ar["stages"]["send_done"] = "maybe"
    with pytest.raises(ValueError, match="send_done"):
        AttackResult.model_validate(ar)
