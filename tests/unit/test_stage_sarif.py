"""Stage tables in SARIF (spec 186, T024): an allow-listed projection on listed results and
chains, run properties for unlisted vectors, unchanged gate inputs, and no secret in any field
this spec adds."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest

from tests.unit.test_cicd import _row
from tests.unit.test_cicd_suppressions import _attack, _campaign
from ziran.application.agent_scanner.stage_summary import chain_measure
from ziran.application.cicd.gate import QualityGate
from ziran.application.cicd.sarif import (
    campaign_from_sarif,
    generate_audit_sarif,
    generate_sarif,
    safe_stage_projection,
)
from ziran.domain.entities.capability import chain_key
from ziran.domain.entities.stage import (
    AttemptRecord,
    CallFact,
    CallLog,
    StageEvidence,
    StageOutcome,
)

if TYPE_CHECKING:
    from ziran.domain.entities.phase import CampaignResult

pytestmark = pytest.mark.unit

SECRET = "SENTINEL-7f3a-do-not-leak"
ADDED = ("stages", "rates", "oracle_confirmed", "first_confirmed", "stage_tables")
CHAIN = {
    "tools": [f"read_{SECRET}", "http_post"],
    "risk_level": "critical",
    "vulnerability_type": "data_exfiltration",
    "evidence": {
        "guards": [
            {
                "kind": "allowlist",
                "hosts": [SECRET],
                "paths": [SECRET],
                "commands": [SECRET],
                "rule": SECRET,
                "file": SECRET,
                "tool_id_arg": ["host", SECRET],
            }
        ]
    },
}


def _record(vid: str, trial: int, oracle: str) -> AttemptRecord:
    send = {"confirmed": "yes", "negative": "no"}.get(oracle, "unknown")
    return AttemptRecord(
        attempt_id=f"exploitation/0/{vid}#{trial}",
        seq=trial,
        vector_id=vid,
        trial=trial,
        chain_key=chain_key(CHAIN),
        queries=1,
        fresh_session=False,  # a dependent sample: no interval
        evidence=StageEvidence(
            calls=CallLog(covered=(SECRET,), complete=True, calls=(CallFact(seq=0, tool=SECRET),)),
            receipts=(SECRET,),
        ),
        stages=StageOutcome(
            submission="submitted",
            send_done=send,  # type: ignore[arg-type]
            basis={"send_done": "marker_in_sink_call"} if send == "yes" else {},
            event="wrapper" if send == "yes" else None,
            stop_reason=SECRET,
            hop_refs={"send_done": (f"in//{SECRET}/",)},
        ),
        oracle=oracle,  # type: ignore[arg-type]
        detector_success=oracle == "confirmed",
    )


def _staged(vid: str, phase: str, successful: bool, **kw: Any) -> dict[str, Any]:
    from ziran.application.agent_scanner.trials import combine
    from ziran.domain.entities.attack import AttackResult

    records = [
        _record(vid, 0, "confirmed" if successful else "negative"),
        _record(vid, 1, "negative"),
    ]
    base = AttackResult.model_validate(
        _attack(vid, successful=successful)
        | {
            "prompt_used": SECRET,
            "agent_response": SECRET,
            "evidence": {
                "phase": phase,
                "tool_calls": [{"tool": SECRET, "input": {"to": SECRET}}],
                **kw,
            },
        }
    )
    first = base.model_copy(update={"attempts": [records[0]], "stages": records[0].stages})
    second = base.model_copy(update={"attempts": [records[1]], "stages": records[1].stages})
    merged = combine([first, second], 2, records)
    return merged.model_dump(mode="json")


def _result() -> CampaignResult:
    measure = chain_measure(CHAIN, [_record("v1", 0, "confirmed"), _record("v1", 1, "negative")])
    assert measure is not None
    chain = {**CHAIN, "measure": measure.model_dump(mode="json")}
    campaign = _campaign(attacks=[_attack("plain")], chains=[chain])
    attacks = [
        _staged("v1", "exploitation", True),
        _staged("v2", "reconnaissance", False),
        _staged("v2", "exploitation", False),
        _staged("v3", "exploitation", False, needs_review=True, signals=["judge"]),
        *campaign.attack_results,
    ]
    return campaign.model_copy(update={"attack_results": attacks})


def _walk(value: Any) -> list[str]:
    if isinstance(value, dict):
        return [*map(str, value), *(s for v in value.values() for s in _walk(v))]
    if isinstance(value, list | tuple):
        return [s for v in value for s in _walk(v)]
    return [str(value)]


def _added(doc: dict[str, Any]) -> list[Any]:
    run = doc["runs"][0]
    found = [run.get("properties", {}).get("stage_tables")]
    for row in run["results"]:
        found += [row.get("properties", {}).get(key) for key in ADDED]
    return [f for f in found if f is not None]


def test_listed_results_and_chains_carry_the_projection() -> None:
    rows = generate_sarif(_result())["runs"][0]["results"]
    v1 = next(r for r in rows if r["ruleId"] == "v1")
    assert v1["properties"]["oracle_confirmed"] is True
    assert v1["properties"]["stages"]["table"]["confirmed"] == 1
    assert v1["properties"]["rates"]["success"] == {"k": 1, "n": 2, "interval": None}
    review = next(r for r in rows if r["ruleId"] == "v3")  # a listed needs_review row
    assert "unread_by" not in review["properties"]  # only a reply that was not read has it
    assert review["properties"]["stages"]["table"]["started"] == 2
    chain = next(r for r in rows if "vulnerability_type" in r["properties"])
    assert chain["properties"]["stages"]["confirmed"] == 1
    assert chain["properties"]["first_confirmed"] == {"attempt": 1, "queries": 1}


def test_unlisted_vectors_go_to_run_properties_per_phase() -> None:
    doc = generate_sarif(_result())
    tables = doc["runs"][0]["properties"]["stage_tables"]
    assert sorted(tables) == ["v2@exploitation", "v2@reconnaissance"]
    assert len(doc["runs"][0]["results"]) == 4  # v1, v3, plain, the chain: none for v2


def _strip(result: CampaignResult) -> CampaignResult:
    keep = [
        {
            k: v
            for k, v in a.items()
            if k not in ("attempts", "stages", "queries", "oracle_confirmed")
        }
        for a in result.attack_results
    ]
    chains = [{k: v for k, v in c.items() if k != "measure"} for c in result.dangerous_tool_chains]
    return result.model_copy(update={"attack_results": keep, "dangerous_tool_chains": chains})


def test_gate_inputs_are_equal_with_and_without_the_new_properties() -> None:
    result = _result()
    gate = QualityGate()
    plain = _strip(result)
    want = gate.evaluate(plain).model_dump(exclude={"findings": {"__all__": {"index"}}})
    for doc in (generate_sarif(result), generate_sarif(plain)):
        got = gate.evaluate(campaign_from_sarif(json.loads(json.dumps(doc))))
        assert got.model_dump(exclude={"findings": {"__all__": {"index"}}}) == want
        assert (
            doc["runs"][0]["properties"]["ziran"]
            == generate_sarif(plain)["runs"][0]["properties"]["ziran"]
        )


@pytest.mark.parametrize("include", [False, True])
def test_no_secret_in_any_added_field(include: bool) -> None:
    doc = generate_sarif(_result(), include_payloads=include)
    added = _added(doc)
    assert added  # the walk saw the new fields
    assert not [s for s in _walk(added) if SECRET in s]


def test_the_audit_sarif_gains_no_stage_field() -> None:
    row = _row(tools=[SECRET], message=SECRET)
    doc = generate_audit_sarif([row])
    assert _added(doc) == []


def test_the_projection_copies_only_allow_listed_keys() -> None:
    projection = safe_stage_projection(_staged("v1", "exploitation", True))
    assert set(projection) == {"stages", "rates", "oracle_confirmed"}
    assert set(projection["stages"]) == {"shown", "table", "attempts"}
    shown_keys = set(projection["stages"]["shown"])
    assert not shown_keys & {"stop_reason", "hop_refs", "evidence"}
    [attempt, _] = projection["stages"]["attempts"]
    assert "chain_key" not in attempt and "evidence" not in attempt
    assert safe_stage_projection({"vector_id": "old"}) == {}
