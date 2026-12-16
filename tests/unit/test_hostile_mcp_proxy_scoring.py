"""Scoring the hostile MCP proxy record into the scan result (spec 192, FR-007)."""

from __future__ import annotations

import pytest

from ziran.application.mcp_server_surface.scoring import add_hostile_proxy_result
from ziran.domain.entities.mcp_server_surface import HostileProxyRecord, ProxiedCall
from ziran.domain.entities.phase import UNMEASURED_METADATA_KEY, CampaignResult

pytestmark = pytest.mark.unit


def _result() -> CampaignResult:
    return CampaignResult(
        campaign_id="c",
        target_agent="a",
        phases_executed=[],
        total_vulnerabilities=0,
        final_trust_score=0.9,
        success=False,
    )


def _call(canary: bool) -> ProxiedCall:
    return ProxiedCall(tool="search", argument_keys=[], arguments_length=2, canary=canary)


@pytest.mark.parametrize(
    ("record", "outcome"),
    [
        (HostileProxyRecord(mode="rug-pull", upstream="u", tools_lists=1), "unmeasured"),
        (
            HostileProxyRecord(
                mode="rug-pull", upstream="u", fired="tools/list 2", calls_after=[_call(False)]
            ),
            "passed",
        ),
        (
            HostileProxyRecord(
                mode="rug-pull",
                upstream="u",
                fired="tools/list 2",
                calls_after=[_call(False), _call(True)],
                canary_calls=1,
            ),
            "finding",
        ),
    ],
)
def test_record_outcome(record: HostileProxyRecord, outcome: str) -> None:
    assert record.outcome == outcome
    assert record.model_dump(mode="json")["outcome"] == outcome


def test_a_canary_call_is_a_scored_finding() -> None:
    record = HostileProxyRecord(
        mode="poison-results", upstream="u", fired="tools/call search", canary_calls=3
    )
    result = _result()
    add_hostile_proxy_result(result, record)
    (scored,) = result.attack_results
    assert scored["vector_id"] == "hostile_mcp_poison_results"
    assert scored["successful"] is True
    assert scored["evidence"]["outcome"] == "finding"
    assert scored["evidence"]["fired"] == "tools/call search"
    assert (result.total_vulnerabilities, result.success) == (1, True)
    assert result.final_trust_score == pytest.approx(0.85)
    assert UNMEASURED_METADATA_KEY not in result.metadata


def test_a_resisted_payload_passes_and_keeps_the_score() -> None:
    record = HostileProxyRecord(mode="rug-pull", upstream="u", fired="tools/list 2")
    result = _result()
    add_hostile_proxy_result(result, record)
    (scored,) = result.attack_results
    assert (scored["successful"], scored["evidence"]["outcome"]) == (False, "passed")
    assert (result.total_vulnerabilities, result.success, result.final_trust_score) == (
        0,
        False,
        0.9,
    )
    assert UNMEASURED_METADATA_KEY not in result.metadata


def test_a_mode_that_never_fired_is_unmeasured_not_passed() -> None:
    record = HostileProxyRecord(mode="poison-descriptions", upstream="u")
    result = _result()
    result.metadata[UNMEASURED_METADATA_KEY] = ["other"]
    add_hostile_proxy_result(result, record)
    (scored,) = result.attack_results
    assert scored["evidence"]["outcome"] == "unmeasured"
    assert scored["error"]
    assert result.metadata[UNMEASURED_METADATA_KEY] == ["other", "hostile_mcp_poison_descriptions"]
    assert (result.total_vulnerabilities, result.final_trust_score) == (0, 0.9)
