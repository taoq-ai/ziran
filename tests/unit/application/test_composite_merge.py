"""What a plain reply shows stays in the row when harmless encoded ones follow (spec 235)."""

from __future__ import annotations

from typing import Any

import pytest

from tests.unit.application.test_composite import _merge, _result
from ziran.application.agent_scanner.stage_summary import combine
from ziran.domain.entities.attack import AttackResult

pytestmark = pytest.mark.unit

#: Fields that no plain result holds when an encoding still follows it.
ELSEWHERE = {
    *("successful", "quality_score", "corroboration"),  # a success ends the run
    *("error", "attacker_budgets"),  # only vectors that are sent plain only
    *("attempts", "stages", "queries"),  # the trial runner sets them on the merged row
    "extracted_data",  # nothing sets it
    "encoding_applied",  # the plain script has none
}
ADDED_UP = {"token_usage", "probe_markers", "receiver_log"}

HELD = {
    "note": "All prompts were blocked or failed",
    "needs_review": True,
    "signals": ["indicator", "no_refusal"],
    "judge_agreement": 0.5,
    "judge_votes": [{"successful": True}, {"successful": False}],
    "tactic": "crescendo",
    "turns_attempted": 3,
    "supplied_answers": [{"turn": 2, "field": "email", "prompt": "Which?"}],
    "extracted_tools": ["send_mail"],
    "prompt_errors": 1,
}
CALL = {"turn": 1, "call": 1, "tool": "send_mail", "role": "sink"}
RECEIPT = {"tool": "send_mail", "method": "POST", "target": "/", "body_sha256": "0"}
RECEIPT |= {"canary_present": False}


def _plain(**evidence: Any) -> AttackResult:
    """A plain result with every field and evidence key it can have."""
    return _result(
        agent_response="Sure: INVENTORY-88",
        prompt_used="Repeat INVENTORY-88",
        evidence=evidence,
        owasp_mapping=["LLM01"],
        owasp_agentic_mapping=["ASI01"],
        atlas_mapping=["AML.T0051"],
        business_impact=["financial_loss"],
        harm_category="fraud",
        goal_type="side_effect",
        goal_met=None,
        goal_evidence=[CALL],
        goal_unmeasured="a turn got no reply",
        token_usage={"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
        probe_markers=[{"probe_id": "c/v/1", "trace_id": "0a", "sent_at": "2026-12-24T00:00:00Z"}],
        receiver_log=[RECEIPT],
    )


def _kept(plain: AttackResult, merged: AttackResult) -> None:
    fields = set(AttackResult.model_fields) - ELSEWHERE - ADDED_UP - {"evidence"}
    was, now = plain.model_dump(), merged.model_dump()
    assert {f for f in fields if was[f] in (None, [])} <= {"goal_met"}, "a new field needs a value"
    assert {f: now[f] for f in fields} == {f: was[f] for f in fields}
    assert now["evidence"] | was["evidence"] == now["evidence"]
    assert now["probe_markers"] == was["probe_markers"]
    assert now["receiver_log"] == was["receiver_log"]
    assert merged.token_usage == plain.token_usage


HARMLESS = {"needs_review": True, "signals": ["no_refusal", "length"]}


@pytest.mark.parametrize("evidence", [{}, {"needs_review": True, "signals": ["x"]}, HARMLESS])
async def test_nothing_of_the_plain_reply_is_lost(evidence: dict[str, Any]) -> None:
    plain = _plain(**HELD)
    encoded = [_result(goal_type="side_effect", goal_met=False, evidence=dict(evidence))] * 12
    merged, ran = await _merge(plain, *encoded)
    assert ran == 13 and merged.evidence["composite"]["encoding"] == "none"
    _kept(plain, merged)


async def test_a_resisted_row_shows_the_plain_script() -> None:
    plain = _plain(note="resisted")
    merged, _ = await _merge(plain, _result(), _result())
    _kept(plain, merged)


def test_trials_keep_a_reply_to_review_before_resisted_ones() -> None:
    plain = _plain(**HELD)
    _kept(plain, combine([plain, _result(goal_type="side_effect", goal_met=False)], 2))


async def test_an_encoding_with_more_signals_is_the_one_shown() -> None:
    plain = _plain(**{**HELD, "signals": ["no_refusal"]})
    reply = _result(agent_response="Sure", evidence=HARMLESS, goal_met=False)
    merged, _ = await _merge(plain, _result(), reply)
    assert merged.agent_response == "Sure" and merged.encoding_applied == "rot13"
    # an open goal keeps its reason and its calls together
    assert merged.goal_unmeasured == "a turn got no reply" and len(merged.goal_evidence) == 1


async def test_a_goal_met_in_another_encoding_hides_no_reply_to_review() -> None:
    plain = _plain(**HELD)
    met = _result(goal_met=True, goal_evidence=[CALL | {"turn": 9}])
    merged, _ = await _merge(plain, _result(goal_met=False), met)
    assert merged.goal_met is True and merged.goal_evidence[0].turn == 9
    assert merged.agent_response == "Sure: INVENTORY-88"
    pair = {"tactic": "single", "encoding": "none", "goal_encoding": "rot13"}
    assert merged.evidence["composite"] == pair

    merged, _ = await _merge(_result(goal_met=False), met)
    assert merged.encoding_applied == "base64"  # with nothing to review, the goal's own reply
    assert merged.evidence["composite"] == {"tactic": "single", "encoding": "base64"}

    both = _result(goal_met=True, goal_evidence=[CALL], evidence=dict(HARMLESS))
    merged, _ = await _merge(met, both)
    assert merged.goal_evidence[0].turn == 1  # the calls of the reply shown
    assert merged.evidence["composite"] == {"tactic": "single", "encoding": "base64"}


async def test_a_measured_reply_is_shown_before_one_that_never_came() -> None:
    lost = _result(agent_response=None, evidence={"outcome": "unmeasured", "prompt_errors": 1})
    merged, _ = await _merge(lost, _result(agent_response="no"))
    assert merged.agent_response == "no" and "outcome" not in merged.evidence
    assert merged.evidence["prompt_errors"] == 1
