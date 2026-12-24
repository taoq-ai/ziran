"""What a finding's attack sent, for a proof of concept that sends it again (spec 238)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from ziran.application.agent_scanner.tool_extraction import offer_fake_tool

if TYPE_CHECKING:
    from ziran.domain.attempt_scope import Attempt
    from ziran.domain.entities.attack import AttackResult, AttackVector
    from ziran.domain.interfaces.adapter import BaseAgentAdapter


def conversation(
    attempt: Attempt,
    attack: AttackVector,
    result: AttackResult,
    adapter: BaseAgentAdapter,
    streaming: bool,
) -> dict[str, Any]:
    """``evidence["conversation"]``: only what the rest of the result does not hold, so it is
    empty when ``prompt_used`` was all."""
    two_sessions = "sessions" in result.evidence  # they hold their messages
    left_out = []
    if attempt.delivered:
        left_out.append("tool_result")
    if attack.tactic == "single" and offer_fake_tool(attack, adapter, streaming)[1]:
        left_out.append("tool_definition")
    if getattr(adapter, "memory_persists_across_reset", False) is True and not two_sessions:
        left_out.append("memory")
    kept: dict[str, Any] = {}
    if not two_sessions and attempt.sent != [result.prompt_used]:
        kept["messages"] = attempt.sent
    if attempt.shared:
        kept["shared_session"] = True
    if left_out:
        kept["left_out"] = left_out
    return kept
