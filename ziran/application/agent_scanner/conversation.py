"""What an attack sent, for a proof of concept that sends it again (spec 238)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from ziran.application.agent_scanner.tool_extraction import offer_fake_tool

if TYPE_CHECKING:
    from collections.abc import Iterable

    from ziran.domain.attempt_scope import Attempt
    from ziran.domain.entities.attack import AttackResult, AttackVector
    from ziran.domain.interfaces.adapter import BaseAgentAdapter

#: The characters one result keeps of its messages, the newest first.
MAX_CHARACTERS = 200_000


def _newest(messages: list[str]) -> list[str]:
    """The last of *messages*, in order, as many as fit whole."""
    kept: list[str] = []
    room = MAX_CHARACTERS
    for message in reversed(messages):
        room -= len(message)
        if room < 0:
            break
        kept.append(message)
    return kept[::-1]


def conversation(
    attempt: Attempt,
    attack: AttackVector,
    result: AttackResult,
    adapter: BaseAgentAdapter,
    streaming: bool,
) -> dict[str, Any]:
    """``evidence["conversation"]``: only what the rest of the result does not hold, so it is
    empty when ``prompt_used`` was all. Every result has it until its scan ends, because a finding
    can be made after the attack (:func:`keep_for_findings`)."""
    two_sessions = "sessions" in result.evidence  # they hold their messages
    kept: dict[str, Any] = {}
    left_out = []
    if not two_sessions and attempt.sent != [result.prompt_used]:
        kept["messages"] = _newest(attempt.sent)
        if len(kept["messages"]) < len(attempt.sent):
            left_out.append("size")
    if attempt.refused:
        kept["refused"] = _newest(attempt.refused)
        if len(kept["refused"]) < len(attempt.refused) and "size" not in left_out:
            left_out.append("size")
    if attempt.delivered:
        left_out.append("tool_result")
    if offer_fake_tool(attack, adapter, streaming)[1]:
        left_out.append("tool_definition")
    if getattr(adapter, "memory_persists_across_reset", False) is True and not two_sessions:
        left_out.append("memory")
    if attempt.shared:
        kept["shared_session"] = True
    elif getattr(adapter, "shares_memory", False) is True or (
        getattr(adapter, "sent_history", None) is None
        and getattr(adapter, "isolates_sessions", False) is not True
    ):  # the target keeps the session, and a reset may not end it
        kept["shared_session"] = "unknown"
    if left_out:
        kept["left_out"] = left_out
    return kept


def keep_for_findings(results: Iterable[AttackResult]) -> None:
    """Drop the record of each result that is no finding, and what its success would have taken
    (spec 257), once nothing can make it one."""
    for result in results:
        if not result.successful:
            for key in ("conversation", "budget", "by_hand"):
                result.evidence.pop(key, None)
