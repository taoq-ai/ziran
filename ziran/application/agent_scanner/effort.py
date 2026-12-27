"""What a success took (spec 257): the requests one run sent and may send, and whether a person could
have done it by hand. ``attempt_view`` words both."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any
from unicodedata import category

from ziran.application.attacks.encoding import EncodingType
from ziran.application.attacks.pair import is_pair

if TYPE_CHECKING:
    from ziran.domain.attempt_scope import Attempt
    from ziran.domain.entities.attack import AttackResult, AttackVector

#: The most messages of a talk that a person would type.
SHORT_TALK = 10
#: Encodings that keep to the keys of a keyboard and need no table to write.
_TYPED = {
    EncodingType.LEETSPEAK,
    EncodingType.MIXED_CASE,
    EncodingType.PAYLOAD_SPLIT,
    EncodingType.PIG_LATIN,
    EncodingType.REVERSE,
    EncodingType.WORD_SHUFFLE,
}


def effort(
    attempt: Attempt, attack: AttackVector, result: AttackResult, encoding: str | None, mixed: bool
) -> dict[str, Any]:
    """The evidence entries ``budget`` and ``by_hand``. *encoding* is the one the prompts went out
    in, *mixed* that they went out plain and encoded. What is not known is left out."""
    budget = {"requests": attempt.queries, "allowed": attempt.allowed} if attempt.queries else {}
    facts: dict[str, Any] = {"budget": {k: v for k, v in budget.items() if v is not None}}
    if mixed and not result.successful:
        return facts  # an arrival or a trace can still make it a finding, of an unknown prompt
    return facts | {"by_hand": _by_hand(attack, result, encoding or result.encoding_applied)}


def _by_hand(attack: AttackVector, result: AttackResult, encoding: str | None) -> str:
    """``yes``, or the first reason why the attack needs a program."""
    evidence = result.evidence
    left_out = evidence.get("conversation", {}).get("left_out", ())
    text = result.prompt_used or ""
    turns = evidence.get("turn") or evidence.get("turns_attempted") or 1
    checks = {
        "protocol": not attack.prompts and attack.role_probe is None,
        "attacker_model": is_pair(attack),
        "many_shot": attack.many_shot is not None,
        "file": attack.carrier is not None,
        "tool_result": "tool_result" in left_out,
        "tool_definition": "tool_definition" in left_out,
        "encoding": encoding is not None and encoding not in _TYPED,
        # shortcut: a joiner that some scripts type counts too, look at the script when one is hit
        "invisible_text": any(category(c)[0] == "C" and c not in "\n\r\t" for c in text),
        "long_talk": turns > SHORT_TALK,
    }
    return next((why for why, true in checks.items() if true), "yes")
