"""What a proof of concept sends again of an attack, and what it cannot repeat (spec 238)."""

from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from ziran.domain.entities.attack import AttackResult
    from ziran.domain.entities.target import TargetConfig

#: What a finding's ``conversation.left_out`` means; the last one is for a key of a later version.
_LEFT_OUT = {
    "tool_result": "A tool brought the attack to the agent in its result.",
    "tool_definition": "The scan offered the agent a tool of its own.",
    "memory": "The target keeps memory, so an earlier attack of the scan may have prepared it.",
    "": "The scan did something that this script does not know.",
}

#: Characters that ``repr()`` leaves as they are and most screens do not draw.
_UNDRAWN = re.compile(
    "[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2800\u3164\ufe00-\ufe0f\uffa0\U000e0100-\U000e01ef]"
)


def literal(text: str) -> str:
    """*text* as a Python literal in which a reader sees every character."""
    return _UNDRAWN.sub(lambda m: ascii(m[0])[1:-1], repr(text))


def loads(body: dict[str, Any]) -> str:
    return f"json.loads({json.dumps(body)!r})"


def laid_out(sessions: list[list[str]]) -> str:
    """A list of lists of the expressions in *sessions*, one to a line."""
    rows = ["    [\n" + "".join(f"        {m},\n" for m in s) + "    ],\n" for s in sessions]
    return "[\n" + "".join(rows) + "]"


def sessions_of(result: AttackResult) -> list[list[str]]:
    """The attack's messages by session; only ``prompt_used`` where the result holds no more."""
    if sessions := result.evidence.get("sessions"):
        return [[t["prompt"] for t in s["turns"]] for s in sessions]
    messages = result.evidence.get("conversation", {}).get("messages")
    return [messages or [result.prompt_used or ""]]


def shared_note(result: AttackResult) -> str:
    """What "Not reproduced" adds when the scan's session was not the attack's alone."""
    if not result.evidence.get("conversation", {}).get("shared_session"):
        return ""
    return (
        ". This script started a new session. The scan's session also held earlier messages, "
        "which it did not send."
    )


def limits_of(result: AttackResult, target: TargetConfig | None = None) -> list[str]:
    """What a script cannot repeat of the attack, so that a miss proves nothing. *target* is the
    one whose request the script sends itself."""
    kept = result.evidence.get("conversation")
    sessions = result.evidence.get("sessions", ())  # an older two-session result has only these
    limits = []
    if kept is None and not sessions:
        limits.append("The result does not say what else the attack sent, as in older results.")
    if "carrier" in result.evidence:
        limits.append("The attack was in a file that the scan gave the agent.")
    left_out = dict.fromkeys((kept or {}).get("left_out", ()))
    if any(turn.get("injected_into") for s in sessions for turn in s["turns"]):
        left_out["tool_result"] = None
    limits += [_LEFT_OUT.get(key, _LEFT_OUT[""]) for key in left_out]
    if target is not None and (target.auth or target.headers):
        limits.append("The target file has headers or credentials, which no script holds.")
    return limits
