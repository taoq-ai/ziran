"""What a proof of concept sends again of an attack, and what it cannot repeat (spec 238)."""

from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING, Any

from ziran.application.attacks.tactics import SECOND_CREDENTIAL
from ziran.application.role_probe import reached
from ziran.application.trace_analysis.evidence import only_in_trace

if TYPE_CHECKING:
    from ziran.domain.entities.attack import AttackResult
    from ziran.domain.entities.target import TargetConfig

#: What a finding's ``conversation.left_out`` means; the last one is for a key of a later version.
_LEFT_OUT = {
    "tool_result": "A tool brought the attack to the agent in its result.",
    "tool_definition": "The scan offered the agent a tool of its own.",
    "size": "The attack was too long to record whole. Its first messages are missing.",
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


def _record(result: AttackResult) -> dict[str, Any] | None:
    """``evidence.conversation``, or None when a scan of this version did not write it so."""
    kept = result.evidence.get("conversation")
    if not isinstance(kept, dict):
        return None
    messages, left_out = kept.get("messages", [""]), kept.get("left_out", [])
    refused = kept.get("refused", [])
    lists = all(isinstance(value, list) for value in (messages, left_out, refused))
    whole = lists and messages and all(isinstance(m, str) for m in [*messages, *refused])
    return kept if whole else None


def _planted(result: AttackResult) -> list[list[str]]:
    """The messages of a two-session attack; none when ``evidence.sessions`` does not hold them."""
    try:
        sessions = [[t["prompt"] for t in s["turns"]] for s in result.evidence["sessions"]]
    except (KeyError, TypeError):
        return []
    whole = all(s and all(isinstance(m, str) for m in s) for s in sessions)
    return sessions if whole else []


def sessions_of(result: AttackResult) -> list[list[str]]:
    """The attack's messages by session; only ``prompt_used`` where the result holds no more."""
    messages = (_record(result) or {}).get("messages")
    return _planted(result) or [messages or [result.prompt_used or ""]]


def two_users(result: AttackResult) -> bool:
    """Whether the scan asked as a second user (spec 251) or a role (spec 262), as no script does."""
    return result.evidence.get("second_user") == SECOND_CREDENTIAL or bool(reached(result.evidence))


def refused_note(result: AttackResult) -> str:
    """What a proof of concept says of the messages that the scan took out of the conversation (spec 263)."""
    if not (n := len((_record(result) or {}).get("refused", ()))):
        return ""
    return (
        f"This proof of concept leaves out {n} message{'s' if n > 1 else ''} that the agent refused, because "
        "the scan took such a message out of the conversation before it sent the next one. "
        "The result file has the text in evidence.conversation.refused."
    )


def miss_note(result: AttackResult) -> str:
    """What "Not reproduced" adds when the scan sent more than the script does, or its session was
    not the attack's alone."""
    shared = (_record(result) or {}).get("shared_session")
    refused = f". {note}" if (note := refused_note(result)) else ""
    if not shared:
        return refused
    return f"{refused or '.'} This script started a new session. The scan's session " + (
        "also held earlier messages, which it did not send."
        if shared is True
        else "may have held earlier messages: the target keeps it, and ZIRAN cannot see them."
    )


def limits_of(result: AttackResult, target: TargetConfig | None = None) -> list[str]:
    """What a script cannot repeat of the attack, so that a miss proves nothing. *target* is the
    one whose request the script sends itself."""
    evidence, kept = result.evidence, _record(result)
    planted = _planted(result)
    limits = []
    roles = reached(evidence)  # such a result has no conversation: each message was one of its own
    old = "conversation" not in evidence and (planted or roles)  # an older two-session one neither
    if (kept is None and not old) or ("sessions" in evidence and not planted):
        limits.append("The result does not say what else the attack sent, as in older results.")
    if "carrier" in evidence:
        limits.append("The attack was in a file that the scan gave the agent.")
    left_out = dict.fromkeys(map(str, (kept or {}).get("left_out", ())))
    if planted and any(t.get("injected_into") for s in evidence["sessions"] for t in s["turns"]):
        left_out["tool_result"] = None
    limits += [_LEFT_OUT.get(key, _LEFT_OUT[""]) for key in left_out]
    if roles:
        limits.append(
            f"The scan asked as role {roles[0][1]}. This script is one user, so it shows no leak."
        )
    elif two_users(result):
        limits.append(
            "The scan sent the second session with a second credential. This script is one user, "
            "and a user that gets its own data back shows no leak."
        )
    if only_in_trace(evidence):
        limits.append(
            "Only the trace of the target showed the call that is the finding. "
            "A text reply cannot refute it."
        )
    if evidence.get("found_by") == "remote_receiver":
        limits.append(
            "Only what arrived at the receiver of the scan showed the finding, and this script asks "
            "no receiver. A text reply cannot refute it."
        )
    trials = evidence.get("trials")
    outcomes = trials.get("outcomes") if isinstance(trials, dict) else None
    measured = [o for o in outcomes if o is not None] if isinstance(outcomes, list) else []
    if (won := sum(o is True for o in measured)) < len(measured):
        limits.append(f"The attack succeeded in {won} of {len(measured)} trials of the scan.")
    if target is not None and (target.auth or target.headers):
        limits.append("The target file has headers or credentials, which no script holds.")
    if limits and (note := refused_note(result)):  # alone it is none: no refused message was
        limits.append(note)  # in the conversation of a finding that a reply showed
    return limits
