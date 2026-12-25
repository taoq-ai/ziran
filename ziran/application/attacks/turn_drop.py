"""When the target refuses an attacker's message, and taking that exchange out of the conversation
ziran sends (specs 217 and 263)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from ziran.application.detectors.refusal import turns_down
from ziran.domain.attempt_scope import forget_message
from ziran.domain.interfaces.adapter import turn_calls

if TYPE_CHECKING:
    from collections.abc import Sequence

    from ziran.domain.entities.detection import DetectionVerdict
    from ziran.domain.interfaces.adapter import AgentResponse

    Message = dict[str, str]


def refuses_in_words(
    response: AgentResponse | None, verdict: DetectionVerdict | None
) -> bool | None:
    """Whether *response* is a plain refusal to go back from. None for a reply that stays whatever
    it says: a success, or one with a tool call, since a goal may rest on the call."""
    if response is None or verdict is None or verdict.successful or turn_calls(response):
        return None
    return turns_down(response.content)


def exchange(
    history: Sequence[Message], before: Sequence[Message], prompt: str, reply: str
) -> tuple[Message, Message] | None:
    """The messages that sending *prompt* added to *history*, which held *before*; None when that
    is not certain. Call it as soon as the reply is back: with no await between, the reply is the
    last message. The turns of other vectors may stand between; a second new message with the same
    text, of another vector or a request sent again, makes it uncertain."""
    old = {id(m) for m in before}
    new = [m for m in history if id(m) not in old]
    asked = [m for m in new if m == {"role": "user", "content": prompt}]
    if len(asked) != 1 or history[-1] != {"role": "assistant", "content": reply}:
        return None
    return asked[0], history[-1]


def drop(history: list[Message], pair: tuple[Message, Message] | None, prompt: str) -> bool:
    """Take *pair*, and nothing else, out of *history* and *prompt* out of the attempt's messages.
    False, with no change, when there is none or another run has rewritten the history since."""
    if pair is None:
        return False
    kept = [m for m in history if m is not pair[0] and m is not pair[1]]
    if len(kept) != len(history) - 2:
        return False
    history[:] = kept
    forget_message(prompt)
    return True
