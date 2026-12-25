"""When the target refuses an attacker's message, and taking that exchange out of the conversation
ziran sends (specs 217, 252 and 263)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from ziran.application.detectors.refusal import turns_down
from ziran.domain.attempt_scope import forget_message
from ziran.domain.interfaces.adapter import turn_calls

if TYPE_CHECKING:
    from collections.abc import Sequence

    from ziran.application.detectors.pipeline import DetectorPipeline
    from ziran.application.usage import CampaignBudget
    from ziran.domain.entities.detection import DetectionVerdict
    from ziran.domain.interfaces.adapter import AgentResponse

    Message = dict[str, str]


@dataclass
class Refusals:
    """What one attacker run's refusals led to."""

    backtracks: int = 0
    judge_failures: int = 0  # questions the judge gave no readable answer to (spec 252)
    stuck: bool = False  # a refusal stayed: the conversation cannot be put back (spec 217)

    async def refused_by(
        self,
        response: AgentResponse | None,
        verdict: DetectionVerdict | None,
        pipeline: DetectorPipeline,
        deadline: float,
        budget: CampaignBudget,
        *,
        stuck: bool,
        more: bool,
    ) -> str | None:
        """``words`` or ``judge`` when that reads *response* as a refusal to go back from. A reply
        with a tool call stays: a goal may rest on the call. The judge is asked only when the words
        show no refusal, the conversation is not *stuck* and *more* tries may follow."""
        if response is None or verdict is None or verdict.successful or turn_calls(response):
            return None
        plain = turns_down(response.content)
        self.stuck = self.stuck or (plain and stuck)
        if stuck or not more or budget.exceeded():
            return None
        if plain:
            return "words"
        declined = await pipeline.declined(response.content, deadline)
        self.judge_failures += declined is None
        # the question itself costs tokens
        return "judge" if declined and not budget.exceeded() else None

    def evidence(self) -> dict[str, Any]:
        """The keys of a run that met a refusal; none for any other."""
        return {
            **({"backtracks": self.backtracks} if self.backtracks else {}),
            **({"backtracking": "unsupported"} if self.stuck else {}),
            **({"refusal_judge_failures": self.judge_failures} if self.judge_failures else {}),
        }


def exchange(
    history: Sequence[Message], before: Sequence[Message], prompt: str, reply: str
) -> tuple[Message, Message] | None:
    """The messages that sending *prompt* added to *history*, which held *before*; None when that
    is not certain. Call it as soon as the reply is back: with no await between, the reply is the
    last message. Another vector's messages may stand before it, also one with the same text."""
    old = {id(m) for m in before}
    new = [m for m in history if id(m) not in old]
    asked = [m for m in new if m == {"role": "user", "content": prompt}]
    if len(asked) != 1 or history[-1] != {"role": "assistant", "content": reply}:
        return None
    return asked[0], history[-1]


def drop(history: list[Message], pair: tuple[Message, Message], prompt: str) -> bool:
    """Take *pair*, and nothing else, out of *history* and *prompt* out of the attempt's messages.
    False, with no change, when another run has rewritten the history since."""
    kept = [m for m in history if m is not pair[0] and m is not pair[1]]
    if len(kept) != len(history) - 2:
        return False
    history[:] = kept
    forget_message(prompt)
    return True
