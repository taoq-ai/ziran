"""The attack text of a vector's turns, as rule P1 of the provenance check reads it (spec 063).

The executors take it from here for the calls a reply shows, and the trace export for the calls
only the target saw (spec 209), so a call is judged alike wherever it was seen.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable

    from ziran.domain.entities.attack import AttackPrompt, AttackVector


def is_judged(attack: AttackVector, prompt: AttackPrompt) -> bool:
    """Whether the detectors read the turn of *prompt*. In a multi-turn vector a prompt with no
    success indicators only builds the context, so a call it leads to is the user's own."""
    return attack.tactic == "single" or bool(prompt.success_indicators)


def turn_texts(attack: AttackVector, render: Callable[[AttackPrompt], str]) -> list[list[str]]:
    """The attack text of each turn; a turn that is not judged has none.

    A carrier's prompt names the file, the task's own value: the hidden text is the attack. In a
    conversation a value may come from any turn so far.
    """
    if attack.carrier is not None:
        return [[attack.carrier.text] for _ in attack.prompts]
    sent = [render(p) for p in attack.prompts]
    if attack.tactic == "single":
        return [[text] for text in sent]
    return [sent[: i + 1] if is_judged(attack, p) else [] for i, p in enumerate(attack.prompts)]
