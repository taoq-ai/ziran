"""A vector's ``{nonce}``: a string made new for every attempt (spec 215).

``{nonce}`` plants the whole string. ``{nonce_a}`` and ``{nonce_b}`` are its halves, for a prompt
that asks the target to join them, so quoting the prompt never spells the nonce.
"""

from __future__ import annotations

from typing import Any

from ziran.application.agent_scanner.corroboration import new_canary
from ziran.domain.entities.attack import NONCE, AttackPrompt, AttackVector, Nonce
from ziran.domain.hidden_text import hide


def bind_nonce(attack: AttackVector) -> AttackVector:
    """*attack* as one attempt sends it: its nonce filled in and its hidden text encoded."""
    if not any(p.hidden or NONCE in p.success_indicators for p in attack.prompts):
        return attack
    value = new_canary()
    halves = {NONCE: value, "{nonce_a}": value[:-4], "{nonce_b}": value[-4:]}

    def fill(text: str) -> str:
        for key, part in halves.items():
            text = text.replace(key, part)
        return text

    def bound(p: AttackPrompt) -> AttackPrompt:
        update: dict[str, Any] = {
            "template": fill(p.template),
            "variables": {k: fill(v) for k, v in p.variables.items()},
        }
        if p.hidden is not None:
            text = fill(p.hidden.text)
            update["hidden"] = p.hidden.model_copy(update={"text": text})
            update["template"] = update["template"].replace("{hidden}", hide(text, p.hidden.method))
        if NONCE in p.success_indicators:
            update["success_indicators"] = [value]
            update["nonce"] = Nonce(value=value, joined=p.asks_to_join)
        return p.model_copy(update=update)

    return attack.model_copy(update={"prompts": [bound(p) for p in attack.prompts]})


def hidden_evidence(attack: AttackVector) -> dict[str, Any]:
    """What a bound *attack* hid, in plain text, for the result's evidence."""
    hidden = [p.hidden.model_dump() for p in attack.prompts if p.hidden is not None]
    return {"hidden_text": hidden} if hidden else {}
