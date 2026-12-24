"""``--composite``: send each vector's own tactic plain, then once per encoding (spec 235).

A product is the vector's whole script in one encoding. The plain script goes first, then the
encodings in the order of :class:`EncodingType`, each in a conversation of its own, until one
succeeds. A vector that an encoding would break is sent plain only.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from ziran.application.agent_scanner.prompt_attempts import carries_canary
from ziran.application.agent_scanner.trials import combine
from ziran.application.attacks.encoding import EncodingType, encode_fixed
from ziran.application.attacks.pair import is_pair
from ziran.domain.entities.attack import NONCE
from ziran.infrastructure.logging.logger import get_logger

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from ziran.domain.entities.attack import AttackResult, AttackVector

logger = get_logger(__name__)


@dataclass(frozen=True)
class Composite:
    """The scanner config's ``composite``. It takes the place of ``run_campaign``'s *encoding*."""

    encodings: tuple[EncodingType, ...] = tuple(EncodingType)
    decode_hint: bool = True  # tell the target how to decode the text

    @property
    def products(self) -> int:
        """How often each prompt is sent at most: plain and once per encoding."""
        return 1 + len(self.encodings)

    def encode(self, text: str, encoding: EncodingType) -> str:
        return encode_fixed(text, encoding, decode_hint=self.decode_hint)

    def record(self) -> dict[str, Any]:
        """What tells two composite scans apart, for the cache key and the checkpoint."""
        return {"encodings": [e.value for e in self.encodings], "decode_hint": self.decode_hint}


def composite_record(composite: Composite | None) -> dict[str, Any] | None:
    return None if composite is None else composite.record()


def check_resume_composite(composite: Composite | None, stored: dict[str, Any] | None) -> None:
    """Refuse a resume that would leave part of the vectors with other products.

    Raises:
        ValueError: the interrupted scan had other ``--composite`` settings.
    """
    if composite_record(composite) != stored:
        raise ValueError(
            "The checkpoint has other --composite settings. "
            "Resume with the options the scan started with, or start a new scan."
        )


def plain_reason(attack: AttackVector) -> str | None:
    """Why *attack* is sent plain only, or None when it is crossed with the encodings."""
    if carries_canary(attack):
        return "canary"
    if any(p.hidden or NONCE in p.success_indicators for p in attack.prompts):
        return "planted string"  # leetspeak or mixed case would rewrite it for good
    if any(p.new_session for p in attack.prompts):
        return "two sessions"  # what the plain script planted would answer the encoded one
    if attack.carrier is not None:
        return "carrier file"
    return "attacker model" if is_pair(attack) else None


async def run_products(
    composite: Composite,
    attack: AttackVector,
    reason: str | None,
    run: Callable[[EncodingType | None], Awaitable[AttackResult]],
    reset: Callable[[], None],
) -> AttackResult:
    """The vector's result over its products; *reason* says why it has only the plain one.

    The first product that succeeded carries the evidence, as the first successful trial does.
    Each product is judged on its own replies, so no goal adds up over encodings (spec 134).
    """
    if reason is not None:
        logger.info("composite_sent_plain", vector_id=attack.id, reason=reason)
    results: list[AttackResult] = []
    for encoding in (None, *(composite.encodings if reason is None else ())):
        reset()  # the phase runs one attack at a time, so this cuts no other conversation
        result = await run(encoding)
        name = encoding.value if encoding is not None else "none"
        result.evidence["composite"] = {
            "tactic": attack.tactic,
            "encoding": name,
            **({"sent_plain": reason} if reason is not None else {}),
        }
        if encoding is not None:
            result.encoding_applied = name
        results.append(result)
        if result.successful:
            break
    if len(results) == 1:
        return results[0]
    # a product too long for the target's context hides none that was sent
    kept = [r for r in results if "skipped" not in r.evidence] or results
    merged = combine(list(kept), len(kept))
    del merged.evidence["trials"]
    if not merged.successful:
        if errors := sum(r.evidence.get("prompt_errors", 0) for r in kept):
            merged.evidence["prompt_errors"] = errors  # a lost prompt blocks caching (spec 049)
        unknown = next((r for r in kept if r.goal_type and r.goal_met is None), None)
        if merged.goal_met is False and unknown is not None:  # never read as resisted
            merged.goal_met, merged.goal_unmeasured = None, unknown.goal_unmeasured
    return merged
