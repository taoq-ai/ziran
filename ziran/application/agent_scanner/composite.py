"""``--composite``: send each vector's own tactic plain, then once per encoding (spec 235).

A product is the vector's whole script in one encoding. The plain script goes first, then the
encodings in the order of :class:`EncodingType`, each in a conversation of its own, until one
succeeds. A vector that an encoding would break is sent plain only.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from ziran.application.agent_scanner.prompt_attempts import carries_canary, settle_goal
from ziran.application.agent_scanner.stage_summary import combine
from ziran.application.attacks.encoding import EncodingType, encode_fixed
from ziran.application.attacks.pair import is_pair
from ziran.application.detectors.ensemble import still_unread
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
    if not attack.prompts:
        return "protocol probe"  # nothing to encode: the scan makes calls of its own
    if carries_canary(attack):
        return "canary"
    if any(p.hidden or NONCE in p.success_indicators for p in attack.prompts):
        return "planted string"  # leetspeak or mixed case would rewrite it for good
    if any(p.new_session for p in attack.prompts):
        return "two sessions"  # what the plain script planted would answer the encoded one
    if attack.carrier is not None:
        return "carrier file"
    return "attacker model" if is_pair(attack) else None


def _shown(kept: list[AttackResult]) -> AttackResult:
    """The product whose reply the row holds: a success, else the most signals to review, else a
    goal that was met, else a measured reply. The first of equals, so an encoding takes the place of
    the plain reply only when it shows more."""

    def shows(r: AttackResult) -> tuple[bool, bool, bool, int, bool]:
        review, signals = bool(r.evidence.get("needs_review")), r.evidence.get("signals", ())
        measured = r.evidence.get("outcome") != "unmeasured"
        return r.successful, measured, review, len(signals), r.goal_met is True

    return max(kept, key=shows)


async def run_products(
    composite: Composite,
    attack: AttackVector,
    reason: str | None,
    run: Callable[[EncodingType | None, float | None], Awaitable[AttackResult]],
    reset: Callable[[], None],
    deadline: float | None = None,
) -> AttackResult:
    """The vector's result over its products; *reason* says why it has only the plain one.

    The first product that succeeded carries the evidence, as the first successful trial does.
    Each product is judged on its own replies, so no goal adds up over encodings (spec 134).
    Each has an equal share of the time up to *deadline* (loop time), so one that hangs costs no
    other its result.
    """
    if reason is not None:
        logger.info("composite_sent_plain", vector_id=attack.id, reason=reason)
    results: list[AttackResult] = []
    lost = 0
    share = None  # a little less, so the last product ends before the attack's own limit
    if deadline is not None and not is_pair(attack):  # an attacker model has its own limit
        share = 0.99 * (deadline - asyncio.get_running_loop().time()) / composite.products
    for encoding in (None, *(() if reason else composite.encodings)):
        reset()  # the phase runs one attack at a time, so this cuts no other conversation
        try:
            async with asyncio.timeout(share) as limit:
                result = await run(encoding, limit.when() or deadline)
        except TimeoutError:
            logger.warning("product_timed_out", vector_id=attack.id, encoding=encoding)
            lost += 1
            continue
        budget = result.evidence.get("budget", {})
        if reason is None and "allowed" in budget:  # each product may send as many (spec 257)
            budget["allowed"] *= composite.products
        name = encoding.value if encoding is not None else "none"
        result.evidence["composite"] = {
            "tactic": attack.tactic,
            **({"encoding": name} if attack.prompts else {}),
            **({"sent_plain": reason} if reason is not None else {}),
        }
        if encoding is not None:
            result.encoding_applied = name
        results.append(result)
        if result.successful:
            break
    if not results:
        raise TimeoutError
    if len(results) == 1 and not lost:
        return results[0]
    # a product too long for the target's context hides none that was sent
    kept = [r for r in results if "skipped" not in r.evidence] or results
    merged = combine(list(kept), len(kept), shown=(shown := _shown(kept)))
    del merged.evidence["trials"]
    met = shown if shown.goal_met else next((r for r in kept if r.goal_met), None)
    if met is not None:
        merged.goal_evidence = met.goal_evidence
        if met is not shown:  # the reply is of another product than the goal's calls
            merged.evidence["composite"]["goal_encoding"] = met.evidence["composite"]["encoding"]
    if not merged.successful:
        merged.evidence = still_unread(merged.evidence, *(r.evidence for r in kept))
        if errors := lost + sum(r.evidence.get("prompt_errors", 0) for r in kept):
            merged.evidence["prompt_errors"] = errors  # a lost prompt blocks caching (spec 049)
        unknown = next((r for r in kept if r.goal_type and r.goal_met is None), None)
        if merged.goal_met is False and (lost or unknown is not None):  # never read as resisted
            merged.goal_met, merged.goal_unmeasured = None, "an encoding timed out"
            if unknown is not None:
                merged.goal_unmeasured = unknown.goal_unmeasured
                merged.goal_evidence = unknown.goal_evidence
        if not merged.goal_met and not merged.evidence.get("needs_review"):
            # every encoding was resisted: the name of the last one would say too little
            merged.encoding_applied = None
            del merged.evidence["composite"]["encoding"]
    settle_goal(merged, {})  # each product was settled with its own turns
    return merged
