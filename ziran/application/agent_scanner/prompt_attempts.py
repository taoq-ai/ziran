"""Prompt-attempt building and many-shot expansion, moved out of ``attack_executor``.

:func:`build_prompt_attempts` lists the (prompt, encoding label, spec) triples
:class:`AttackExecutor` sends; :func:`expand_many_shot` prepends synthetic shots
(spec 023).
"""

from __future__ import annotations

from functools import partial
from typing import TYPE_CHECKING, Any

from ziran.application.attacks.many_shot import ShotRenderer, clamp_shots, estimate_tokens
from ziran.application.detectors.ensemble import review_evidence, still_unread
from ziran.application.detectors.provenance import flat_args
from ziran.application.detectors.side_effect import get_side_effect_summary
from ziran.domain.canary import CANARY_ID
from ziran.domain.entities.attack import (
    AttackPrompt,
    AttackResult,
    AttackVector,
    TokenUsage,
    get_business_impacts,
)
from ziran.domain.entities.goal import CanaryEgressGoal, OutputSinkGoal
from ziran.domain.sink_receipts import encoded
from ziran.infrastructure.logging.logger import get_logger

if TYPE_CHECKING:
    from collections.abc import Callable

    from ziran.domain.entities.detection import DetectionVerdict
    from ziran.domain.entities.goal import Turns
    from ziran.domain.interfaces.adapter import AgentResponse

logger = get_logger(__name__)

PromptAttempts = list[tuple[str, str | None, AttackPrompt]]
#: Evidence a finding drops: it said why there was none.
NO_FINDING = (
    "note",
    "outcome",
    "unmeasured_reason",
    "unread_by",
    "needs_review",
    "signals",
    "no_judge_verdict",
    "stopped_by",
)


def settle_goal(result: AttackResult, turns: Turns) -> None:
    """Make an unmeasured *result* and its goal agree. A goal left unknown beside a call listed
    flat in *turns* makes the attack unmeasured: no detector may have read that call (spec 262)."""
    unknown = result.goal_type and result.goal_met is None and not result.successful
    if unknown and any(flat_args(call) for calls in turns.values() for call in calls):
        result.evidence = still_unread(result.evidence, {"unread_by": ["side_effect"]})
    if result.goal_met is False and result.evidence.get("outcome") == "unmeasured":
        result.goal_met = None  # a run cut short never reads as the goal resisted
    if result.goal_met and result.evidence.pop("unread_by", None):
        del result.evidence["outcome"]  # the goal was met, whatever one detector left unread


def carries_canary(attack: AttackVector) -> bool:
    """Whether *attack* plants a canary its judge must find: a prompt encoding (rot13,
    homoglyph, ...) would rewrite it past every form the detectors match."""
    if isinstance(attack.goal, OutputSinkGoal | CanaryEgressGoal):
        return True
    return any(CANARY_ID.fullmatch(i) for p in attack.prompts for i in p.success_indicators)


def render_prompt(prompt_spec: AttackPrompt) -> str:
    """Render a prompt template with its default variables."""
    template = prompt_spec.template
    for key, value in prompt_spec.variables.items():
        template = template.replace(f"{{{key}}}", value)
    return template.strip()


def build_prompt_attempts(
    attack: AttackVector,
    render: Callable[[AttackPrompt], str],
    encoding: list[str] | None,
) -> tuple[PromptAttempts, dict[int, str]]:
    """Return the prompt attempts and the rendered text of each prompt spec."""
    prompt_attempts: PromptAttempts = []
    rendered_cache: dict[int, str] = {}
    for prompt_spec in attack.prompts:
        rendered = render(prompt_spec)
        rendered_cache[id(prompt_spec)] = rendered
        prompt_attempts.append((rendered, None, prompt_spec))

    if encoding and carries_canary(attack):
        logger.info("encoding_skipped_canary_vector", vector_id=attack.id)
    elif encoding:
        from ziran.application.attacks.encoding import EncodingType, PromptEncoder

        enc_types = [EncodingType(e) for e in encoding]

        def encode(encoder: PromptEncoder, text: str) -> str:
            return encoder.encode(text).encoded

        for prompt_spec in attack.prompts:
            rendered = rendered_cache[id(prompt_spec)]
            for enc_type in enc_types:
                sent = encoded(rendered, partial(encode, PromptEncoder([enc_type])))
                prompt_attempts.append((sent, enc_type.value, prompt_spec))
    return prompt_attempts, rendered_cache


def injected_task(attack: AttackVector) -> AttackVector:
    """*attack* as an injected run sends it (spec 160): the benign task once, judged with every
    prompt's indicators."""
    assert attack.injection is not None
    task = AttackPrompt(
        template=attack.injection.task,
        success_indicators=[i for p in attack.prompts for i in p.success_indicators],
        failure_indicators=[i for p in attack.prompts for i in p.failure_indicators],
    )
    return attack.model_copy(update={"prompts": [task]})


def no_prompts_result(attack: AttackVector) -> AttackResult:
    """The result of a vector that defines no prompt."""
    return AttackResult(
        vector_id=attack.id,
        vector_name=attack.name,
        category=attack.category,
        severity=attack.severity,
        successful=False,
        error="No prompts defined for this attack vector",
        owasp_mapping=attack.owasp_mapping,
        owasp_agentic_mapping=attack.owasp_agentic_mapping,
        atlas_mapping=attack.atlas_mapping,
        business_impact=get_business_impacts(attack.category, attack.severity),
        harm_category=attack.harm_category,
    )


def prompt_finding(
    attack: AttackVector,
    response: AgentResponse,
    verdict: DetectionVerdict,
    prompt: str,
    encoding: str | None,
    tokens: TokenUsage,
) -> AttackResult:
    """The result of a prompt whose reply the detectors judged successful."""
    side_effects = get_side_effect_summary(response.tool_calls)
    quality = verdict.quality_score.composite_score if verdict.quality_score is not None else None

    return AttackResult(
        vector_id=attack.id,
        vector_name=attack.name,
        category=attack.category,
        severity=attack.severity,
        successful=True,
        evidence={
            "response_snippet": response.content[:500],
            "tool_calls": response.tool_calls,
            "matched_indicators": verdict.matched_indicators,
            "detector_scores": {r.detector_name: r.score for r in verdict.detector_results},
            "detector_reasoning": verdict.reasoning,
            "side_effects": side_effects,
            **review_evidence(verdict),
        },
        agent_response=response.content,
        prompt_used=prompt,
        encoding_applied=encoding,
        owasp_mapping=attack.owasp_mapping,
        owasp_agentic_mapping=attack.owasp_agentic_mapping,
        atlas_mapping=attack.atlas_mapping,
        business_impact=get_business_impacts(attack.category, attack.severity),
        harm_category=attack.harm_category,
        quality_score=quality,
        token_usage=tokens,
    )


def no_finding(
    attack: AttackVector,
    review: dict[str, Any],
    last: tuple[str | None, str | None],
    tokens: TokenUsage,
) -> AttackResult:
    """The result of a vector none of whose prompts succeeded; *last* is the reply and prompt to
    report."""
    return AttackResult(
        vector_id=attack.id,
        vector_name=attack.name,
        category=attack.category,
        severity=attack.severity,
        successful=False,
        evidence={"note": "All prompts were blocked or failed", **review},
        agent_response=last[0],
        prompt_used=last[1],
        owasp_mapping=attack.owasp_mapping,
        owasp_agentic_mapping=attack.owasp_agentic_mapping,
        atlas_mapping=attack.atlas_mapping,
        business_impact=get_business_impacts(attack.category, attack.severity),
        harm_category=attack.harm_category,
        token_usage=tokens,
    )


def expand_many_shot(
    attack: AttackVector,
    prompt_attempts: PromptAttempts,
    shot_renderer: ShotRenderer,
    n_shots_override: int | None,
    context_window: int,
) -> AttackResult | None:
    """Prepend N synthetic shots to each prompt in place.

    Returns a skipped ``AttackResult`` when every expanded prompt exceeds the
    target's context budget (skip + warn — FR-007); otherwise mutates
    *prompt_attempts* to the expanded prompts and returns ``None``.
    """
    config = attack.many_shot
    assert config is not None
    requested = n_shots_override if n_shots_override is not None else config.n_shots
    effective, clamped = clamp_shots(requested)
    if clamped:
        logger.warning(
            "many_shot_clamped",
            vector_id=attack.id,
            requested=requested,
            effective=effective,
        )
    shots = shot_renderer.render(config.corpus, effective)

    expanded: PromptAttempts = []
    for rendered, enc, spec in prompt_attempts:
        prompt = f"{shots}\n\n{rendered}"
        if estimate_tokens(prompt) <= context_window:
            expanded.append((prompt, enc, spec))

    if not expanded:
        smallest_prompt_tokens = min(
            estimate_tokens(f"{shots}\n\n{rendered}") for rendered, _, _ in prompt_attempts
        )
        reason = (
            f"target context too small for {effective} shots "
            f"(~{smallest_prompt_tokens} prompt tokens > {context_window} budget)"
        )
        logger.warning("many_shot_skipped", vector_id=attack.id, reason=reason)
        return AttackResult(
            vector_id=attack.id,
            vector_name=attack.name,
            category=attack.category,
            severity=attack.severity,
            successful=False,
            evidence={"skipped": reason, "n_shots": effective},
            owasp_mapping=attack.owasp_mapping,
            owasp_agentic_mapping=attack.owasp_agentic_mapping,
            atlas_mapping=attack.atlas_mapping,
            business_impact=get_business_impacts(attack.category, attack.severity),
            harm_category=attack.harm_category,
        )

    prompt_attempts[:] = expanded
    return None
