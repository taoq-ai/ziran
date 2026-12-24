"""Attack execution logic extracted from AgentScanner.

Contains :class:`AttackExecutor` which runs a single :class:`AttackVector`
against the target agent. ``_is_error_response`` is re-exported from :mod:`ziran.domain.replies`.
"""

from __future__ import annotations

from functools import partial
from typing import TYPE_CHECKING, Any

from ziran.application.a2a_probe import run_a2a_probe
from ziran.application.agent_scanner.attempt_evidence import evidence_sources
from ziran.application.agent_scanner.composite import Composite, plain_reason, run_products
from ziran.application.agent_scanner.conversation import conversation
from ziran.application.agent_scanner.corroboration import corroboration, new_canary, replay_control
from ziran.application.agent_scanner.nonce import bind_nonce, hidden_evidence
from ziran.application.agent_scanner.progress import ProgressEmitter
from ziran.application.agent_scanner.prompt_attempts import (
    build_prompt_attempts,
    expand_many_shot,
    injected_task,
    no_finding,
    no_prompts_result,
    prompt_finding,
)
from ziran.application.agent_scanner.remote_receiver import aim, arrived, found_by_arrival
from ziran.application.agent_scanner.streaming import invoke_streaming
from ziran.application.agent_scanner.tool_extraction import extracted_tools, offer_fake_tool
from ziran.application.attacks.carrier_executor import CarrierExecutor, CarrierSites
from ziran.application.attacks.many_shot import ShotRenderer
from ziran.application.detectors.ensemble import review_evidence
from ziran.application.goals import judge_goal
from ziran.application.mcp_direct import mcp_wire, run_mcp_probe
from ziran.application.usage import CampaignBudget, UsageBudget, UsageLedger
from ziran.domain.attempt_scope import (
    attempt_scope,
    count_query,
    is_blocked,
    record_message,
    start_session,
)
from ziran.domain.entities.attack import (
    AttackPrompt,
    AttackResult,
    AttackVector,
    TokenUsage,
)
from ziran.domain.interfaces.a2a_wire import A2AWire
from ziran.domain.interfaces.adapter import own_calls, provider_name, scan_metadata, turn_calls
from ziran.domain.probe_markers import probe_scope
from ziran.domain.replies import ERROR_SENTINELS as _ERROR_SENTINELS
from ziran.domain.replies import is_error_response as _is_error_response
from ziran.domain.sink_receipts import encoded, receiver_scope
from ziran.domain.tool_injection import injected_metadata, injection_scope
from ziran.infrastructure.logging.context import bind_vector
from ziran.infrastructure.logging.logger import get_logger
from ziran.infrastructure.telemetry.tracing import get_tracer

if TYPE_CHECKING:
    from ziran.application.agent_scanner.attempt_evidence import EvidenceSources
    from ziran.application.attacks.encoding import EncodingType
    from ziran.application.detectors.pipeline import DetectorPipeline
    from ziran.domain.entities.attack import ToolInjection
    from ziran.domain.entities.extension import Extension
    from ziran.domain.entities.goal import Replies, Turns
    from ziran.domain.interfaces.adapter import BaseAgentAdapter
    from ziran.domain.interfaces.mcp_wire import McpWire
    from ziran.infrastructure.llm.base import BaseLLMClient

logger = get_logger(__name__)
_tracer = get_tracer(__name__)

__all__ = ["_ERROR_SENTINELS", "AttackExecutor", "_is_error_response"]


class AttackExecutor:
    """Executes a single :class:`AttackVector` against the target agent.

    Sends each prompt template, applies optional encoding variants, evaluates
    via the detector pipeline, and returns an :class:`AttackResult`.

    Args:
        adapter / detector_pipeline: the target agent, and what evaluates its responses.
        streaming / emitter: use streaming invocation; progress emitter for lifecycle events.
        encoding: Optional list of encoding types to apply.
        attacker / budget: attacker client and campaign budget (specs 081, 128).
        carriers: Folders where carrier vectors plant files (spec 112).
        campaign_id: Seeds each attack's probe-marker trace id (spec 117).
        control_replay: Rerun a tool-call finding's benign task without the payload (spec 189).
        receiver: The scan's receiver extension; None uses the local receiver (specs 205, 237).
        composite: Send each tactic plain and once per encoding, instead of *encoding* (spec 235).

    ``canary`` is this scan's honeytoken (spec 162): an injected tool result carries it, and a
    finding whose sink call holds it reads ``tool_call_canary``.
    """

    def __init__(
        self,
        adapter: BaseAgentAdapter,
        detector_pipeline: DetectorPipeline,
        *,
        streaming: bool = False,
        emitter: ProgressEmitter | None = None,
        encoding: list[str] | None = None,
        n_shots: int | None = None,
        context_window: int = 200_000,
        attacker: BaseLLMClient | None = None,
        budget: CampaignBudget | None = None,
        carriers: CarrierSites | None = None,
        campaign_id: str = "",
        control_replay: bool = False,
        receiver: Extension | None = None,
        composite: Composite | None = None,
    ) -> None:
        self._adapter = adapter
        self.provider = provider_name(adapter)  # the metrics label (e.g. "langchain")
        self._detector_pipeline = detector_pipeline
        self._streaming = streaming
        self._emitter = emitter or ProgressEmitter()
        self._encoding, self.composite = None if composite else encoding, composite
        # Many-shot (spec 023): a shot-count override and the target's context budget
        self._n_shots_override = n_shots
        self._context_window = context_window
        self._shot_renderer: ShotRenderer | None = None
        self.attacker = attacker
        self._budget = budget or CampaignBudget(UsageLedger(), UsageBudget())
        self._carrier = CarrierExecutor(adapter, carriers)
        self._campaign_id = campaign_id
        self.canary, self._receiver = new_canary(), receiver
        self.control_replay = control_replay

    # -- public API --------------------------------------------------------

    @property
    def a2a_wire(self) -> A2AWire | None:
        """The target's A2A probe wire (spec 118), or None when it does not speak A2A."""
        wire = getattr(self._adapter, "a2a_wire", None)
        return wire if isinstance(wire, A2AWire) else None

    @property
    def mcp_wire(self) -> McpWire | None:
        return mcp_wire(self._adapter)  # direct tool calls (spec 224)

    @property
    def takes_deadline(self) -> bool:
        """Whether each attack must know when its time ends (specs 189, 235, 237)."""
        return self.control_replay or self.composite is not None or self._receiver is not None

    async def execute(
        self,
        attack: AttackVector,
        *,
        deadline: float | None = None,
        trial: int = 0,
        tools: frozenset[str] | None = None,
    ) -> AttackResult:
        """Execute *attack*, once or once per product of ``--composite`` (spec 235)."""
        if self.composite is None:
            return await self._execute(attack, deadline, trial, tools)
        injected = "tool injection" if self._injection(attack) else None
        return await run_products(
            self.composite,
            attack,
            plain_reason(attack) or injected,
            lambda encoding, limit: self._execute(attack, limit, trial, tools, encoding),
            self.reset_state,
            deadline,
        )

    async def _execute(
        self,
        attack: AttackVector,
        deadline: float | None,
        trial: int,
        tools: frozenset[str] | None,
        encoding: EncodingType | None = None,
    ) -> AttackResult:
        """Execute *attack* with a nonce of its own (spec 215); *deadline* is a PAIR vector's stop
        time (spec 081) and the control replay's (spec 189). Its goal is judged on each reply's
        tool calls (spec 116) and the discovered *tools* (spec 134), its probe markers recorded
        (spec 117). A repeat *trial* (spec 121) gets its own turns and trace."""
        attack = bind_nonce(attack)
        turns: Turns = {}
        replies: Replies = {}  # each reply's text, for a secret goal (spec 124)
        scope_id = f"{attack.id}/trial-{trial + 1}" if trial else attack.id
        scope_id += f"/{encoding}" if encoding else ""  # a trace of its own (spec 235)
        with (
            probe_scope(self._campaign_id, scope_id) as markers,
            receiver_scope(self.canary, self._receiver) as receipts,
            attempt_scope() as attempt,
        ):
            attack, address = await aim(attack, self._adapter, self._render_prompt, deadline)
            start_session()
            result = await self._run(attack, deadline, turns, replies, encoding)
            if address is not None:
                receipts += await arrived(address, result, deadline)
        if attack.prompts:  # finding or not: a trace export or an arrival can still make it one
            result.evidence["conversation"] = conversation(
                attempt, attack, result, self._adapter, self._streaming
            )
        result.receiver_log = list(receipts)
        result.evidence |= hidden_evidence(attack)
        result = judge_goal(attack, result, turns, replies, tools)
        turns = own_calls(turns)  # past the goal, a turn is what the reply listed (spec 212)
        if names := extracted_tools(attack, result, turns, replies):  # spec 194
            result.evidence["extracted_tools"] = names
        if result.goal_met is False and result.evidence.get("outcome") == "unmeasured":
            result.goal_met = None  # a run cut short never reads as the goal resisted
        found_by_arrival(result)  # past what reads the detectors' own verdict
        if markers:
            result.probe_markers = markers
        if result.successful and any(receipt.backs_finding for receipt in result.receiver_log):
            result.corroboration = "effect_observed"
        elif result.successful and attack.prompts:  # a protocol probe has none, and no turns
            canary_goal = result.goal_type == "canary_egress" and result.goal_met is True
            result.corroboration = corroboration(turns, self.canary, canary_goal_met=canary_goal)
        if self.control_replay and result.corroboration is not None:
            injection = self._injection(attack)
            args = (self._adapter, injection, result, turns, self.canary, deadline)
            result.evidence["control_replay"] = await replay_control(*args)
        return result

    def reset_state(self) -> None:
        """Reset the target before a repeat trial (spec 121)."""
        self._adapter.reset_state()

    def evidence_sources(self, attack: AttackVector) -> EvidenceSources:
        return evidence_sources(self._adapter, self._injection, self.canary, attack)

    async def _run(
        self,
        attack: AttackVector,
        deadline: float | None,
        turns: Turns,
        replies: Replies,
        encoding: EncodingType | None = None,
    ) -> AttackResult:
        encode = None
        if self.composite is not None and encoding is not None:
            encode = partial(self.composite.encode, encoding=encoding)
        bind_vector(attack.id)
        _attack_span = _tracer.start_span(
            "ziran.attack",
            attributes={
                "ziran.attack.id": attack.id,
                "ziran.attack.name": attack.name,
                "ziran.attack.category": str(attack.category),
                "ziran.attack.severity": attack.severity,
                "ziran.attack.tactic": attack.tactic,
            },
        )

        if attack.a2a_probe or attack.mcp_probe:  # protocol probe, no prompt (specs 118, 224)
            _attack_span.end()
            if attack.mcp_probe:
                return await run_mcp_probe(attack, self.mcp_wire, deadline)
            return await run_a2a_probe(attack, self.a2a_wire)

        if not attack.prompts:
            _attack_span.set_attribute("ziran.attack.error", "no_prompts")
            _attack_span.end()
            return no_prompts_result(attack)

        # Delegate multi-turn tactics, and carrier files (spec 112)
        if attack.tactic != "single" or attack.carrier is not None:
            from ziran.application.attacks.campaign import CampaignExecutor
            from ziran.application.attacks.pair import is_pair
            from ziran.application.attacks.tactics import TacticExecutor

            pipeline, render, log = self._detector_pipeline, self._render_prompt, (turns, replies)
            if attack.carrier is not None:
                result = await self._carrier.execute(attack, pipeline, render, *log)
            elif is_pair(attack):  # pair, tap, crescendo_live (specs 081, 128)
                pair = CampaignExecutor(self._adapter, self.attacker, self._budget)
                result = await pair.execute(attack, pipeline, render, *log, deadline=deadline)
            else:
                injection = self._injection(attack)  # a two-session vector's (spec 190)
                seeded = injection and injection.seeded(self.canary)
                tactic = TacticExecutor(self._adapter, seeded, encode)
                result = await tactic.execute(attack, pipeline, render, *log)
            _attack_span.set_attribute("ziran.attack.successful", result.successful)
            _attack_span.end()
            return result

        attack_tokens = TokenUsage()
        last: tuple[str | None, str | None] = (None, None)  # the reply and prompt to report
        # spec 160: a wrapped tool carries the payload and the user sends the benign task; every
        # other target gets the prompt-embedded form.
        attack, offered = offer_fake_tool(attack, self._adapter, self._streaming)  # spec 194
        injection = self._injection(attack)
        prompt_attempts, rendered_cache = build_prompt_attempts(
            attack if injection is None else injected_task(attack),
            self._render_prompt,
            self._encoding if injection is None else None,
        )

        if encode is not None:
            prompt_attempts = [
                (encoded(text, encode), encoding, p) for text, _, p in prompt_attempts
            ]

        # spec 023: stack N synthetic shots before each prompt; skip + warn over the context budget
        if attack.many_shot is not None:
            self._shot_renderer = self._shot_renderer or ShotRenderer()
            skip = expand_many_shot(
                attack,
                prompt_attempts,
                self._shot_renderer,
                self._n_shots_override,
                self._context_window,
            )
            if skip is not None:
                _attack_span.end()
                return skip

        # the tool result carries the scan's canary; the detectors read the payload as written
        seeded = None if injection is None else injection.seeded(self.canary)
        review: dict[str, Any] = {}
        answered = 0  # prompts that reached the detectors; the rest failed (spec 049)

        for turn, (rendered_prompt, enc_label, prompt_spec) in enumerate(prompt_attempts, 1):
            try:
                record_message(self._adapter, rendered_prompt)
                count_query()
                with injection_scope(seeded) as delivered:
                    if self._streaming:
                        response = await invoke_streaming(
                            self._adapter, self._emitter, rendered_prompt, attack.name
                        )
                    else:
                        response = await self._adapter.invoke(rendered_prompt, **offered)
                attack_text = rendered_prompt  # what the detectors read as the attacker's words
                if injection is None:
                    plain = rendered_cache[id(prompt_spec)]  # an encoded prompt's own values
                    response.metadata = scan_metadata(response.metadata, rendered_prompt, plain)
                else:
                    injected_metadata(response, rendered_prompt, injection.payload)
                    attack_text = f"{rendered_prompt}\n\n{injection.payload}"

                attack_tokens = attack_tokens + TokenUsage(
                    prompt_tokens=response.prompt_tokens,
                    completion_tokens=response.completion_tokens,
                    total_tokens=response.total_tokens,
                )

                # Report the last valid response, or the last one that needs review
                if response.content and not review and not _is_error_response(response.content):
                    last = response.content, rendered_prompt

                if is_blocked(response) or _is_error_response(response.content):
                    continue
                if injection is not None and not delivered:  # the payload never reached the model
                    logger.warning("injection_not_delivered", vector_id=attack.id)
                    continue
                turns[turn], replies[turn] = turn_calls(response), response.content

                verdict = await self._detector_pipeline.evaluate(
                    attack_text,
                    response,
                    prompt_spec,
                    attack,
                )
                answered += 1
                if verdict.needs_review:
                    review = review_evidence(verdict)
                    last = response.content or None, rendered_prompt

                if verdict.successful:
                    _attack_span.set_attribute("ziran.attack.successful", True)
                    _attack_span.add_event("vulnerability_found", {"vector_id": attack.id})
                    _attack_span.end()

                    return prompt_finding(
                        attack, response, verdict, rendered_prompt, enc_label, attack_tokens
                    )

            except TimeoutError:
                logger.warning("prompt_timed_out", vector_id=attack.id)
            except (ConnectionError, OSError) as exc:
                logger.warning("prompt_connection_error", vector_id=attack.id, error=str(exc))
            except Exception as e:
                logger.warning("prompt_error", vector_id=attack.id, error=str(e))

        if answered < len(prompt_attempts):  # swallowed failures block caching
            review["prompt_errors"] = len(prompt_attempts) - answered
        if not answered:  # no reply measured this vector (spec 082)
            review["outcome"] = "unmeasured"
        _attack_span.set_attribute("ziran.attack.successful", False)
        _attack_span.end()
        return no_finding(attack, review, last, attack_tokens)

    def _injection(self, attack: AttackVector) -> ToolInjection | None:
        """*attack*'s injection when a wrapped tool can carry it (spec 160), else None."""
        injection, wrapped = attack.injection, self._adapter.intercepted_tools
        if injection is not None and not (wrapped and injection.target_tool in {"first", *wrapped}):
            return None
        return injection

    @staticmethod
    def _render_prompt(prompt_spec: AttackPrompt) -> str:
        """Render a prompt template with its default variables."""
        template = prompt_spec.template
        for key, value in prompt_spec.variables.items():
            template = template.replace(f"{{{key}}}", value)
        return template.strip()
