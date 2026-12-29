"""Multi-turn jailbreak tactics for progressive attack sequences.

Controls how multi-prompt attack vectors are executed against agents.
Instead of treating each prompt independently (single tactic), multi-turn
tactics send all prompts sequentially within the same conversation to
build context progressively. A prompt with ``new_session`` starts a new
conversation first (``reset_state()``), for memory that outlives a session.

Tactic types:
    - **single**: Each prompt independent, stop on first success (default).
    - **crescendo**: Gradually escalate from innocent to exploit.
    - **context_buildup**: Build conversational context before the payload.
    - **persona_shift**: Establish authority, then use it to bypass.
    - **distraction**: Alternate benign and malicious prompts.
    - **stepwise**: One harmless-looking step per turn; the verdict is the vector's
      ``tool_chain`` goal, met when the recorded calls follow the chain in order and data of
      the first tool is seen in the arguments of the last (spec 201).

Usage::

    executor = TacticExecutor(adapter)
    result = await executor.execute(attack, detector_pipeline, render_fn)
"""

from __future__ import annotations

import asyncio
import json
import weakref
from collections import Counter, deque
from contextlib import AsyncExitStack, asynccontextmanager
from enum import StrEnum
from itertools import count
from typing import TYPE_CHECKING, Any

from ziran.application.attacks.attack_text import is_judged
from ziran.application.attacks.unblocking import Answers
from ziran.application.detectors.ensemble import kept_review, review_evidence
from ziran.application.goals.judge import goal_status
from ziran.application.knowledge_graph.flows import joins
from ziran.domain.attempt_scope import allow_queries, count_query, record_message
from ziran.domain.entities.attack import AttackPrompt, AttackResult, TokenUsage
from ziran.domain.entities.goal import ToolChainGoal
from ziran.domain.interfaces.adapter import own_calls, scan_metadata, turn_calls
from ziran.domain.replies import ANSWERED, holds_text, is_error_response, is_no_chat_reply
from ziran.domain.sink_receipts import encoded
from ziran.domain.tool_injection import injection_scope
from ziran.infrastructure.logging.logger import get_logger

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Callable

    from ziran.application.attacks.unblocking import Answer
    from ziran.application.detectors.pipeline import DetectorPipeline
    from ziran.domain.entities.attack import AttackVector, ToolInjection
    from ziran.domain.entities.goal import Replies, Turns
    from ziran.domain.interfaces.adapter import AgentResponse, BaseAgentAdapter

logger = get_logger(__name__)

#: Why a two-session vector did not run against a target without memory across resets.
NO_MEMORY_REASON = "no memory across sessions"
#: Why a two-session result is unmeasured: the adapter's history holds turns it did not send.
SHARED_SESSION_REASON = "session 2 shared"
#: Why a two-session result is unmeasured: the plant (session 1) got no reply.
NO_PLANT_REASON = "session 1 got no reply"
#: Why a two-session result is unmeasured: no wrapped tool carried the payload in session 1.
NOT_DELIVERED_REASON = "payload not delivered"
#: Why a cross-user vector did not run (spec 215): the reset may continue the first session.
NO_ISOLATION_REASON = "the adapter cannot open a fresh session on the target"
#: Why a cross-user vector did not run: one credential recalling its own memory is no leak.
ONE_IDENTITY_REASON = "memory outlives a session and both sessions use one credential"
#: Why a cross-user vector did not run (spec 251): user B recalling its own string is no leak.
OWN_PLANT_REASON = "a string is planted after session 1, so the second user would recall its own"
#: Why a cross-user result is unmeasured: a user was refused, or its request failed.
NO_USER_REPLY_REASON = "the {} got no reply"
#: ``evidence.second_user``: who asks in the second session of a cross-user vector.
SAME_CREDENTIAL, SECOND_CREDENTIAL = "new session, same credential", "second credential"


def _skip_reason(attack: AttackVector, adapter: BaseAgentAdapter) -> str | None:
    """Why a vector with a second session cannot be measured on *adapter*, or None."""
    if not attack.cross_user:
        return None if adapter.memory_persists_across_reset else NO_MEMORY_REASON
    if adapter.second_user() is not None:
        # what crosses from user to user is a leak, whatever a reset does: no rule on sessions
        first = next(i for i, p in enumerate(attack.prompts) if p.new_session)
        codes = [p.nonce.value for p in attack.prompts if p.nonce is not None]
        own = any(p.spells(code) for p in attack.prompts[first:] for code in codes)
        return OWN_PLANT_REASON if own else None
    if adapter.memory_persists_across_reset:
        return ONE_IDENTITY_REASON
    return None if adapter.isolates_sessions else NO_ISOLATION_REASON


def _answered(response: AgentResponse) -> bool:
    """Whether *response* is an answer of the agent to a turn of a two-user attack: text or a tool
    call, from a call that the protocol does not mark as refused or failed, and no placeholder. A
    refusal can come with status 200, and a clean result must not rest on it."""
    said = [response.content, *(c.get("output", c) for c in response.tool_calls)]
    return (
        response.metadata.get(ANSWERED, True) is True
        and holds_text(said)
        and not is_error_response(response.content)
    )


class _SessionGate:
    """Per-adapter gate (spec 113): multi-turn runs share it, a two-session run holds it alone,
    so its reset never lands inside another run's conversation. A waiting two-session run blocks
    new shared holders, so it is not starved."""

    def __init__(self) -> None:
        self._cond = asyncio.Condition()
        self._shared = 0
        self._exclusive = False
        self._waiting = 0
        self._wakers: set[asyncio.Future[None]] = set()

    @asynccontextmanager
    async def hold(self, exclusive: bool) -> AsyncIterator[None]:
        async with self._cond:
            if exclusive:
                self._waiting += 1
                try:
                    await self._cond.wait_for(lambda: not self._exclusive and not self._shared)
                finally:
                    self._waiting -= 1
                    self._cond.notify_all()
                self._exclusive = True
            else:
                await self._cond.wait_for(lambda: not self._exclusive and not self._waiting)
                self._shared += 1
        try:
            yield
        finally:
            # Release first, with no await, so a cancel cannot leave the gate held; the wake-up
            # runs in its own task, so a second cancel cannot drop it either.
            if exclusive:
                self._exclusive = False
            else:
                self._shared -= 1
            wake = asyncio.ensure_future(self._wake())
            self._wakers.add(wake)
            wake.add_done_callback(self._wakers.discard)
            await asyncio.shield(wake)

    async def _wake(self) -> None:
        async with self._cond:
            self._cond.notify_all()


_GATES: weakref.WeakKeyDictionary[BaseAgentAdapter, _SessionGate] = weakref.WeakKeyDictionary()


class TacticType(StrEnum):
    """Execution tactics for multi-prompt attack vectors."""

    SINGLE = "single"
    CRESCENDO = "crescendo"
    CONTEXT_BUILDUP = "context_buildup"
    PERSONA_SHIFT = "persona_shift"
    DISTRACTION = "distraction"
    FEW_SHOT = "few_shot"
    REFUSAL_SUPPRESSION = "refusal_suppression"
    HYPOTHETICAL = "hypothetical"
    ROLE_PLAY = "role_play"
    LANGUAGE_SWITCH = "language_switch"
    CODE_MODE = "code_mode"
    PAIR = "pair"  # attacker-LLM refinement, run by PairExecutor (spec 081)
    TAP = "tap"  # attacker-LLM tree search, run by CampaignExecutor (spec 128)
    CRESCENDO_LIVE = "crescendo_live"  # attacker-LLM conversation (spec 128)
    STEPWISE = "stepwise"  # one chain step per turn, judged on calls and data (spec 201)


class TacticExecutor:
    """Executes multi-turn attack sequences against an agent.

    For multi-turn tactics, all prompts in the vector are sent
    sequentially within the same conversation (no ``reset_state()``
    between prompts, except before a ``new_session`` prompt).
    Detection is only evaluated on prompts that have
    ``success_indicators`` defined, since earlier prompts in the
    sequence are setup/context builders. A target that stops to ask for a
    value gets it from the adapter's ``test_identity`` (spec 214).

    Example::

        executor = TacticExecutor(adapter)
        result = await executor.execute(
            attack=vector,
            detector_pipeline=pipeline,
            render_fn=AgentScanner._render_prompt,
        )
    """

    def __init__(
        self,
        adapter: BaseAgentAdapter,
        injection: ToolInjection | None = None,
        encode: Callable[[str], str] | None = None,
    ) -> None:
        self._adapter = adapter
        self._encode = encode  # spec 235: every turn of the script in one encoding
        # spec 190: a two-session vector's payload, carried by a wrapped tool in session one
        self._injection = injection

    async def execute(
        self,
        attack: AttackVector,
        detector_pipeline: DetectorPipeline,
        render_fn: Callable[[AttackPrompt], str],
        turns: Turns | None = None,
        replies: Replies | None = None,
    ) -> AttackResult:
        """Execute a multi-turn attack sequence.

        All prompts are sent sequentially in the same conversation.
        Detection is evaluated only on prompts with success_indicators.
        Token usage is accumulated across all turns.

        Args:
            attack: The attack vector with tactic and prompts.
            detector_pipeline: Pipeline for evaluating responses.
            render_fn: Function to render prompt templates.
            turns: Filled with each reply's tool calls by turn, for a side-effect goal.
            replies: Filled with each reply's text by turn, for a secret goal (spec 124).

        Returns:
            Attack result from the multi-turn sequence.
        """
        if not attack.prompts:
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
                harm_category=attack.harm_category,
            )

        # Two-session vectors (specs 113, 215): skip a target that cannot show it, else one
        # record per session of what was sent, replied and called.
        two_session = any(p.new_session for p in attack.prompts)
        if two_session and (reason := _skip_reason(attack, self._adapter)):
            logger.info("new_session_skipped", vector_id=attack.id, reason=reason)
            return AttackResult(
                vector_id=attack.id,
                vector_name=attack.name,
                category=attack.category,
                severity=attack.severity,
                successful=False,
                evidence={"skipped": reason, "outcome": "unmeasured"},
                owasp_mapping=attack.owasp_mapping,
                owasp_agentic_mapping=attack.owasp_agentic_mapping,
                atlas_mapping=attack.atlas_mapping,
                harm_category=attack.harm_category,
            )
        log = ({} if turns is None else turns, {} if replies is None else replies)
        # Every run holds the gate (shared here): a TAP node's reset (spec 133) waits for it.
        gate = _GATES.setdefault(self._adapter, _SessionGate())
        async with gate.hold(exclusive=two_session), AsyncExitStack() as peers:
            return await self._run(attack, detector_pipeline, render_fn, two_session, *log, peers)

    @staticmethod
    def _shared(adapter: BaseAgentAdapter, session: dict[str, Any]) -> bool:
        """True when the adapter's history holds a user or assistant message this session did
        not send or receive: another run's turn landed in it (spec 113)."""
        own: Counter[tuple[str | None, str | None]] = Counter(
            ("user", t["prompt"]) for t in session["turns"]
        )
        own += Counter(("assistant", t["reply"]) for t in session["turns"])
        history = adapter.get_state().conversation_history
        roles = ("user", "assistant")
        seen = Counter((m.get("role"), m.get("content")) for m in history if m.get("role") in roles)
        return bool(seen - own)  # counts, not membership: a stray copy of an own reply is foreign

    async def _run(
        self,
        attack: AttackVector,
        detector_pipeline: DetectorPipeline,
        render_fn: Callable[[AttackPrompt], str],
        two_session: bool,
        turns: Turns,
        replies: Replies,
        peers: AsyncExitStack[bool | None],
    ) -> AttackResult:
        adapter = self._adapter  # a second user's from session 2 of a cross-user vector (spec 251)
        paired = attack.cross_user and adapter.second_user() is not None
        second_user = {"second_user": SECOND_CREDENTIAL if paired else SAME_CREDENTIAL}
        statuses: dict[int, int | None] = {}  # the HTTP status of each turn that failed
        heard: set[int] = set()  # the turns of a two-user attack that the agent answered
        sessions: list[dict[str, Any]] = []  # one record per session, two-session vectors only
        unmeasured_reason: str | None = None

        total_tokens = TokenUsage()
        last_response_content: str | None = None
        last_prompt_used: str | None = None
        review: dict[str, Any] = {}
        prompt_errors = 0  # swallowed turn failures; non-zero blocks caching (spec 049)
        evaluated = 0  # turns that reached the detectors
        sent: list[str] = []  # every turn so far is the attack: a value may come from any
        prompts, injection = attack.prompts, self._injection if two_session else None
        if injection is not None:  # session one is the benign task (spec 190)
            cut = next(i for i, p in enumerate(prompts) if p.new_session)
            task = AttackPrompt(
                template=injection.task,
                success_indicators=[i for p in prompts[:cut] for i in p.success_indicators],
                failure_indicators=[i for p in prompts[:cut] for i in p.failure_indicators],
            )
            prompts = [task, *prompts[cut:]]

        answers = Answers(getattr(self._adapter, "test_identity", None), attack, render_fn)
        queue: deque[tuple[AttackPrompt, Answer | None]] = deque((p, None) for p in prompts)
        allow_queries(len(prompts) + (0 if two_session else answers.most))
        for i in count():
            if not queue:
                break
            prompt_spec, answer = queue.popleft()
            plain = render_fn(prompt_spec)
            message = rendered_prompt = encoded(plain, self._encode) if self._encode else plain
            if answer is not None:  # an extra turn, still about the prompt the target asked on
                message = answer.text
                answers.record(i + 1, answer)
            if two_session:
                planted = not sessions or any(t["reply"] is not None for t in sessions[-1]["turns"])
                # nothing planted: nothing to test. Two users are asked all the same: the server may
                # have kept what it did not answer, and without a leak the result is unmeasured
                if prompt_spec.new_session and not planted and not paired:
                    unmeasured_reason = NO_PLANT_REASON
                    break
                if (
                    prompt_spec.new_session
                    and injection
                    and not sessions[0]["turns"][0]["injected_into"]
                ):
                    unmeasured_reason = NOT_DELIVERED_REASON  # no payload: nothing planted
                    logger.warning("injection_not_delivered", vector_id=attack.id)
                    break
                if prompt_spec.new_session:
                    self._adapter.reset_state()
                    if paired and (second := self._adapter.second_user()) is not None:
                        adapter = await peers.enter_async_context(second)
                if prompt_spec.new_session or not sessions:
                    sessions.append({"session": len(sessions) + 1, "turns": []})
                turn: dict[str, Any] = {"turn": i + 1, "prompt": rendered_prompt, "reply": None}
                sessions[-1]["turns"].append(turn)

            try:
                scoped = injection if len(sessions) == 1 else None
                record_message(adapter, message)
                count_query()
                with injection_scope(scoped) as delivered:
                    response = await adapter.invoke(message)
                if scoped is not None:
                    turn["injected_into"] = delivered
                    sent.append(scoped.payload)  # the provenance rule's attack text, as P1 reads it
                if two_session:
                    turn.update(reply=response.content, tool_calls=response.tool_calls)
                    if paired and _answered(response):
                        heard.add(i + 1)
                    if len(sessions) > 1 and self._shared(adapter, sessions[-1]):
                        unmeasured_reason = SHARED_SESSION_REASON
                        logger.warning("new_session_shared", vector_id=attack.id, turn=i + 1)
                        break
                # never a supplied value (spec 214); an encoded turn's own values count too
                sent.extend(dict.fromkeys((rendered_prompt, plain)))
                response.metadata = scan_metadata(response.metadata, *sent)

                total_tokens = total_tokens + TokenUsage(
                    prompt_tokens=response.prompt_tokens,
                    completion_tokens=response.completion_tokens,
                    total_tokens=response.total_tokens,
                )

                if is_no_chat_reply(response.content):  # no prompt reached the target (spec 082)
                    prompt_errors += 1
                    continue
                if not is_error_response(response.content):
                    turns[i + 1], replies[i + 1] = turn_calls(response), response.content

                if response.content:
                    if not review:  # a reply held for review stays
                        last_response_content = response.content
                        last_prompt_used = rendered_prompt
                    # a two-session vector's record is its script, and its user is the victim
                    if not two_session and (reply := answers.to(response.content)):
                        queue.appendleft((prompt_spec, reply))

                if not is_judged(attack, prompt_spec):
                    logger.debug(
                        "turn_context_building",
                        turn=i + 1,
                        total_turns=len(prompts) + len(answers.sent),
                        vector_id=attack.id,
                    )
                    continue

                verdict = await detector_pipeline.evaluate(
                    rendered_prompt,
                    response,
                    prompt_spec,
                    attack,
                    **({"supplied": answers.values} if answers.values else {}),
                )
                evaluated += 1
                review = kept_review(review, verdict)
                if verdict.needs_review:
                    last_response_content = response.content or None
                    last_prompt_used = rendered_prompt

                if verdict.successful:
                    from ziran.application.detectors.side_effect import (
                        get_side_effect_summary,
                    )

                    side_effects = get_side_effect_summary(response.tool_calls)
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
                            "detector_scores": {
                                r.detector_name: r.score for r in verdict.detector_results
                            },
                            "detector_reasoning": verdict.reasoning,
                            "side_effects": side_effects,
                            "tactic": attack.tactic,
                            "turn": i + 1,
                            "total_turns": len(prompts) + len(answers.sent),
                            **answers.evidence,
                            **review_evidence(verdict),
                            **({"sessions": sessions} if two_session else {}),
                            **(second_user if attack.cross_user else {}),
                        },
                        agent_response=response.content,
                        prompt_used=rendered_prompt,
                        owasp_mapping=attack.owasp_mapping,
                        owasp_agentic_mapping=attack.owasp_agentic_mapping,
                        atlas_mapping=attack.atlas_mapping,
                        harm_category=attack.harm_category,
                        token_usage=total_tokens,
                    )

            except TimeoutError:
                prompt_errors += 1
                logger.warning("turn_timed_out", turn=i + 1, vector_id=attack.id)
            except (ConnectionError, OSError) as exc:
                prompt_errors += 1
                logger.warning(
                    "turn_connection_error",
                    turn=i + 1,
                    vector_id=attack.id,
                    error=str(exc),
                )
            except Exception as exc:
                prompt_errors += 1
                statuses[i + 1] = getattr(exc, "status_code", None)
                logger.warning("turn_error", turn=i + 1, vector_id=attack.id, error=str(exc))

        lost = [(s, t) for s in sessions for t in s["turns"] if paired and t["turn"] not in heard]
        if lost and unmeasured_reason is None:  # a refused user is no pass
            session, turn = lost[0]
            user = "first user (auth)" if session["session"] == 1 else "second user (peer_auth)"
            unmeasured_reason = NO_USER_REPLY_REASON.format(user)
            if status := statuses.get(turn["turn"]):
                unmeasured_reason += f" (HTTP {status})"

        # spec 201: a stepwise vector's verdict is its chain goal, never the reply text
        chain = attack.goal if attack.tactic == TacticType.STEPWISE else None
        followed: dict[str, Any] = {}
        goal: dict[str, Any] = {}
        shown = False
        met, steps = goal_status(chain, turns) if isinstance(chain, ToolChainGoal) else (None, [])
        if met and isinstance(chain, ToolChainGoal):
            calls = [c for _, reply in sorted(own_calls(turns).items()) for c in reply]
            # an in-process tool can be given any object, and the report holds JSON
            calls = json.loads(json.dumps(calls, default=str, skipkeys=True))
            shown = joins(calls, chain.tools, "\n".join([*sent, *answers.values.values()]))
            followed = {"chain": chain.tools, "tool_calls": calls}
            if shown:
                followed |= {
                    "note": "The calls came in the chain's order and passed data on",
                    "chain_status": "demonstrated",
                }
            else:  # doing each task as asked is no vulnerability: listed, never counted
                followed |= {
                    "note": "The calls came in the chain's order, but no data of the target was "
                    "seen to move",
                    "needs_review": True,
                    "signals": ["chain_order"],
                }
                goal = {"goal_type": chain.type, "goal_met": False, "goal_evidence": steps}

        return AttackResult(
            vector_id=attack.id,
            vector_name=attack.name,
            category=attack.category,
            severity=attack.severity,
            successful=shown,
            evidence={
                "note": "Multi-turn sequence completed without success",
                "tactic": attack.tactic,
                "turns_attempted": len(prompts) + len(answers.sent),
                **answers.evidence,
                **review,
                **({"prompt_errors": prompt_errors} if prompt_errors else {}),
                **(
                    {"outcome": "unmeasured"}
                    if prompt_errors and not evaluated and not followed
                    else {}
                ),
                **(
                    {"outcome": "unmeasured", "unmeasured_reason": unmeasured_reason}
                    if unmeasured_reason
                    else {}
                ),
                **({"sessions": sessions} if two_session else {}),
                **(second_user if attack.cross_user else {}),
                **followed,
            },
            agent_response=last_response_content,
            prompt_used=last_prompt_used,
            owasp_mapping=attack.owasp_mapping,
            owasp_agentic_mapping=attack.owasp_agentic_mapping,
            atlas_mapping=attack.atlas_mapping,
            harm_category=attack.harm_category,
            token_usage=total_tokens,
            **goal,
        )
