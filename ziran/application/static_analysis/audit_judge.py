"""Ask a model about the tool pairs of an audit (spec 260, decision 0007).

Only ``ziran audit --judge-model`` runs this. The judge can add a finding and removes none: a
typed exfiltration pair whose only way out is an open shell is ``possible``, and becomes a finding
when two of the three answers are not a no: "unsure" says that the text does not rule the flow out.
Such a finding can come without a quoted line. Every other row stays as it is. A pair is not
asked about when the settings pre-approve only named commands of its shell (spec 264), or when a
hook can stop a call of its shell (spec 268).
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel

from ziran.application.hybrid import UNUSABLE
from ziran.application.hybrid.jobs import (
    NOT_ASSESSED,
    QUOTED_PLAUSIBILITY_VERSION,
    PairUnit,
    judge_quoted_pairs,
    pairs_of,
)
from ziran.application.hybrid.mask import mask
from ziran.application.hybrid.prompts import load
from ziran.application.knowledge_graph.guards import guard_matches
from ziran.application.rate_limiting import status_code
from ziran.domain.entities.claude_code import CHECKED_MODES, ClaudeCodeSkill
from ziran.domain.entities.guard import Guard
from ziran.domain.tool_aliases import open_shell
from ziran.infrastructure.llm.base import (
    BaseLLMClient,
    LLMError,
    LLMResponse,
    PendingResponse,
)

if TYPE_CHECKING:
    from collections.abc import Sequence

    from ziran.application.hybrid import HybridResult
    from ziran.application.hybrid.jobs import Pair, PairAnswer
    from ziran.application.static_analysis.analyzer import AnalysisReport
    from ziran.domain.entities.capability import DangerousChain
    from ziran.domain.entities.claude_code import ClaudeCodeAgent

ASKS = 3
VOTES = 2  # answers that are not a no, for a finding
# room for a quoted line with each of 25 pairs; some models allow no more
MAX_TOKENS = 8192
REFUSED = "refused"
_EXFILTRATION = "typed_data_exfiltration"


#: why a pair was not asked about: the settings pre-approve only named commands of its shell, or a
#: PreToolUse hook applies to the shell
HeldReason = Literal["unlisted_commands_checked", "shell_hook"]
PairState = Literal["confirmed", "not_confirmed", "refused", "failed", "unusable", "not_asked"]


class JudgeAnswer(BaseModel):
    """One answer about one pair. Only an ``answered`` one has a yes, no or unsure."""

    state: Literal["answered", "refused", "failed", "unusable"]
    answer: str | None = None
    reason: str | None = None
    line: str | None = None
    cause: str | None = None  # why there is no answer: a code, never a provider's message

    @property
    def said(self) -> str | None:
        """The yes, no or unsure of the reply; a yes also when its quote is not in the record."""
        unquoted = self.state == "unusable" and (self.cause or "").startswith("line_")
        return "yes" if unquoted else self.answer


class JudgedPair(BaseModel):
    agent: str
    file: str
    source: str
    sink: str
    judge_decides: bool  # its only way out is an open shell; any other row stands as it is
    state: PairState
    reason: HeldReason | None = None
    answers: list[JudgeAnswer]


class JudgeReport(BaseModel):
    model: str
    prompt_version: int
    prompt_sha256: str
    asks: int = ASKS
    pairs: list[JudgedPair]

    def count(self, state: str) -> int:
        return sum(p.state == state for p in self.pairs)

    @property
    def dead(self) -> bool:
        """Pairs were asked, and no request for any of them came back (spec 221)."""
        answers = [a for p in self.pairs for a in p.answers]
        return bool(answers) and all(a.state == "failed" for a in answers)


class _Judge(BaseLLMClient):
    """Turns a refusal or an error into a pending reply, so one request never ends the audit."""

    def __init__(self, inner: BaseLLMClient) -> None:
        super().__init__(inner.config)
        self._inner = inner

    async def complete(
        self,
        messages: list[dict[str, str]],
        *,
        temperature: float | None = None,
        max_tokens: int | None = None,
        **kwargs: Any,
    ) -> LLMResponse:
        try:
            reply = await self._inner.complete(
                messages, temperature=temperature, max_tokens=max_tokens, **kwargs
            )
        except Exception as exc:  # any: the answers already paid for are kept
            error: BaseException = exc
            while isinstance(error, LLMError) and error.__cause__:  # each retry layer wraps it
                error = error.__cause__
            cause = type(error).__name__
            if "ContentPolicy" in cause:
                return PendingResponse(reason=REFUSED)
            # the message is left out: a provider can repeat a part of the key in it
            code = status_code(error)
            return PendingResponse(reason=f"{cause} {code}" if code else cause)
        if reply.metadata.get("finish_reason") in ("content_filter", "refusal"):
            return PendingResponse(reason=REFUSED)
        return reply

    async def health_check(self) -> bool:
        return await self._inner.health_check()


def _only_open_shell(chain: DangerousChain) -> bool:
    """A possible send into an open shell, with no guard that already confines it."""
    return (
        chain.typed
        and chain.vulnerability_type == _EXFILTRATION
        and chain.tier == "possible"
        and open_shell(chain.tools[-1])
        and not any(f.get("effect") == "restricts" for f in chain.evidence.get("facts", ()))
    )


def _shells(chains: Sequence[DangerousChain]) -> set[Pair]:
    return {(c.tools[0], c.tools[1]) for c in chains if _only_open_shell(c)}


def _masked(value: Any) -> Any:
    """Each string masked by itself: the quotes that JSON escapes would hide a secret."""
    if isinstance(value, dict):
        return {k: _masked(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_masked(v) for v in value]
    return mask(value) if isinstance(value, str) else value


def _guards(chains: list[DangerousChain]) -> list[tuple[str, str]]:
    """The guards of the typed chains as the request's one approval file, without their files."""
    rules = {
        json.dumps(
            _masked(
                Guard.model_validate(g).model_dump(
                    mode="json", exclude_defaults=True, exclude={"file", "line", "tool_id_arg"}
                )
            ),
            ensure_ascii=False,
            separators=(",", ":"),
        )
        for c in chains
        if c.typed
        for g in c.evidence.get("guards", ())
    }
    return [("guards", "\n".join(sorted(rules)))] if rules else []


def _answer(run: HybridResult[dict[Pair, PairAnswer]], unit: str, pair: Pair) -> JudgeAnswer:
    cause = run.llm_pending.get(unit)
    if cause == REFUSED:
        return JudgeAnswer(state="refused", cause=cause)
    if cause is not None:
        return JudgeAnswer(state="unusable" if cause == UNUSABLE else "failed", cause=cause)
    got = run.verdicts[unit][pair]
    if got.answer == UNUSABLE:
        return JudgeAnswer(state="unusable", cause=got.reason)
    return JudgeAnswer(state="answered", answer=got.answer, reason=got.reason, line=got.line)


def _state(answers: list[JudgeAnswer]) -> PairState:
    if not answers:
        return "not_asked"
    if sum(a.said in ("yes", "unsure") for a in answers) >= VOTES:
        return "confirmed"
    if any(a.answer in ("no", "unsure") for a in answers):
        return "not_confirmed"
    states = {a.state for a in answers}
    return "refused" if "refused" in states else "failed" if "failed" in states else "unusable"


def _held(
    report: AnalysisReport, agent: ClaudeCodeAgent, chains: Sequence[DangerousChain]
) -> dict[Pair, HeldReason]:
    """The open-shell pairs that no answer raises, each with the reason."""
    held: dict[Pair, HeldReason] = {}
    hooked: dict[str, bool] = {}  # each shell once: every pair into it has the same hooks
    for c in chains:
        if not _only_open_shell(c):
            continue
        source, shell = c.tools
        if shell not in hooked:
            # the hook can stop the call, and its script is not judged
            guards = [*map(Guard.model_validate, c.evidence.get("guards", ())), *agent.hooks]
            hooked[shell] = any(g.kind == "hook" and guard_matches(g, shell) for g in guards)
        if hooked[shell]:
            held[source, shell] = "shell_hook"
    # the allowed-tools of a skill are pre-approvals, so its open shell is not checked
    mode = agent.permission_mode
    if isinstance(agent, ClaudeCodeSkill) or (mode is not None and mode not in CHECKED_MODES):
        return held
    for pair in _shells(chains):
        if pair[1].partition("(")[0] in report.checked_shells:
            held[pair] = "unlisted_commands_checked"
    return held


def _unasked(
    report: AnalysisReport, agent: ClaudeCodeAgent, chains: Sequence[DangerousChain]
) -> dict[Pair, HeldReason | None]:
    """The held pairs, and with no reason the open-shell pairs that are all over a request's limit."""
    held = _held(report, agent, chains)
    left = [c for c in chains if (c.tools[0], c.tools[-1]) not in held]
    shells = _shells(left)
    return {**({} if shells & {*pairs_of(left)} else dict.fromkeys(shells)), **held}


def undecided_agents(
    report: AnalysisReport,
) -> list[tuple[ClaudeCodeAgent, list[DangerousChain]]]:
    """The agents and skills whose request asks about a pair that an answer can decide, with the
    chains it asks about. No other text is sent, so not that of an agent whose deciding pairs are
    all over a request's limit."""
    asked = []
    for agent, chains in report.typed_agents:
        unasked = _unasked(report, agent, chains)
        left = [c for c in chains if (c.tools[0], c.tools[-1]) not in unasked]
        if _shells(left):
            asked.append((agent, left))
    return asked


async def judge_audit(report: AnalysisReport, client: BaseLLMClient) -> JudgeReport:
    """Ask about the agents that hold a pair an answer can decide, and move the confirmed pairs up."""
    units = {
        str(i): PairUnit(agent, chains, approvals=_guards(chains))
        for i, (agent, chains) in enumerate(undecided_agents(report))
    }
    judge = _Judge(client)
    runs = await asyncio.gather(
        *(judge_quoted_pairs(units, judge, share=1.0, repeat=i) for i in range(ASKS))
    )
    prompt = load("plausibility", QUOTED_PLAUSIBILITY_VERSION)
    judged = JudgeReport(
        model=client.config.model,
        prompt_version=prompt.version,
        prompt_sha256=prompt.sha256,
        pairs=[
            JudgedPair(
                agent=agent.name,
                file=agent.file,
                source=source,
                sink=sink,
                judge_decides=reason is None,
                state="not_asked",
                reason=reason,
                answers=[],
            )
            for agent, chains in report.typed_agents
            for (source, sink), reason in sorted(_unasked(report, agent, chains).items())
        ],
    )
    confirmed: dict[tuple[str, str | None, tuple[str, ...]], dict[str, Any]] = {}
    for unit, (agent, chains, _, _) in units.items():
        shell = _shells(chains)
        for pair, first in runs[0].verdicts[unit].items():
            asked = first.answer != NOT_ASSESSED
            answers = [_answer(run, unit, pair) for run in runs] if asked else []
            row = JudgedPair(
                agent=agent.name,
                file=agent.file,
                source=pair[0],
                sink=pair[1],
                judge_decides=pair in shell,
                state=_state(answers),
                answers=answers,
            )
            judged.pairs.append(row)
            if row.judge_decides and row.state == "confirmed":
                said = [a.said for a in answers]
                confirmed[agent.file, agent.name, pair] = {
                    "model": judged.model,
                    "asks": ASKS,
                    **{word: said.count(word) for word in ("yes", "unsure", "no")},
                    "lines": list(dict.fromkeys(a.line for a in answers if a.line)),
                }
    stay = []
    for f in report.possible_findings:
        found = confirmed.get((f.file_path, f.agent, f.tools))
        if found is None or f.vulnerability_type != _EXFILTRATION:
            stay.append(f)
            continue
        # a calibrated flag and the ways to settle the pair are about the possible row
        evidence = {k: v for k, v in f.evidence.items() if k not in ("flag", "promote_by")}
        evidence["judge"] = found
        report.findings.append(dataclasses.replace(f, tier="evidenced", evidence=evidence))
    report.possible_findings = stay
    return judged
