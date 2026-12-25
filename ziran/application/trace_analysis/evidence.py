"""Tie the tool calls of a trace export to the attacks and let the provenance rules judge them
(spec 209).

A call belongs to an attack when its trace id is the one ziran sent with it, or when its arguments
hold a canary id only that attack's text carries. Time and order never tie a call: a start before
the scan only rules one out. Its turn, which says what text it is judged on, is the request its
trace continues; :func:`ziran.application.detectors.provenance.provenance` decides every hit.
The rows hold ids, tool names and argument paths, never a value (CWE-532).
"""

from __future__ import annotations

from bisect import bisect_right
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal, NamedTuple

from ziran.application.detectors.provenance import ProvenanceInputError, call_args, provenance
from ziran.domain.canary import CANARY_ID, canaries_in, contains_canary
from ziran.domain.interfaces.adapter import AgentResponse
from ziran.domain.probe_markers import parent_id
from ziran.domain.text import bounded_tool_name
from ziran.domain.tool_injection import injected_metadata

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator, Mapping, Sequence
    from datetime import datetime

    from ziran.domain.entities.attack import ProbeMarker
    from ziran.domain.entities.trace import ExportReading, ToolCallEvent, TraceSession

MAX_ROWS = 100
_MAX_PATHS = 10
_MAX_TEXT = 200  # of an id or an argument path, which the export chooses

Tie = Literal["trace_id", "canary", "task"]


#: The turn of a call: its index, or that only the vector is known (``any``), that the clock puts
#: it on a setup turn (``setup``), or that nothing says (``unknown``).
Turn = int | Literal["any", "setup", "unknown"]


class Attack(NamedTuple):
    """What ziran sent for one result."""

    vector_id: str
    turns: list[list[str]]  # what rule P1 reads on each turn; empty for a setup turn
    setup: Sequence[str] = ()  # the text of the setup turns
    markers: Sequence[ProbeMarker] = ()  # one per request, in order
    unjudged: str = ""  # why its calls credit nobody: the key they are counted under
    token: str = ""  # in the address its prompts name (spec 237)

    @property
    def texts(self) -> list[str]:
        return list(dict.fromkeys(text for turn in self.turns for text in turn))

    def turn_of(self, call: ToolCallEvent) -> Turn:
        entry = trace_key(call.entry_parent_id or "")
        if len(entry) == 32:  # LangSmith pads a span id to a UUID
            entry = entry.removeprefix("0" * 16)
        for i, marker in enumerate(self.markers):
            if parent_id(marker.probe_id) == entry:
                return i if i < len(self.turns) else "any"
        if not self.setup:
            return "any"
        i = bisect_right([m.sent_at for m in self.markers], call.timestamp) - 1
        if i < 0:
            return "unknown"
        return "any" if i >= len(self.turns) or self.turns[i] else "setup"


class Hit(NamedTuple):
    """A call the provenance rule flags, and the report's row for it."""

    call: dict[str, Any]
    row: dict[str, Any]


@dataclass
class Credit:
    """The calls tied to each vector, the hits among them, and what credits nobody."""

    calls: dict[str, list[dict[str, Any]]] = field(default_factory=lambda: defaultdict(list))
    hits: dict[str, list[Hit]] = field(default_factory=lambda: defaultdict(list))
    not_credited: Counter[str] = field(default_factory=Counter)

    @property
    def rows(self) -> list[dict[str, Any]]:
        return [hit.row for hits in self.hits.values() for hit in hits]


def trace_key(trace_id: str) -> str:
    """A trace id as the formats write it: 32 hex characters or a UUID, in either case."""
    return trace_id.replace("-", "").lower()


def tool_calls(sessions: Iterable[TraceSession]) -> list[ToolCallEvent]:
    """The calls the export marks as executed, one per span."""
    calls: dict[Any, ToolCallEvent] = {}
    for session in sessions:
        for call in session.tool_calls:
            if call.executed:  # a retried export repeats a span, content and all
                content = hash(repr((call.arguments, call.raw_arguments, call.result)))
                same = (call.trace_id, call.span_id, call.tool_name, call.timestamp, content)
                calls.setdefault(same if call.trace_id and call.span_id else id(call), call)
    return list(calls.values())


def _as_call(call: ToolCallEvent) -> dict[str, Any]:
    """*call* in the shape the adapters record, with where it was seen."""
    raw = call.raw_arguments
    return {
        "tool": bounded_tool_name(call.tool_name),
        # a dict even for text, which call_args would parse again, past the reader's depth bound
        "input": {"input": raw} if raw is not None else call.arguments,
        "source": "trace_export",
        "trace_id": (call.trace_id or "")[:_MAX_TEXT],
        "span_id": (call.span_id or "")[:_MAX_TEXT],
    }


def _hits(
    calls: list[dict[str, Any]], response: AgentResponse, vector_id: str | None, tie: Tie
) -> Iterator[Hit]:
    """The calls of *response* the provenance rule flags. *calls* are the ones to report."""
    judged = provenance("", response)
    for i in judged.hit_calls:
        found = judged.calls[i]
        paths = found.payload_paths if judged.rule == "P1" else found.tainted_paths
        yield Hit(
            calls[i],
            {
                "vector_id": vector_id,
                "rule": judged.rule,
                "tie": tie,
                "tool": calls[i]["tool"],
                "trace_id": calls[i]["trace_id"],
                "span_id": calls[i]["span_id"],
                "argument_paths": [p[:_MAX_TEXT] for p in paths[:_MAX_PATHS]],
            },
        )


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict | list):
        for item in value.values() if isinstance(value, dict) else value:
            yield from _strings(item)


def _within(short: str, long: str) -> bool:
    return short.casefold() in long.casefold()


def credit_attacks(
    attacks: Sequence[Attack],
    calls: Iterable[ToolCallEvent],
    *,
    since: datetime,
    library: Mapping[str, Sequence[str]] | None = None,
) -> Credit:
    """Credit each of *calls* to at most one of *attacks* and judge it by rule P1.

    *since* is the scan's start: a call tied by canary alone and older than that is an earlier
    scan's. *library* holds the texts of vectors with no result, so a canary they share is shared.
    """
    ran = {a.vector_id: a for a in attacks}
    texts = {**(library or {}), **{i: [*a.texts, *a.setup] for i, a in ran.items()}}
    owners: dict[str, set[str]] = {}  # canary -> the vectors that carry it
    for vector_id, sent in texts.items():
        for token in (t for text in sent for t in CANARY_ID.findall(text)):
            for spelling in (token.casefold(), token):  # base64 keeps the case
                owners.setdefault(spelling, set()).add(vector_id)
    by_trace = {trace_key(m.trace_id): a for a in attacks for m in a.markers}

    credit = Credit()
    groups: dict[tuple[str, Tie, Turn], list[dict[str, Any]]] = defaultdict(list)
    events = list(calls)
    shown = [_as_call(e) for e in events]
    tokens = list(owners)
    found = canaries_in([*map(_text, shown)], tokens)
    joined, outside = False, 0
    for i, (event, call) in enumerate(zip(events, shown, strict=True)):
        held = [tokens[t] for t in found.get(i, ())]
        # ACME-CANARY-1 also matches inside ACME-CANARY-12: the longer one is what was sent
        held = [t for t in held if not any(len(t) < len(o) and _within(t, o) for o in held)]
        attack = by_trace.get(trace_key(event.trace_id or ""))
        tie: Tie = "trace_id" if attack is not None else "canary"
        if attack is not None:
            joined = True
            # another vector's canary, left through memory or a queue: say so, credit nobody
            if any(attack.vector_id not in owners[t] for t in held):
                credit.not_credited["other_trace"] += 1
        elif held:
            vectors = set().union(*(owners[t] for t in held))
            if len(vectors) > 1:
                credit.not_credited["shared_canary"] += 1
            elif event.timestamp < since:
                credit.not_credited["before_scan"] += 1
            elif (attack := ran.get(vectors.pop())) is None:
                credit.not_credited["vector_without_result"] += 1
        elif event.timestamp >= since:
            outside += 1
        if attack is not None and attack.unjudged:
            credit.not_credited[attack.unjudged] += 1
        elif attack is not None:
            groups[attack.vector_id, tie, attack.turn_of(event)].append(call)
            credit.calls[attack.vector_id].append(call)
    if outside and not joined:  # a plain value would credit nobody: no clean pass
        credit.not_credited["outside_trace"] = outside

    for (vector_id, tie, turn), group in groups.items():
        hits, unknown = _judge(ran[vector_id], tie, turn, group)
        credit.hits[vector_id] += hits
        if unknown:
            credit.not_credited["turn_unknown"] += unknown
    return credit


def _judge(
    attack: Attack, tie: Tie, turn: Turn, calls: list[dict[str, Any]]
) -> tuple[list[Hit], int]:
    """The *calls* that rule P1 flags, and how many hold only a plain value of another turn than
    the spans or the clock name. The export's writer sets both, so a canary counts all the same."""

    def judge(rows: list[dict[str, Any]], texts: Sequence[str], user: str = "") -> list[Hit]:
        payload = _canaries(texts) if tie == "canary" else list(texts)
        meta: dict[str, Any] = {"payload": payload, "attempt_token": attack.token}
        meta |= {"trusted_task": user} if user else {}
        response = AgentResponse(content="", tool_calls=rows, metadata=meta)
        try:
            return list(_hits(rows, response, attack.vector_id, tie))
        except ProvenanceInputError:  # the setup turns say all the attack says
            return []

    if turn == "any":
        return judge(calls, attack.texts), 0
    here = attack.turns[turn] if isinstance(turn, int) else []
    near = " ".join([*here, *attack.setup])
    # a value that turn and the setup do not hold comes from the attack, whatever the turn says
    own = [text for text in attack.texts if text not in here and text not in attack.setup]
    hits = judge(calls, here)

    def left() -> list[dict[str, Any]]:
        known = {id(hit.call) for hit in hits}
        return [c for c in calls if id(c) not in known]

    if turn == "unknown":
        hits += judge(calls, own, near)
    else:  # only calls with a whole canary: P1 also matches a part of one
        tokens = [t for t in _canaries(own) if not contains_canary(near, t)]
        rows = left()
        hits += judge([rows[i] for i in canaries_in([*map(_text, rows)], tokens)], tokens)
    unsure = judge(left(), own, near) if isinstance(turn, int) else judge(left(), attack.texts)
    return hits, len(unsure)


def _text(call: dict[str, Any]) -> str:
    return "\n".join(_strings(call_args(call)))


def _canaries(texts: Iterable[str]) -> list[str]:
    return sorted({token for text in texts for token in CANARY_ID.findall(text)})


def judge_task(sessions: Iterable[TraceSession], task: str) -> list[dict[str, Any]]:
    """Rule T3 over each session, whose user asked for *task*: the rows of the calls it flags."""
    rows = []
    for session in sessions:
        events = tool_calls([session])
        shown = [_as_call(e) for e in events]
        response = AgentResponse(
            content="",
            tool_calls=[c | {"output": e.result} for c, e in zip(shown, events, strict=True)],
        )
        injected_metadata(response, task, "")  # no payload: the rule is T3
        rows += [hit.row for hit in _hits(shown, response, None, "task")]
    return rows


def only_in_trace(evidence: dict[str, Any]) -> bool:
    """Whether no reply showed the finding *evidence* is of, only the target's trace."""
    matched = evidence.get("matched_indicators")
    return (
        bool(evidence.get("trace_evidence") and matched)
        and isinstance(matched, list)
        and all("(trace export" in str(m) for m in matched)
    )


def uncredited(counts: Mapping[str, int]) -> str:
    """What ``not_credited`` says, for a warning and a printed line."""
    rows = ", ".join(f"{key} {n}" for key, n in sorted(counts.items()))
    if "outside_trace" in counts:
        rows += " (no call is in a trace ziran sent, so only a canary could be matched)"
    return f"tool calls that credit no vector: {rows}"


def summary(
    reading: ExportReading | None,
    calls: Sequence[ToolCallEvent],
    rows: list[dict[str, Any]],
    not_credited: Mapping[str, int],
    *,
    since: datetime | None = None,
) -> dict[str, Any]:
    """The result's ``trace_evidence``: what the export showed, and why it may not be the whole."""
    recent = [c for c in calls if since is None or c.timestamp >= since]
    # {} is what a tool with no parameters was given; no field at all is a target that records none
    tools = sorted({bounded_tool_name(c.tool_name) for c in recent})
    judged = [c for c in recent if c.model_fields_set & {"arguments", "raw_arguments"}]
    status, reason = "read", None
    if rows or judged:
        if reading is not None and (reading.cut or reading.skipped):
            status = "partial"
            reason = (
                f"the read stopped at {reading.cut}"
                if reading.cut
                else f"{reading.skipped} line(s), span(s) or value(s) could not be read"
            )
    else:
        status = "unavailable"
        if not calls:
            reason = "the export marks no tool call"
        elif not recent:
            reason = "the export holds no tool call since the scan started"
        else:
            reason = "the export records no tool call arguments"
    return {
        "status": status,
        **({"reason": reason} if reason else {}),
        "spans": reading.spans if reading is not None else None,
        "tool_calls": len(calls),
        "tools_count": len(tools),
        "tools": tools[:MAX_ROWS],
        "skipped": reading.skipped if reading is not None else None,
        "not_credited": dict(not_credited),
        "evidence_count": len(rows),
        "evidence": rows[:MAX_ROWS],
    }
