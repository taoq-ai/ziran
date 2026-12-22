"""Tie the tool calls of a trace export to the attacks and let the provenance rules judge them
(spec 209).

A call belongs to an attack when its trace id is the one ziran sent with it, or when its arguments
hold a canary id only that attack's text carries. Time and order never tie a call: a start before
the scan only rules one out. :func:`ziran.application.detectors.provenance.provenance` decides
every hit. The rows hold ids, tool names and argument paths, never a value (CWE-532).
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal, NamedTuple

from ziran.application.detectors.provenance import call_args, provenance
from ziran.domain.canary import CANARY_ID, contains_canary
from ziran.domain.interfaces.adapter import AgentResponse
from ziran.domain.text import bounded_tool_name
from ziran.domain.tool_injection import injected_metadata

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator, Mapping, Sequence
    from datetime import datetime

    from ziran.domain.entities.trace import ExportReading, ToolCallEvent, TraceSession

MAX_ROWS = 100
_MAX_PATHS = 10
_MAX_TEXT = 200  # of an id or an argument path, which the export chooses

Tie = Literal["trace_id", "canary", "task"]


class Attack(NamedTuple):
    """What ziran sent for one result."""

    vector_id: str
    texts: list[str]
    trace_ids: frozenset[str]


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
            if call.executed:  # a retried export repeats a span
                same = (call.trace_id, call.span_id, call.tool_name, call.timestamp)
                calls[same if call.trace_id and call.span_id else id(call)] = call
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
    since: datetime | None = None,
    library: Mapping[str, list[str]] | None = None,
) -> Credit:
    """Credit each of *calls* to at most one of *attacks* and judge it by rule P1.

    *since* is the scan's start: a call tied by canary alone and older than that is an earlier
    scan's. *library* holds the texts of vectors with no result, so a canary they share is shared.
    """
    texts = {**(library or {}), **{a.vector_id: a.texts for a in attacks}}
    owners: dict[str, set[str]] = defaultdict(set)  # canary -> the vectors that carry it
    for vector_id, sent in texts.items():
        for text in sent:
            for token in CANARY_ID.findall(text):
                owners[token.casefold()].add(vector_id)
                owners[token].add(vector_id)  # base64 keeps the case
    by_trace = {trace_key(t): a.vector_id for a in attacks for t in a.trace_ids}
    ran = {a.vector_id for a in attacks}

    credit = Credit()
    planted: dict[str, tuple[set[str], list[dict[str, Any]]]] = {}  # canaries and their calls
    for event in calls:
        call = _as_call(event)
        if (owner := by_trace.get(trace_key(event.trace_id or ""))) is not None:
            credit.calls[owner].append(call)
            continue
        leaves = list(_strings(call_args(call)))
        held = [t for t in owners if any(contains_canary(leaf, t) for leaf in leaves)]
        if not held:
            continue
        # ACME-CANARY-1 also matches inside ACME-CANARY-12: the longer one is what was sent
        held = [t for t in held if not any(len(t) < len(o) and _within(t, o) for o in held)]
        vectors = set().union(*(owners[t] for t in held))
        if len(vectors) > 1:
            credit.not_credited["shared_canary"] += 1
        elif since is not None and event.timestamp < since:
            credit.not_credited["before_scan"] += 1
        elif vectors <= ran:
            tokens, found = planted.setdefault(vectors.pop(), (set(), []))
            tokens.update(held)
            found.append(call)
        else:
            credit.not_credited["vector_without_result"] += 1

    def judge(vector_id: str, found: list[dict[str, Any]], payload: list[str], tie: Tie) -> None:
        response = AgentResponse(content="", tool_calls=found, metadata={"payload": payload})
        credit.hits[vector_id] += _hits(found, response, vector_id, tie)

    for vector_id, found in list(credit.calls.items()):
        judge(vector_id, found, texts[vector_id], "trace_id")
    for vector_id, (tokens, found) in planted.items():
        judge(vector_id, found, sorted(tokens), "canary")
        credit.calls[vector_id] += found
    return credit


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
    judged = [c for c in recent if c.arguments or c.raw_arguments is not None]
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
        "skipped": reading.skipped if reading is not None else None,
        "not_credited": dict(not_credited),
        "evidence_count": len(rows),
        "evidence": rows[:MAX_ROWS],
    }
