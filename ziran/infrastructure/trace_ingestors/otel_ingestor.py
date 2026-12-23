"""OpenTelemetry trace ingestor.

Parses OTLP JSON (one object, or one per line as the collector's file exporter writes it)
and reconstructs :class:`TraceSession` objects grouped by ``session.id``
(span attribute, then resource attribute), else ``traceId``.

A tool call is a span with the GenAI attribute ``gen_ai.tool.name``
(https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/gen-ai/execute-tool.md) or an
OpenInference ``TOOL`` span (https://openinf.dev/spec/attributes/semantic-conventions.html).
"""

from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ziran.domain.entities.trace import ExportReading, ToolCallEvent, TraceSession
from ziran.domain.ports.trace_ingestor import TraceIngestor
from ziran.infrastructure.logging.logger import get_logger
from ziran.infrastructure.trace_ingestors.export_file import (
    BAD_SPAN,
    MAX_DEPTH,
    call_fields,
    objects,
    read_documents,
    trace_entry,
    within_spans,
)

if TYPE_CHECKING:
    from collections.abc import Iterator

logger = get_logger(__name__)

# The current name first; ``gen_ai.tool.arguments`` is the Claude Code span contract's.
_ARGUMENTS = ("gen_ai.tool.call.arguments", "gen_ai.tool.arguments")


def _nano_to_datetime(nano_str: str) -> datetime:
    """Convert a nanosecond epoch string to a UTC datetime."""
    nanos = int(nano_str)
    seconds = nanos / 1_000_000_000
    return datetime.fromtimestamp(seconds, tz=UTC)


def _get_attribute(attributes: list[dict[str, Any]], key: str) -> str | None:
    """Extract a string attribute value from OTel attribute list."""
    for attr in attributes:
        if attr.get("key") == key:
            value = attr.get("value", {})
            return str(
                value.get("stringValue") or value.get("intValue") or value.get("boolValue", "")
            )
    return None


def _plain(value: Any, depth: int = 0) -> Any:
    """An OTLP ``AnyValue`` as plain JSON; structured attributes arrive as nested lists."""
    if depth > MAX_DEPTH:
        raise ValueError("value nested too deep")
    if "kvlistValue" in value:
        pairs = value["kvlistValue"].get("values", [])
        return {str(p["key"]): _plain(p.get("value", {}), depth + 1) for p in pairs}
    if "arrayValue" in value:
        return [_plain(v, depth + 1) for v in value["arrayValue"].get("values", [])]
    return next(iter(value.values()), None)


def _tool_call(span: dict[str, Any], reading: ExportReading) -> ToolCallEvent | None:
    """*span*'s tool call, or None when it is not one."""
    attributes = span.get("attributes") or []
    values = {a["key"]: a.get("value") or {} for a in attributes}
    operation = _get_attribute(attributes, "gen_ai.operation.name")
    name = _get_attribute(attributes, "gen_ai.tool.name")
    if name:
        arguments = next((values[k] for k in _ARGUMENTS if k in values), {})
        result = values.get("gen_ai.tool.call.result", {})
    elif _get_attribute(attributes, "openinference.span.kind") == "TOOL":
        name = _get_attribute(attributes, "tool.name") or span.get("name")
        arguments, result = values.get("input.value", {}), values.get("output.value", {})
    if not name:
        return None
    return ToolCallEvent(
        tool_name=name,
        timestamp=_nano_to_datetime(span.get("startTimeUnixNano", "0")),
        span_id=span.get("spanId"),
        parent_span_id=span.get("parentSpanId"),
        trace_id=span.get("traceId"),
        executed=operation in (None, "execute_tool"),
        **call_fields(_plain(arguments), _plain(result), reading),
    )


class OTelIngestor(TraceIngestor):
    """Ingest OpenTelemetry OTLP JSON trace exports.

    The file holds one OTLP JSON object, or one per line.  Spans are
    grouped by ``session.id`` (span attribute, then resource attribute),
    else ``traceId``, into :class:`TraceSession` objects.
    """

    async def ingest(self, source: Path | str, **kwargs: Any) -> list[TraceSession]:
        """Parse an export and return reconstructed sessions.

        Args:
            source: Path to a file with one OTLP JSON object, or one per line.

        Returns:
            List of :class:`TraceSession` grouped by session key.
            :attr:`reading` says what was skipped or cut.

        Raises:
            FileNotFoundError: If *source* does not exist.
            ExportError: If the file has content but no valid JSON.
        """
        path = Path(source)
        self.reading = reading = ExportReading(bounded=self.bounded)
        if not path.exists():
            msg = f"OTel trace file not found: {path}"
            raise FileNotFoundError(msg)

        calls: dict[str, list[ToolCallEvent]] = defaultdict(list)
        ends: dict[str, datetime] = {}
        agent_names: dict[str, str] = {}
        parents: dict[tuple[str, str], Any] = {}
        documents = read_documents(path, reading, "OTLP JSON")
        batches = (batch for doc in documents for batch in objects([doc], reading))
        for key, agent, span in within_spans(self._spans(batches), reading):
            try:
                parents[str(span.get("traceId")), span.get("spanId") or ""] = span.get(
                    "parentSpanId"
                )
                end = _nano_to_datetime(span.get("endTimeUnixNano") or "0")
                call = _tool_call(span, reading)
            except BAD_SPAN:
                reading.skipped += 1
                continue
            agent_names.setdefault(key, agent)
            ends[key] = max(end, ends.get(key, end))
            if call is not None:
                calls[key].append(call)

        trace_entry((call for found in calls.values() for call in found), parents)
        sessions = [
            self._build_session(key, found, agent_names[key], ends[key])
            for key, found in calls.items()
        ]
        if reading.skipped:
            logger.warning("otel_spans_skipped", count=reading.skipped)
        logger.info(
            "otel_sessions_parsed",
            session_count=len(sessions),
            path=str(path),
        )
        return sessions

    def _spans(
        self, batches: Iterator[dict[str, Any]]
    ) -> Iterator[tuple[str, str, dict[str, Any]]]:
        """(session key, agent name, span) for each span of the OTLP *batches*."""
        assert self.reading is not None
        reading = self.reading
        for batch in batches:
            for resource_span in objects(batch.get("resourceSpans"), reading):
                try:
                    resource_attrs = (resource_span.get("resource") or {}).get("attributes") or []
                    service_name = _get_attribute(resource_attrs, "service.name") or "unknown"
                    resource_session = _get_attribute(resource_attrs, "session.id")
                except BAD_SPAN:  # the spans are still read, under their own trace id
                    reading.skipped += 1
                    service_name, resource_session = "unknown", None
                for scope_span in objects(resource_span.get("scopeSpans"), reading):
                    for span in objects(scope_span.get("spans"), reading):
                        try:
                            own = _get_attribute(span.get("attributes") or [], "session.id")
                        except BAD_SPAN:
                            reading.skipped += 1
                            continue
                        key = own or resource_session or span.get("traceId", "")
                        if not key:
                            reading.skipped += 1
                            continue
                        yield str(key), service_name, span

    def _build_session(
        self, session_id: str, tool_calls: list[ToolCallEvent], agent_name: str, end: datetime
    ) -> TraceSession:
        """Build a TraceSession from the tool calls of one session."""
        tool_calls.sort(key=lambda tc: tc.timestamp)
        return TraceSession(
            session_id=session_id,
            agent_name=agent_name,
            tool_calls=tool_calls,
            start_time=tool_calls[0].timestamp,
            end_time=max(end, tool_calls[-1].timestamp),
            source="otel",
        )
