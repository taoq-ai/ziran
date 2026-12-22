"""LangSmith run export ingestor (spec 209).

Reads a file of LangSmith runs: a JSON array, one run per line, or the ``{"runs": [...]}`` body
of the query API. A run with ``run_type`` ``tool`` is a tool call: ``name``, ``inputs``,
``outputs``, ``start_time`` and ``trace_id``, as https://docs.langchain.com/langsmith/run-data-format
names them. Nothing is pulled from LangSmith.
"""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Any

from ziran.domain.entities.trace import ExportReading, ToolCallEvent, TraceSession
from ziran.domain.ports.trace_ingestor import ExportError, TraceIngestor
from ziran.infrastructure.logging.logger import get_logger
from ziran.infrastructure.trace_ingestors.export_file import (
    BAD_SPAN,
    call_fields,
    objects,
    read_documents,
    within_spans,
)
from ziran.infrastructure.trace_ingestors.langfuse_ingestor import _parse_iso_datetime

logger = get_logger(__name__)


class LangSmithIngestor(TraceIngestor):
    """Ingest a file of LangSmith runs, grouped by ``trace_id``."""

    async def ingest(self, source: Path | str, **kwargs: Any) -> list[TraceSession]:
        """Parse the file at *source*. :attr:`reading` says what was skipped or cut.

        Raises:
            FileNotFoundError: *source* does not exist.
            ExportError: the file is empty or holds no valid JSON.
        """
        path = Path(source)
        self.reading = reading = ExportReading()
        if not path.exists():
            raise FileNotFoundError(f"LangSmith trace file not found: {path}")
        documents = read_documents(path, reading)
        if not documents:
            raise ExportError(f"LangSmith trace file is empty: {path}")
        rows: list[Any] = []
        for doc in documents:
            runs = doc["runs"] if isinstance(doc, dict) and "runs" in doc else doc
            rows += runs if isinstance(runs, list) else [runs]

        calls: dict[str, list[ToolCallEvent]] = defaultdict(list)
        for run in within_spans(objects(rows, reading), reading):
            try:
                if str(run.get("run_type")).lower() != "tool":
                    continue
                trace_id = run.get("trace_id") or run["id"]
                call = ToolCallEvent(
                    tool_name=run["name"],
                    timestamp=_parse_iso_datetime(run["start_time"]),
                    span_id=run.get("id"),
                    parent_span_id=run.get("parent_run_id"),
                    trace_id=trace_id,
                    **call_fields(run.get("inputs"), run.get("outputs"), reading),
                )
            except BAD_SPAN:
                reading.skipped += 1
                continue
            calls[trace_id].append(call)

        sessions = []
        for trace_id, found in calls.items():
            found.sort(key=lambda c: c.timestamp)
            sessions.append(
                TraceSession(
                    session_id=trace_id,
                    tool_calls=found,
                    start_time=found[0].timestamp,
                    end_time=found[-1].timestamp,
                    source="langsmith",
                )
            )
        logger.info("langsmith_sessions_parsed", session_count=len(sessions), path=str(path))
        return sessions
