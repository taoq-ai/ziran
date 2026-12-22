"""Trace analysis domain entities."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class ToolCallEvent(BaseModel):
    """A single tool invocation within a trace."""

    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    result: Any | None = None
    timestamp: datetime
    span_id: str | None = None
    parent_span_id: str | None = None
    trace_id: str | None = None
    raw_arguments: Any | None = Field(
        default=None, description="The exported arguments when they are not a JSON object"
    )
    executed: bool = Field(
        default=True,
        description="False when the export does not mark the span as a tool call, so it is "
        "read for chains and never as evidence (spec 209)",
    )


class TraceSession(BaseModel):
    """A reconstructed agent session from production traces."""

    session_id: str
    agent_name: str = Field(default="unknown")
    tool_calls: list[ToolCallEvent] = Field(default_factory=list)
    start_time: datetime
    end_time: datetime
    source: str = Field(description="'otel', 'langfuse' or 'langsmith'")
    metadata: dict[str, Any] = Field(default_factory=dict)


class ExportReading(BaseModel):
    """How the last read of a trace export went (spec 209)."""

    spans: int = Field(default=0, description="Spans read, tool calls or not")
    skipped: int = Field(default=0, description="Lines and spans that could not be read")
    cut: str | None = Field(default=None, description="The bound the read stopped at, if any")
