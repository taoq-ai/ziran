"""Trace analysis domain entities."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field, field_validator

from ziran.domain.text import well_formed


def _clean(value: Any) -> Any:
    """*value* with text every report can hold; a trace's names and values are the target's."""
    if isinstance(value, str):
        return well_formed(value)
    if isinstance(value, dict):
        return {_clean(k): _clean(v) for k, v in value.items()}
    return [_clean(v) for v in value] if isinstance(value, list) else value


class ToolCallEvent(BaseModel):
    """A single tool invocation within a trace."""

    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    result: Any | None = None
    timestamp: datetime
    span_id: str | None = None
    parent_span_id: str | None = None
    trace_id: str | None = None
    entry_parent_id: str | None = Field(
        default=None,
        description="The span outside the export that the call's part of the trace continues: "
        "for a request ziran sent, the parent id of its traceparent (spec 209)",
    )
    raw_arguments: Any | None = Field(
        default=None, description="The exported arguments when they are not a JSON object"
    )
    executed: bool = Field(
        default=True,
        description="False when the export does not mark the span as a tool call, so it is "
        "read for chains and never as evidence (spec 209)",
    )

    _well_formed = field_validator("*", mode="before")(_clean)


class TraceSession(BaseModel):
    """A reconstructed agent session from production traces."""

    session_id: str
    agent_name: str = Field(default="unknown")
    tool_calls: list[ToolCallEvent] = Field(default_factory=list)
    start_time: datetime
    end_time: datetime
    source: str = Field(description="'otel', 'langfuse' or 'langsmith'")
    metadata: dict[str, Any] = Field(default_factory=dict)

    _well_formed = field_validator("session_id", "agent_name", mode="before")(_clean)


class ExportReading(BaseModel):
    """How the last read of a trace export went (spec 209)."""

    bounded: bool = Field(
        default=False, exclude=True, description="Whether the read stops at the size bounds"
    )
    spans: int = Field(default=0, description="Spans read, tool calls or not")
    skipped: int = Field(default=0, description="Lines and spans that could not be read")
    cut: str | None = Field(default=None, description="The bound the read stopped at, if any")
