from datetime import UTC, datetime
from unittest.mock import AsyncMock

import pytest

from ziran.application.trace_analysis.analyzer_service import AnalyzerService
from ziran.domain.entities.trace import ToolCallEvent, TraceSession


@pytest.mark.unit
def test_trace_inventory_includes_single_call_sessions() -> None:
    now = datetime.now(UTC)
    session = TraceSession(
        session_id="s",
        agent_name="assistant",
        source="otel",
        start_time=now,
        end_time=now,
        tool_calls=[ToolCallEvent(tool_name="lookup", timestamp=now, arguments={"q": "private"})],
    )

    other = session.model_copy(
        update={
            "session_id": "other",
            "agent_name": "reviewer",
            "tool_calls": [ToolCallEvent(tool_name="review", timestamp=now)],
        }
    )
    result = AnalyzerService(AsyncMock()).analyze_sessions([session, other])
    inventory, reviewer = result.tool_inventories
    assert reviewer.agent == "reviewer"
    assert reviewer.completeness == "partial"
    assert reviewer.tools == {"review": "trace"}
    assert inventory.agent == "assistant"
    assert inventory.completeness == "partial"
    assert inventory.tools == {"lookup": "trace"}
    assert "private" not in inventory.model_dump_json()
