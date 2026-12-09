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

    result = AnalyzerService(AsyncMock()).analyze_sessions([session])
    (inventory,) = result.tool_inventories
    assert inventory.agent == "assistant"
    assert inventory.completeness == "partial"
    assert inventory.tools == {"lookup": "trace"}
    assert "private" not in inventory.model_dump_json()
