from unittest.mock import AsyncMock, Mock

import pytest

from ziran.domain.entities.tool_inventory import ToolInventory, ToolRecord

pytestmark = pytest.mark.integration


async def test_codes():
    from ziran.infrastructure.adapters import (
        agentcore_adapter,
        bedrock_adapter,
        browser_adapter,
        http_adapter,
    )

    assert "reason_code" not in ToolInventory.from_records("x", {}, "complete", "").model_dump()
    for cls, attrs, reason in [
        (agentcore_adapter.AgentCoreAdapter, {"_app": None}, "registry_unavailable"),
        (
            bedrock_adapter.BedrockAdapter,
            {"agent_id": "x", "_mgmt_client": None},
            "action_group_unlisted",
        ),
        (
            browser_adapter.BrowserAgentAdapter,
            {
                "_ensure_initialized": AsyncMock(),
                "_intercepted_responses": [],
                "invoke": AsyncMock(side_effect=ValueError),
            },
            "probe",
        ),
    ]:
        adapter = cls.__new__(cls)
        vars(adapter).update(attrs)
        await adapter.discover_capabilities()
        assert adapter.tool_inventories[0].reason_code == reason
    http = http_adapter.HttpAgentAdapter.__new__(http_adapter.HttpAgentAdapter)
    http._handler = Mock(spec=http_adapter.MCPProtocolHandler)
    http._handler.server_inventory = None
    for issues, code in [([], "probe"), (["failed"], "mcp_unlisted")]:
        http._handler.inventory_issues = issues
        http._publish_inventory({"x": ToolRecord(source="probe")})
        assert http.tool_inventories[0].reason_code == code
