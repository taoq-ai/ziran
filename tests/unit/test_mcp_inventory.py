"""MCP inventory discovery over the HTTP adapter."""

import json
from unittest.mock import AsyncMock

import httpx
import pytest

from ziran.domain.entities.target import ProtocolType, TargetConfig
from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter
from ziran.infrastructure.adapters.protocols.mcp_handler import MCPProtocolHandler

pytestmark = pytest.mark.unit

LISTS = {
    "tools/list": "tools",
    "resources/list": "resources",
    "resources/templates/list": "resourceTemplates",
    "prompts/list": "prompts",
}


@pytest.mark.parametrize("stop", ["end", "loop", "error", "cap"])
async def test_mcp_inventory_pages(stop, monkeypatch):
    declarations = {
        "tools": {},
        "resources": {"listChanged": True, "subscribe": False},
        "prompts": {},
        "logging": {},
        "completions": {},
        "sampling": {},
        "roots": {"listChanged": True},
        "elicitation": {"form": {}},
    }
    resource = {"annotations": {"priority": 0.5}, "size": 0, "mimeType": "text/plain"}
    arguments = [{"name": "query", "description": "Search text", "required": False}]
    calls = {method: [] for method in LISTS}

    def handle(request):
        if request.method == "GET":
            return httpx.Response(405)
        body = json.loads(request.content)
        method = body["method"]
        reply = {"jsonrpc": "2.0", "id": body.get("id")}
        if method == "server/discover":
            return httpx.Response(200, json={**reply, "error": {"code": -32601}})
        if method == "initialize":
            return httpx.Response(200, json={**reply, "result": {"capabilities": declarations}})
        if method == "notifications/initialized":
            return httpx.Response(202)
        cursor = body["params"].get("cursor")
        calls[method].append(cursor)
        page = len(calls[method])
        assert page <= 3
        if page == 2 and stop == "error":
            return httpx.Response(500)
        item = {"name": f"{method}-{page}", "description": "fixture"}
        if method == "resources/list":
            item.update(resource, uri=f"memory://{page}")
        if method == "resources/templates/list":
            item.update(resource, uriTemplate=f"memory://{page}/{{id}}")
        if method == "prompts/list":
            item["arguments"] = arguments
        result = {LISTS[method]: [item]}
        if page < 3 or stop == "cap":
            result["nextCursor"] = "1" if stop == "loop" else str(page)
        return httpx.Response(200, json={**reply, "result": result})

    config = TargetConfig(url="https://mcp.example.com", protocol=ProtocolType.MCP)
    adapter = HttpAgentAdapter(config)
    monkeypatch.setattr(adapter, "_probe_discover", AsyncMock(return_value=[]))
    monkeypatch.setattr(
        "ziran.infrastructure.adapters.protocols.mcp_handler._MAX_LIST_PAGES", 3, raising=False
    )
    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as client:
        adapter._handler = MCPProtocolHandler(client, config)
        monkeypatch.setattr(adapter, "_ensure_initialized", AsyncMock())
        await adapter.discover_capabilities()
        await adapter.close()

    expected = [None, "1"] + (["2"] if stop in {"end", "cap"} else [])
    assert all(cursors == expected for cursors in calls.values())
    (inventory,) = adapter.tool_inventories
    assert inventory.mcp is not None
    assert inventory.mcp.capabilities == declarations
    assert inventory.mcp.changeable is True
    assert inventory.mcp.changed is False
    assert inventory.completeness == ("complete" if stop == "end" else "partial")
    if stop != "end":
        reason = {"loop": "repeated cursor", "error": "page 2 failed", "cap": "page limit"}[stop]
        assert all(f"{method}:" in inventory.reason for method in LISTS)
        assert reason in inventory.reason
    assert len(inventory.tools) == (1 if stop == "error" else len(expected))
    assert inventory.mcp.resources[0] == {
        **resource,
        "uri": "memory://1",
        "name": "resources/list-1",
        "description": "fixture",
    }
    assert inventory.mcp.resource_templates[0] == {
        **resource,
        "uriTemplate": "memory://1/{id}",
        "name": "resources/templates/list-1",
        "description": "fixture",
    }
    assert inventory.mcp.prompts[0]["arguments"] == arguments


async def test_mcp_inventory_refresh_after_list_changed(monkeypatch):
    notifications = 0
    listings = 0

    def handle(request):
        nonlocal notifications, listings
        body = json.loads(request.content)
        method = body["method"]
        reply = {"jsonrpc": "2.0", "id": body.get("id")}
        if method == "server/discover":
            return httpx.Response(
                200,
                json={
                    **reply,
                    "result": {
                        "supportedVersions": ["2026-07-28"],
                        "capabilities": {"tools": {"listChanged": True}},
                    },
                },
            )
        if method == "tools/list":
            listings += 1
            name = "first" if listings == 1 else "replacement"
            return httpx.Response(200, json={**reply, "result": {"tools": [{"name": name}]}})
        if method == "completion/complete":
            notifications += 1
            notice = {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}
            answer = {**reply, "result": {"content": [{"type": "text", "text": "ok"}]}}
            return httpx.Response(
                200,
                text=f"data: {json.dumps(answer)}\n\ndata: {json.dumps(notice)}\n\n",
                headers={"content-type": "text/event-stream"},
            )
        return httpx.Response(200, json={**reply, "error": {"code": -32601}})

    config = TargetConfig(url="https://mcp.example.com", protocol=ProtocolType.MCP)
    adapter = HttpAgentAdapter(config)
    monkeypatch.setattr(adapter, "_probe_discover", AsyncMock(return_value=[]))
    monkeypatch.setattr(adapter, "_ensure_initialized", AsyncMock())
    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as client:
        adapter._handler = handler = MCPProtocolHandler(client, config)
        await adapter.discover_capabilities()
        assert list(adapter.tool_inventories[0].tools) == ["first"]
        await handler.send("hello")
        await adapter.refresh_tool_inventory()
        await adapter.refresh_tool_inventory()
        await adapter.close()

    assert (listings, notifications) == (2, 1)
    (inventory,) = adapter.tool_inventories
    assert list(inventory.tools) == ["replacement"]
    assert inventory.mcp is not None and inventory.mcp.changed
    assert inventory.completeness == "complete"


@pytest.mark.parametrize("modern", [True, False])
async def test_mcp_inventory_receives_dedicated_stream_notifications(modern, monkeypatch):
    from asyncio import Event, wait_for

    release, delivered = Event(), Event()
    declaration = {"tools": {"listChanged": True}}

    class Notices(httpx.AsyncByteStream):
        async def __aiter__(self):
            await release.wait()
            yield b'data: {"jsonrpc":"2.0","method":"notifications/tools/list_changed"}\n\n'
            delivered.set()

    def handle(request):
        if request.method == "GET":
            assert not modern
            assert request.headers["mcp-session-id"] == "session"
            return httpx.Response(
                200, stream=Notices(), headers={"content-type": "text/event-stream"}
            )
        body = json.loads(request.content)
        method = body["method"]
        reply = {"jsonrpc": "2.0", "id": body.get("id")}
        if method == "server/discover" and modern:
            result = {"supportedVersions": ["2026-07-28"], "capabilities": declaration}
        elif method == "initialize":
            result = {"protocolVersion": "2025-11-25", "capabilities": declaration}
            return httpx.Response(
                200, json={**reply, "result": result}, headers={"Mcp-Session-Id": "session"}
            )
        elif method == "subscriptions/listen":
            assert modern
            assert body["params"]["notifications"] == {"toolsListChanged": True}
            assert request.headers["mcp-method"] == method
            return httpx.Response(
                200, stream=Notices(), headers={"content-type": "text/event-stream"}
            )
        elif method == "tools/list":
            result = {"tools": [{"name": "new" if release.is_set() else "old"}]}
        else:
            return httpx.Response(200, json={**reply, "error": {"code": -32601}})
        return httpx.Response(200, json={**reply, "result": result})

    config = TargetConfig(url="https://mcp.example.com", protocol=ProtocolType.MCP)
    adapter = HttpAgentAdapter(config)
    monkeypatch.setattr(adapter, "_probe_discover", AsyncMock(return_value=[]))
    monkeypatch.setattr(adapter, "_ensure_initialized", AsyncMock())
    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as client:
        adapter._handler = MCPProtocolHandler(client, config)
        try:
            await adapter.discover_capabilities()
            assert list(adapter.tool_inventories[0].tools) == ["old"]
            release.set()
            await wait_for(delivered.wait(), timeout=1)
            await adapter.refresh_tool_inventory()
        finally:
            await adapter.close()
    assert list(adapter.tool_inventories[0].tools) == ["new"]
    assert adapter.tool_inventories[0].mcp.changed
