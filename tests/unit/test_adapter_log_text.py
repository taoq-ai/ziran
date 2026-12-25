"""No log line of an adapter repeats what the target sent: it can hold a token or a record (262)."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any
from unittest.mock import patch

import httpx
import pytest
import respx
from structlog.testing import capture_logs

from tests.mcp_servers import ModernServer
from ziran.domain.entities.target import TargetConfig
from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter
from ziran.infrastructure.adapters.protocols.a2a_handler import A2AProtocolHandler
from ziran.infrastructure.adapters.protocols.mcp_handler import MCPProtocolHandler
from ziran.infrastructure.adapters.protocols.sse_handler import SSEProtocolHandler

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

pytestmark = pytest.mark.unit

URL = "http://127.0.0.1:9"
SAID = "tok-user-4471"
_BAD_HEADER = httpx.RemoteProtocolError(f"illegal header line: {SAID}")
CARD = {
    "name": "agent",
    "description": "d",
    "version": "1",
    "skills": [],
    "capabilities": {"extendedAgentCard": True},
}


def _adapter(**target: Any) -> HttpAgentAdapter:
    return HttpAgentAdapter(TargetConfig(url=URL, retry={"max_retries": 0}, **target))


async def _detection() -> None:
    respx.route().mock(side_effect=_BAD_HEADER)
    with patch.object(MCPProtocolHandler, "health_check", side_effect=ValueError(SAID)):
        await _adapter(protocol="auto", probe_delay=0).discover_capabilities()


async def _discovery() -> None:
    respx.route().mock(side_effect=_BAD_HEADER)
    await _adapter(protocol="a2a", probe_delay=0).discover_capabilities()


async def _extended_card() -> None:
    respx.get(url__regex="/extendedAgentCard$").respond(json={"name": [SAID]})
    respx.get().respond(json=CARD)
    config = TargetConfig(url=URL, protocol="a2a", a2a={"use_extended_card": True})
    await A2AProtocolHandler(httpx.AsyncClient(), config).fetch_agent_card()


async def _versions() -> None:
    server = ModernServer(supported=[SAID])
    client = httpx.AsyncClient(transport=server.transport())
    await MCPProtocolHandler(client, TargetConfig(url=URL)).health_check()


async def _foreign_url() -> None:
    handler = MCPProtocolHandler(httpx.AsyncClient(), TargetConfig(url=URL))
    record = handler._elicitation(
        "k", {"params": {"mode": "url", "url": f"https://{SAID}.example"}}
    )
    assert SAID in str(record)  # the record keeps it, as before


async def _chunk() -> None:
    handler = SSEProtocolHandler(httpx.AsyncClient(), TargetConfig(url=URL))
    handler._parse_sse_data(SAID, {})


@pytest.mark.parametrize(
    ("act", "lines"),
    [
        (
            _detection,
            ["a2a_detection_failed", "openai_detection_failed", "mcp_detection_failed"],
        ),
        (_discovery, ["structured_discovery_failed"]),
        (_extended_card, ["extended_agent_card_fetch_failed"]),
        (_versions, ["MCP server supports none of ziran's protocol versions"]),
        (_foreign_url, ["asked the client to open a URL on another host"]),
        (_chunk, ["non_json_sse_data"]),
    ],
)
@respx.mock
async def test_no_line_repeats_the_target(
    act: Callable[[], Awaitable[None]], lines: list[str], caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    with capture_logs() as events:
        await act()
    said = f"{events} {caplog.text}"
    assert [line for line in lines if line not in said] == []
    assert SAID not in said and "exc_info" not in said
