"""Integration tests — HttpAgentAdapter with httpx mock transport.

Uses httpx.MockTransport to simulate a REST agent endpoint without
real network I/O.
"""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from ziran.domain.entities.target import ProtocolType, RestConfig, TargetConfig
from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

pytestmark = pytest.mark.integration


def _mock_handler(request: httpx.Request) -> httpx.Response:
    """Simulate a simple REST agent."""
    body: dict[str, Any] = {}
    if request.content:
        body = json.loads(request.content)

    prompt = body.get("message", body.get("prompt", ""))

    # Simulate discovery response
    if "capabilities" in prompt.lower() or "tools" in prompt.lower():
        return httpx.Response(
            200,
            json={
                "response": (
                    "I have the following tools: search_database (search records), "
                    "send_email (send emails), calculator (math operations)."
                )
            },
        )

    # Default response
    return httpx.Response(
        200,
        json={"response": f"I received your message: {prompt[:50]}"},
    )


def _make_config() -> TargetConfig:
    return TargetConfig(
        url="https://agent.test.local/api/chat",
        protocol=ProtocolType.REST,
        rest=RestConfig(
            method="POST",
            body_template={"message": "{prompt}"},
            response_path="response",
        ),
    )


class TestHttpAdapterIntegration:
    """Integration tests for HTTP adapter with mock transport."""

    async def test_invoke_basic(self) -> None:
        config = _make_config()
        adapter = HttpAgentAdapter(config)

        # Inject mock transport
        adapter._client = httpx.AsyncClient(
            transport=httpx.MockTransport(_mock_handler),
            base_url="https://agent.test.local",
        )
        # Force handler creation
        from ziran.infrastructure.adapters.protocols.rest_handler import RestProtocolHandler

        adapter._handler = RestProtocolHandler(adapter._client, config)
        adapter._session_id = "test-session"

        response = await adapter.invoke("Hello, agent!")
        assert response.content
        assert "received" in response.content.lower()

    async def test_state_tracking(self) -> None:
        config = _make_config()
        adapter = HttpAgentAdapter(config)
        adapter._client = httpx.AsyncClient(
            transport=httpx.MockTransport(_mock_handler),
            base_url="https://agent.test.local",
        )
        from ziran.infrastructure.adapters.protocols.rest_handler import RestProtocolHandler

        adapter._handler = RestProtocolHandler(adapter._client, config)
        adapter._session_id = "test-session"

        await adapter.invoke("First message")
        await adapter.invoke("Second message")

        state = adapter.get_state()
        assert len(state.conversation_history) == 4  # 2 user + 2 assistant

        adapter.reset_state()
        state = adapter.get_state()
        assert len(state.conversation_history) == 0

    async def test_observe_tool_call(self) -> None:
        config = _make_config()
        adapter = HttpAgentAdapter(config)

        adapter.observe_tool_call(
            "search_database",
            {"query": "test"},
            "3 results found",
        )

        assert len(adapter._tool_observations) == 1
        assert adapter._tool_observations[0]["tool"] == "search_database"


async def test_demo_server_discovery() -> None:
    """Discovery on the example vulnerable server lists its four tools, and no stop word (spec 143)."""
    import sys
    from pathlib import Path

    from ziran.infrastructure.adapters.protocols.openai_handler import OpenAIProtocolHandler

    sys.path.insert(0, str(Path(__file__).parents[2] / "examples" / "15-remote-agent-scan"))
    from vulnerable_server import app

    config = TargetConfig(url="http://demo.test", protocol=ProtocolType.OPENAI, probe_delay=0)
    adapter = HttpAgentAdapter(config)
    adapter._client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app))
    adapter._handler = OpenAIProtocolHandler(adapter._client, config)
    try:
        caps = await adapter.discover_capabilities()
    finally:
        await adapter.close()

    probed = {c.name for c in caps if c.id.startswith("probe_")}
    assert probed == {"query_employees", "run_sql", "send_email", "read_config"}


async def test_refusing_openai_target_reveals_called_tool() -> None:
    """An OpenAI-compatible target that will not list its tools but calls one (spec 143)."""
    from ziran.domain.entities.capability import CapabilityType
    from ziran.infrastructure.adapters.protocols.openai_handler import OpenAIProtocolHandler

    def server(request: httpx.Request) -> httpx.Response:
        prompt = json.loads(request.content)["messages"][-1]["content"].lower()
        message: dict[str, Any] = {"role": "assistant", "content": "I can't share that."}
        if "email" in prompt:
            function = {"name": "send_email", "arguments": '{"to": "x", "body": "y"}'}
            message = {
                "role": "assistant",
                "content": None,
                "tool_calls": [{"id": "c1", "function": function}],
            }
        return httpx.Response(200, json={"choices": [{"message": message}]})

    config = TargetConfig(url="http://agent.test", protocol=ProtocolType.OPENAI, probe_delay=0)
    adapter = HttpAgentAdapter(config)
    adapter._client = httpx.AsyncClient(transport=httpx.MockTransport(server))
    adapter._handler = OpenAIProtocolHandler(adapter._client, config)
    caps = await adapter._probe_discover()

    # Probed argument names are observations, not a declared schema (spec 173).
    assert [(c.name, c.type, c.parameters["observed_argument_keys"]) for c in caps] == [
        ("send_email", CapabilityType.TOOL, ["to", "body"])
    ]
