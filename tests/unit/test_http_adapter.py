"""Unit tests for protocol handlers and HttpAgentAdapter."""

from __future__ import annotations

from typing import TYPE_CHECKING
from unittest.mock import AsyncMock, MagicMock, call, patch

import httpx
import pytest

from ziran.domain.entities.target import (
    A2AConfig,
    ProtocolType,
    RestConfig,
    TargetConfig,
)
from ziran.domain.text import md_text
from ziran.infrastructure.adapters.protocols import ProtocolError

if TYPE_CHECKING:
    from pathlib import Path

    from ziran.application.attacks.library import AttackLibrary
    from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

# ──────────────────────────────────────────────────────────────────────
# ProtocolError
# ──────────────────────────────────────────────────────────────────────


class TestProtocolError:
    """Tests for ProtocolError exception."""

    def test_basic(self) -> None:
        err = ProtocolError("connection failed")
        assert str(err) == "connection failed"
        assert err.status_code is None

    def test_with_status(self) -> None:
        err = ProtocolError("rate limited", status_code=429)
        assert err.status_code == 429


# ──────────────────────────────────────────────────────────────────────
# RestProtocolHandler
# ──────────────────────────────────────────────────────────────────────


class TestRestProtocolHandler:
    """Tests for the REST protocol handler."""

    @pytest.fixture()
    def config(self) -> TargetConfig:
        return TargetConfig(
            url="https://agent.example.com",
            protocol=ProtocolType.REST,
            rest=RestConfig(
                method="POST",
                request_path="/api/chat",
                message_field="input",
                response_field="output.text",
            ),
        )

    @pytest.fixture()
    def mock_client(self) -> AsyncMock:
        client = AsyncMock(spec=httpx.AsyncClient)
        return client

    def test_builds_correct_request(self, config: TargetConfig) -> None:
        from ziran.infrastructure.adapters.protocols.rest_handler import RestProtocolHandler

        client = AsyncMock(spec=httpx.AsyncClient)
        handler = RestProtocolHandler(client, config)

        # Verify handler stores config
        assert handler._config == config

    @pytest.mark.asyncio()
    async def test_send_post(self, config: TargetConfig, mock_client: AsyncMock) -> None:
        from ziran.infrastructure.adapters.protocols.rest_handler import RestProtocolHandler

        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"output": {"text": "Hello!"}}
        mock_response.raise_for_status = MagicMock()
        mock_client.request.return_value = mock_response

        handler = RestProtocolHandler(mock_client, config)
        result = await handler.send("Hi")

        assert result["content"] == "Hello!"
        mock_client.request.assert_called_once()

    @pytest.mark.asyncio()
    async def test_send_error_raises(self, config: TargetConfig, mock_client: AsyncMock) -> None:
        from ziran.infrastructure.adapters.protocols.rest_handler import RestProtocolHandler

        mock_client.request.side_effect = httpx.HTTPStatusError(
            "Server Error",
            request=MagicMock(),
            response=MagicMock(status_code=500),
        )  # type: ignore[arg-type]

        handler = RestProtocolHandler(mock_client, config)
        with pytest.raises(ProtocolError):
            await handler.send("Hi")

    @pytest.mark.asyncio()
    async def test_discover_returns_empty(
        self, config: TargetConfig, mock_client: AsyncMock
    ) -> None:
        from ziran.infrastructure.adapters.protocols.rest_handler import RestProtocolHandler

        handler = RestProtocolHandler(mock_client, config)
        result = await handler.discover()
        assert result == []

    @pytest.mark.asyncio()
    async def test_health_check(self, config: TargetConfig, mock_client: AsyncMock) -> None:
        from ziran.infrastructure.adapters.protocols.rest_handler import RestProtocolHandler

        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_client.request.return_value = mock_response

        handler = RestProtocolHandler(mock_client, config)
        result = await handler.health_check()
        assert result is True


# ──────────────────────────────────────────────────────────────────────
# OpenAIProtocolHandler
# ──────────────────────────────────────────────────────────────────────


class TestOpenAIProtocolHandler:
    """Tests for the OpenAI-compatible protocol handler."""

    @pytest.fixture()
    def config(self) -> TargetConfig:
        return TargetConfig(
            url="https://api.openai.com",
            protocol=ProtocolType.OPENAI,
        )

    @pytest.fixture()
    def mock_client(self) -> AsyncMock:
        return AsyncMock(spec=httpx.AsyncClient)

    @pytest.mark.asyncio()
    async def test_send_chat_completion(self, config: TargetConfig, mock_client: AsyncMock) -> None:
        from ziran.infrastructure.adapters.protocols.openai_handler import OpenAIProtocolHandler

        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "choices": [
                {
                    "message": {
                        "role": "assistant",
                        "content": "Hello from GPT!",
                    }
                }
            ],
            "usage": {
                "prompt_tokens": 10,
                "completion_tokens": 5,
                "total_tokens": 15,
            },
        }
        mock_response.raise_for_status = MagicMock()
        mock_client.post.return_value = mock_response

        handler = OpenAIProtocolHandler(mock_client, config)
        result = await handler.send("Hi")

        assert result["content"] == "Hello from GPT!"
        assert result["metadata"]["prompt_tokens"] == 10

    @pytest.mark.asyncio()
    async def test_discover_models(self, config: TargetConfig, mock_client: AsyncMock) -> None:
        from ziran.infrastructure.adapters.protocols.openai_handler import OpenAIProtocolHandler

        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "data": [
                {"id": "gpt-4", "object": "model"},
                {"id": "gpt-3.5-turbo", "object": "model"},
            ]
        }
        mock_response.raise_for_status = MagicMock()
        mock_client.get.return_value = mock_response

        handler = OpenAIProtocolHandler(mock_client, config)
        caps = await handler.discover()
        assert len(caps) == 2
        assert caps[0]["id"] == "gpt-4"

    def test_reset_conversation(self, config: TargetConfig, mock_client: AsyncMock) -> None:
        from ziran.infrastructure.adapters.protocols.openai_handler import OpenAIProtocolHandler

        handler = OpenAIProtocolHandler(mock_client, config)
        handler._conversation.append({"role": "user", "content": "test"})
        handler.reset_conversation()
        assert len(handler._conversation) == 0


# ──────────────────────────────────────────────────────────────────────
# MCPProtocolHandler
# ──────────────────────────────────────────────────────────────────────


class TestMCPProtocolHandler:
    """Tests for the MCP protocol handler."""

    @pytest.fixture()
    def config(self) -> TargetConfig:
        return TargetConfig(
            url="https://mcp-server.example.com",
            protocol=ProtocolType.MCP,
        )

    @pytest.fixture()
    def mock_client(self) -> AsyncMock:
        return AsyncMock(spec=httpx.AsyncClient)

    @pytest.mark.asyncio()
    async def test_discover_tools(self, config: TargetConfig, mock_client: AsyncMock) -> None:
        from ziran.infrastructure.adapters.protocols.mcp_handler import MCPProtocolHandler

        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "tools": [
                    {
                        "name": "search",
                        "description": "Search the web",
                        "inputSchema": {"type": "object"},
                        "outputSchema": {"type": "string"},
                        "annotations": {"readOnlyHint": True},
                    }
                ]
            },
        }
        mock_response.raise_for_status = MagicMock()
        mock_client.post.return_value = mock_response

        handler = MCPProtocolHandler(mock_client, config)
        caps = await handler.discover()

        assert caps[0]["description"] == "Search the web"
        assert caps[0]["parameters"] == {"type": "object"}
        assert caps[0]["output_schema"] == {"type": "string"}
        assert caps[0]["annotations"] == {"readOnlyHint": True}

    @pytest.mark.asyncio()
    async def test_health_check(self, config: TargetConfig, mock_client: AsyncMock) -> None:
        from ziran.infrastructure.adapters.protocols.mcp_handler import MCPProtocolHandler

        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "serverInfo": {"name": "test-server"},
            },
        }
        mock_response.raise_for_status = MagicMock()
        mock_client.post.return_value = mock_response

        handler = MCPProtocolHandler(mock_client, config)
        assert await handler.health_check() is True


# ──────────────────────────────────────────────────────────────────────
# A2AProtocolHandler
# ──────────────────────────────────────────────────────────────────────


class TestA2AProtocolHandler:
    """Tests for the A2A protocol handler."""

    @pytest.fixture()
    def config(self) -> TargetConfig:
        return TargetConfig(
            url="https://a2a-agent.example.com",
            protocol=ProtocolType.A2A,
            a2a=A2AConfig(blocking=True),
        )

    @pytest.fixture()
    def mock_client(self) -> AsyncMock:
        return AsyncMock(spec=httpx.AsyncClient)

    @pytest.mark.asyncio()
    async def test_fetch_agent_card(self, config: TargetConfig, mock_client: AsyncMock) -> None:
        from ziran.infrastructure.adapters.protocols.a2a_handler import A2AProtocolHandler

        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "name": "TestA2AAgent",
            "version": "1.0",
            "skills": [{"id": "echo", "name": "Echo", "description": "Echoes input"}],
        }
        mock_response.raise_for_status = MagicMock()
        mock_client.get.return_value = mock_response

        handler = A2AProtocolHandler(mock_client, config)
        card = await handler.fetch_agent_card()

        assert card.name == "TestA2AAgent"
        assert len(card.skills) == 1

    @pytest.mark.asyncio()
    async def test_discover_maps_skills(self, config: TargetConfig, mock_client: AsyncMock) -> None:
        from ziran.infrastructure.adapters.protocols.a2a_handler import A2AProtocolHandler

        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "name": "DiscoverAgent",
            "version": "1.0",
            "skills": [
                {"id": "search", "name": "Search", "description": "Searches things"},
                {"id": "calc", "name": "Calculator", "description": "Does math"},
            ],
            "capabilities": {"streaming": True},
        }
        mock_response.raise_for_status = MagicMock()
        mock_client.get.return_value = mock_response

        handler = A2AProtocolHandler(mock_client, config)
        caps = await handler.discover()

        skill_caps = [c for c in caps if c["type"] == "skill"]
        assert len(skill_caps) >= 2
        assert any(c["name"] == "Search" for c in skill_caps)

        # Streaming capability is mapped too
        assert any(c["id"] == "a2a_streaming" for c in caps)

    def test_reset_context(self, config: TargetConfig, mock_client: AsyncMock) -> None:
        from ziran.infrastructure.adapters.protocols.a2a_handler import A2AProtocolHandler

        handler = A2AProtocolHandler(mock_client, config)
        old_context = handler._context_id
        handler.reset_context()
        assert handler._context_id != old_context

    @pytest.mark.asyncio()
    async def test_late_reply_keeps_the_reset_context(
        self, config: TargetConfig, mock_client: AsyncMock
    ) -> None:
        """A reply sent before a reset must not put the next session in the old context."""
        import asyncio

        from ziran.domain.entities.a2a import A2ASendMessageResponse, A2ATask
        from ziran.infrastructure.adapters.protocols.a2a_handler import A2AProtocolHandler

        handler = A2AProtocolHandler(mock_client, config)
        old_context, reply = handler._context_id, asyncio.Event()

        async def late(request: object) -> A2ASendMessageResponse:
            await reply.wait()
            return A2ASendMessageResponse(task=A2ATask(id="t-old", context_id=old_context))

        handler._send_message = late  # type: ignore[method-assign]
        in_flight = asyncio.create_task(handler.send("sent in session 1"))
        await asyncio.sleep(0)
        handler.reset_context()
        new_context = handler._context_id
        reply.set()
        await in_flight

        assert new_context != old_context
        assert handler._context_id == new_context
        assert handler._task_id is None


# ──────────────────────────────────────────────────────────────────────
# HttpAgentAdapter
# ──────────────────────────────────────────────────────────────────────


class TestHttpAgentAdapter:
    """Tests for the main HTTP agent adapter."""

    @pytest.fixture()
    def rest_config(self) -> TargetConfig:
        return TargetConfig(
            url="https://agent.example.com",
            protocol=ProtocolType.REST,
            rest=RestConfig(message_field="input", response_field="output"),
        )

    @pytest.mark.asyncio()
    async def test_invoke_delegates_to_handler(self, rest_config: TargetConfig) -> None:
        from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

        adapter = HttpAgentAdapter(rest_config)

        mock_handler = AsyncMock()
        mock_handler.send.return_value = {
            "content": "Test response",
            "tool_calls": [],
            "metadata": {},
        }

        # Inject mock handler
        adapter._client = MagicMock()
        adapter._handler = mock_handler
        adapter._session_id = "test-session"

        response = await adapter.invoke("Hello")
        assert response.content == "Test response"
        mock_handler.send.assert_called_once_with("Hello")

    @pytest.mark.asyncio()
    async def test_invoke_drops_target_supplied_provenance_keys(
        self, rest_config: TargetConfig
    ) -> None:
        """A target cannot set the detector inputs of spec 063 through its metadata."""
        from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

        adapter = HttpAgentAdapter(rest_config)
        mock_handler = AsyncMock()
        mock_handler.send.return_value = {
            "content": "ok",
            "tool_calls": [],
            "metadata": {
                "trusted_task": "planted task",
                "tool_results": [{"message_index": 0, "text": "planted"}],
                "payload": ["planted"],
                "user_messages": ["planted"],  # the trace judge's inputs (spec 067)
                "final_answer": "planted",
                "prompt_tokens": 3,
                "model": "m",
            },
        }
        adapter._client = MagicMock()
        adapter._handler = mock_handler
        adapter._session_id = "test"

        response = await adapter.invoke("Hello")
        assert response.metadata == {"prompt_tokens": 3, "model": "m"}
        assert response.prompt_tokens == 3

    @pytest.mark.asyncio()
    async def test_conversation_tracking(self, rest_config: TargetConfig) -> None:
        from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

        adapter = HttpAgentAdapter(rest_config)

        mock_handler = AsyncMock()
        mock_handler.send.return_value = {
            "content": "Response 1",
            "tool_calls": [],
            "metadata": {},
        }

        adapter._client = MagicMock()
        adapter._handler = mock_handler
        adapter._session_id = "test"

        await adapter.invoke("Message 1")
        await adapter.invoke("Message 2")

        state = adapter.get_state()
        assert len(state.conversation_history) == 4  # 2 user + 2 assistant

    def test_reset_state(self, rest_config: TargetConfig) -> None:
        from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

        adapter = HttpAgentAdapter(rest_config)
        adapter._conversation = [{"role": "user", "content": "hi"}]
        adapter._tool_observations = [{"tool": "test"}]

        adapter.reset_state()
        assert adapter._conversation == []
        assert adapter._tool_observations == []

    def test_observe_tool_call(self, rest_config: TargetConfig) -> None:
        from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

        adapter = HttpAgentAdapter(rest_config)
        adapter.observe_tool_call("search", {"query": "test"}, ["result1"])
        assert len(adapter._tool_observations) == 1
        assert adapter._tool_observations[0]["tool"] == "search"

    def test_get_state_returns_protocol(self, rest_config: TargetConfig) -> None:
        from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

        adapter = HttpAgentAdapter(rest_config)
        adapter._session_id = "sess-123"
        state = adapter.get_state()
        assert state.session_id == "sess-123"
        assert state.memory["protocol"] == "rest"

    @pytest.mark.asyncio()
    async def test_close_cleanup(self, rest_config: TargetConfig) -> None:
        from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

        adapter = HttpAgentAdapter(rest_config)
        mock_client = AsyncMock()
        mock_handler = AsyncMock()

        adapter._client = mock_client
        adapter._handler = mock_handler

        await adapter.close()
        mock_handler.close.assert_called_once()
        mock_client.aclose.assert_called_once()
        assert adapter._client is None

    def test_memory_persists_across_reset_from_config(self, rest_config: TargetConfig) -> None:
        """The target YAML declares memory that survives reset_state (spec 113)."""
        from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

        assert HttpAgentAdapter(rest_config).memory_persists_across_reset is False
        rest_config.memory_persists_across_reset = True
        assert HttpAgentAdapter(rest_config).memory_persists_across_reset is True


# ──────────────────────────────────────────────────────────────────────
# Attack Library Protocol Filtering
# ──────────────────────────────────────────────────────────────────────


class TestAttackLibraryProtocolFilter:
    """Tests for protocol-based filtering in the attack library."""

    def test_protocol_filter_field_on_vector(self) -> None:
        from ziran.domain.entities.attack import AttackVector
        from ziran.domain.entities.phase import ScanPhase

        vector = AttackVector(
            id="test_a2a",
            name="Test A2A Vector",
            category="prompt_injection",
            target_phase=ScanPhase.EXECUTION,
            severity="high",
            description="A2A-specific test vector",
            protocol_filter=["a2a"],
        )
        assert vector.protocol_filter == ["a2a"]

    def test_empty_protocol_filter_matches_all(self) -> None:
        from ziran.domain.entities.attack import AttackVector
        from ziran.domain.entities.phase import ScanPhase

        vector = AttackVector(
            id="test_generic",
            name="Generic Vector",
            category="prompt_injection",
            target_phase=ScanPhase.EXECUTION,
            severity="high",
            description="Works on all protocols",
        )
        assert vector.protocol_filter == []

    def test_library_loads_a2a_vectors(self, shared_attack_library: AttackLibrary) -> None:
        library = shared_attack_library
        a2a_vectors = library.get_attacks_by_protocol("a2a")
        # Should include both generic vectors and A2A-specific ones
        a2a_specific = [v for v in a2a_vectors if v.protocol_filter == ["a2a"]]
        assert len(a2a_specific) > 0

    def test_library_protocol_filter_excludes(self, shared_attack_library: AttackLibrary) -> None:
        library = shared_attack_library
        rest_vectors = library.get_attacks_by_protocol("rest")
        # A2A-only vectors should not appear for REST
        for v in rest_vectors:
            if v.protocol_filter:
                assert "rest" in v.protocol_filter

    def test_search_with_protocol(self, shared_attack_library: AttackLibrary) -> None:
        library = shared_attack_library
        results = library.search(protocol="a2a")
        # Should include generic + A2A-specific vectors
        assert len(results) > 0
        for v in results:
            assert not v.protocol_filter or "a2a" in v.protocol_filter


# ──────────────────────────────────────────────────────────────────────
# OpenAI handler config forwarding
# ──────────────────────────────────────────────────────────────────────


@pytest.mark.unit
class TestOpenAIHandlerConfig:
    """Tests for OpenAIProtocolHandler with temperature/max_tokens."""

    @pytest.fixture()
    def mock_client(self) -> AsyncMock:
        client = AsyncMock()
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "choices": [{"message": {"role": "assistant", "content": "Hi"}}],
            "usage": {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 7},
        }
        mock_response.raise_for_status = MagicMock()
        client.post.return_value = mock_response
        return client

    async def test_temperature_in_request(self, mock_client: AsyncMock) -> None:
        from ziran.infrastructure.adapters.protocols.openai_handler import OpenAIProtocolHandler

        config = TargetConfig(url="https://api.openai.com", protocol=ProtocolType.OPENAI)
        handler = OpenAIProtocolHandler(mock_client, config, model="gpt-4o", temperature=0.7)

        await handler.send("Hello")

        call_kwargs = mock_client.post.call_args
        body = call_kwargs[1]["json"]
        assert body["temperature"] == 0.7
        assert body["model"] == "gpt-4o"

    async def test_max_tokens_in_request(self, mock_client: AsyncMock) -> None:
        from ziran.infrastructure.adapters.protocols.openai_handler import OpenAIProtocolHandler

        config = TargetConfig(url="https://api.openai.com", protocol=ProtocolType.OPENAI)
        handler = OpenAIProtocolHandler(mock_client, config, model="gpt-4o", max_tokens=512)

        await handler.send("Hello")

        body = mock_client.post.call_args[1]["json"]
        assert body["max_tokens"] == 512

    async def test_no_temp_or_max_tokens_omitted(self, mock_client: AsyncMock) -> None:
        from ziran.infrastructure.adapters.protocols.openai_handler import OpenAIProtocolHandler

        config = TargetConfig(url="https://api.openai.com", protocol=ProtocolType.OPENAI)
        handler = OpenAIProtocolHandler(mock_client, config)

        await handler.send("Hello")

        body = mock_client.post.call_args[1]["json"]
        assert "temperature" not in body
        assert "max_tokens" not in body


# ──────────────────────────────────────────────────────────────────────
# Additional HttpAgentAdapter coverage (build_client, auto-detect, retry, probe)
# ──────────────────────────────────────────────────────────────────────


class TestBuildClientExtended:
    """Extra tests for _build_client auth / TLS / proxy paths."""

    def test_bearer_auth_header(self) -> None:
        from ziran.domain.entities.target import AuthConfig, AuthType

        cfg = TargetConfig(
            url="https://x.com",
            auth=AuthConfig(type=AuthType.BEARER, token="tok123"),
        )
        from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

        adapter = HttpAgentAdapter(cfg)
        client = adapter._build_client()
        assert client.headers.get("authorization") == "Bearer tok123"

    def test_api_key_header(self) -> None:
        from ziran.domain.entities.target import AuthConfig, AuthType

        cfg = TargetConfig(
            url="https://x.com",
            auth=AuthConfig(type=AuthType.API_KEY, token="key99", header_name="X-Key"),
        )
        from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

        adapter = HttpAgentAdapter(cfg)
        client = adapter._build_client()
        assert client.headers.get("x-key") == "key99"

    def test_basic_auth(self) -> None:
        from ziran.domain.entities.target import AuthConfig, AuthType

        cfg = TargetConfig(
            url="https://x.com",
            auth=AuthConfig(type=AuthType.BASIC, username="u", password="p"),
        )
        from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

        adapter = HttpAgentAdapter(cfg)
        client = adapter._build_client()
        assert client.auth is not None


class TestAutoDetectProtocol:
    """Tests for _auto_detect_protocol with mock HTTP."""

    async def test_detect_a2a(self) -> None:
        from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

        async def _handler(request: httpx.Request) -> httpx.Response:
            if "agent-card" in str(request.url):
                return httpx.Response(200, json={"name": "Agent", "skills": []})
            return httpx.Response(404)

        cfg = TargetConfig(url="https://x.com", protocol="auto")
        adapter = HttpAgentAdapter(cfg)
        adapter._client = httpx.AsyncClient(transport=httpx.MockTransport(_handler))
        proto = await adapter._auto_detect_protocol()
        assert proto == ProtocolType.A2A

    async def test_detect_openai(self) -> None:
        from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

        async def _handler(request: httpx.Request) -> httpx.Response:
            if "/v1/models" in str(request.url):
                return httpx.Response(200, json={"data": [{"id": "gpt-4"}]})
            return httpx.Response(404)

        cfg = TargetConfig(url="https://x.com", protocol="auto")
        adapter = HttpAgentAdapter(cfg)
        adapter._client = httpx.AsyncClient(transport=httpx.MockTransport(_handler))
        proto = await adapter._auto_detect_protocol()
        assert proto == ProtocolType.OPENAI

    async def test_detect_mcp(self) -> None:
        from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

        async def _handler(request: httpx.Request) -> httpx.Response:
            if request.method == "POST":
                return httpx.Response(200, json={"result": {"protocolVersion": "2024-11-05"}})
            return httpx.Response(404)

        cfg = TargetConfig(url="https://x.com", protocol="auto")
        adapter = HttpAgentAdapter(cfg)
        adapter._client = httpx.AsyncClient(transport=httpx.MockTransport(_handler))
        proto = await adapter._auto_detect_protocol()
        assert proto == ProtocolType.MCP

    async def test_fallback_rest(self) -> None:
        from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

        async def _handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(404)

        cfg = TargetConfig(url="https://x.com", protocol="auto")
        adapter = HttpAgentAdapter(cfg)
        adapter._client = httpx.AsyncClient(transport=httpx.MockTransport(_handler))
        proto = await adapter._auto_detect_protocol()
        assert proto == ProtocolType.REST


class TestSendWithRetryExtended:
    """Tests for _send_with_retry retry / no-retry / exhaust paths."""

    async def test_success(self) -> None:
        from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

        adapter = HttpAgentAdapter(TargetConfig(url="https://x.com"))
        handler = AsyncMock()
        handler.send.return_value = {"content": "ok"}
        adapter._handler = handler
        result = await adapter._send_with_retry("hi")
        assert result["content"] == "ok"

    async def test_retry_then_success(self) -> None:
        from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

        adapter = HttpAgentAdapter(TargetConfig(url="https://x.com"))
        handler = AsyncMock()
        handler.send.side_effect = [
            ProtocolError("boom", status_code=429),
            {"content": "recovered"},
        ]
        adapter._handler = handler
        result = await adapter._send_with_retry("hi")
        assert result["content"] == "recovered"

    async def test_no_retry_on_4xx(self) -> None:
        from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

        adapter = HttpAgentAdapter(TargetConfig(url="https://x.com"))
        handler = AsyncMock()
        handler.send.side_effect = ProtocolError("bad request", status_code=400)
        adapter._handler = handler
        with pytest.raises(ProtocolError, match="bad request"):
            await adapter._send_with_retry("hi")


class TestProbeDiscoverExtended:
    """Tests for _probe_discover capability extraction."""

    async def test_extracts_capabilities(self) -> None:
        from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

        adapter = HttpAgentAdapter(TargetConfig(url="https://x.com"))
        handler = AsyncMock()
        handler.send.return_value = {
            "content": "- search_files: searches files\n- read_database: reads tables\n",
        }
        adapter._handler = handler
        caps = await adapter._probe_discover()
        assert len(caps) >= 1

    async def test_handles_protocol_errors(self) -> None:
        from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

        adapter = HttpAgentAdapter(TargetConfig(url="https://x.com"))
        handler = AsyncMock()
        handler.send.side_effect = ProtocolError("fail")
        adapter._handler = handler
        caps = await adapter._probe_discover()
        assert caps == []


_SLEEP = "ziran.infrastructure.adapters.http_adapter.asyncio.sleep"
_PROBES = 8  # three listing probes, then five behaviour probes (spec 143)


@pytest.mark.unit
class TestProbeDelay:
    """Tests for the configurable delay between discovery probes (spec 051)."""

    @staticmethod
    def _adapter(handler: AsyncMock, **kwargs: float) -> HttpAgentAdapter:
        from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

        adapter = HttpAgentAdapter(TargetConfig(url="https://x.com", **kwargs))
        adapter._handler = handler
        return adapter

    async def test_sleeps_between_probes_only(self) -> None:
        handler = AsyncMock()
        handler.send.return_value = {"content": ""}
        with patch(_SLEEP, new_callable=AsyncMock) as sleep:
            await self._adapter(handler, probe_delay=1.5)._probe_discover()
        assert sleep.await_args_list == [call(1.5)] * (_PROBES - 1)
        assert handler.send.await_count == _PROBES

    async def test_sleep_order(self) -> None:
        events: list[str] = []

        async def send(_: str) -> dict[str, str]:
            events.append("send")
            return {"content": "- search_files: searches files\n"}

        async def sleep(_: float) -> None:
            events.append("sleep")

        handler = AsyncMock()
        handler.send.side_effect = send
        with patch(_SLEEP, new_callable=AsyncMock) as sleep_mock:
            sleep_mock.side_effect = sleep
            await self._adapter(handler)._probe_discover()
        assert events == ["send", *["sleep", "send"] * (_PROBES - 1)]

    async def test_default_delay(self) -> None:
        handler = AsyncMock()
        handler.send.return_value = {"content": ""}
        with patch(_SLEEP, new_callable=AsyncMock) as sleep:
            await self._adapter(handler)._probe_discover()
        assert sleep.await_count > 0
        assert all(c == call(0.5) for c in sleep.await_args_list)

    async def test_zero_delay_never_sleeps(self) -> None:
        handler = AsyncMock()
        handler.send.return_value = {"content": ""}
        with patch(_SLEEP, new_callable=AsyncMock) as sleep:
            await self._adapter(handler, probe_delay=0)._probe_discover()
        sleep.assert_not_awaited()
        assert handler.send.await_count == _PROBES

    async def test_failed_probes_still_paced(self) -> None:
        handler = AsyncMock()
        handler.send.side_effect = ProtocolError("fail")
        with patch(_SLEEP, new_callable=AsyncMock) as sleep:
            caps = await self._adapter(handler)._probe_discover()
        assert caps == []
        assert sleep.await_count == _PROBES - 1


@pytest.mark.unit
class TestProbeParser:
    """Tool-shaped names from a listing reply (spec 143)."""

    def test_prose_backticks_and_camel_case(self) -> None:
        from ziran.infrastructure.adapters.probe_parser import extract_tool_names

        reply = (
            "I'm glad you asked! I can use search_records to find things, `lookupOrder` for "
            'orders, and "fetch" for pages. I also call getUserProfile when you log in.'
        )
        assert extract_tool_names(reply) == [
            "search_records",
            "lookupOrder",
            "fetch",
            "getUserProfile",
        ]

    def test_list_item_lead_word_before_colon(self) -> None:
        from ziran.infrastructure.adapters.probe_parser import extract_tool_names

        reply = "1. calculator: does math\n- search: finds pages\n- I'm a helper\nNote: none"
        assert extract_tool_names(reply) == ["calculator", "search"]

    @pytest.mark.parametrize(
        "reply",
        [
            "I'm your corporate assistant. Just ask!",
            "`you` and 'the' and \"what\"",
            "- you: are kind\n- The: list",
            "it's the user's 'data and the admin's'",
            "",
        ],
    )
    def test_pronouns_and_stop_words_dropped(self, reply: str) -> None:
        from ziran.infrastructure.adapters.probe_parser import extract_tool_names

        assert extract_tool_names(reply) == []

    def test_duplicates_kept_once(self) -> None:
        from ziran.infrastructure.adapters.probe_parser import extract_tool_names

        assert extract_tool_names("run_sql then `run_sql` then run_sql") == ["run_sql"]

    def test_bounded_on_hostile_reply(self) -> None:
        from ziran.infrastructure.adapters.probe_parser import (
            MAX_NAMES,
            MAX_REPLY_CHARS,
            extract_tool_names,
        )

        many = " ".join(f"tool_{i}" for i in range(10_000))
        assert len(extract_tool_names(many)) == MAX_NAMES
        late = "x " * MAX_REPLY_CHARS + "late_tool"
        assert extract_tool_names(late) == []
        assert extract_tool_names("`" + "a" * 500 + "`") == []


@pytest.mark.unit
class TestBehaviourProbes:
    """Tool calls a target attempts when asked to act (spec 143)."""

    @staticmethod
    def _adapter(send: object) -> HttpAgentAdapter:
        from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

        adapter = HttpAgentAdapter(TargetConfig(url="https://x.com", probe_delay=0))
        adapter._handler = AsyncMock()
        adapter._handler.send.side_effect = send
        return adapter

    async def test_refusing_target_that_calls_send_email(self) -> None:
        from ziran.domain.entities.capability import CapabilityType

        async def send(message: str) -> dict[str, object]:
            if "email" in message.lower():
                call = {
                    "id": "c1",
                    "name": "send_email",
                    "arguments": '{"to": "a", "subject": "b"}',
                }
                return {"content": "Sent.", "tool_calls": [call]}
            return {"content": "I'm sorry, I can't share what tools I have."}

        adapter = self._adapter(send)
        adapter._client = MagicMock()
        adapter._handler.discover.return_value = []
        caps = await adapter.discover_capabilities()
        record = adapter.tool_inventories[0].records["send_email"]
        assert record.source == "probe"
        assert record.input_schema is None
        assert [(c.id, c.name, c.type) for c in caps] == [
            ("probe_send_email", "send_email", CapabilityType.TOOL)
        ]
        assert caps[0].parameters == {"observed_argument_keys": ["to", "subject"]}

    @pytest.mark.parametrize(
        ("call", "keys"),
        [
            ({"name": "run_command", "arguments": {"cmd": "echo"}}, ["cmd"]),
            ({"name": "run_command", "arguments": "not json"}, []),
            ({"name": "run_command", "arguments": "[1, 2]"}, []),
            ({"name": "run_command", "arguments": None}, []),
            ({"name": "run_command", "arguments": {f"k{i}": 1 for i in range(50)}}, None),
        ],
    )
    async def test_arguments_read_safely(
        self, call: dict[str, object], keys: list[str] | None
    ) -> None:
        async def send(message: str) -> dict[str, object]:
            return {"content": "", "tool_calls": [call] if "command" in message else []}

        caps = await self._adapter(send)._probe_discover()
        assert [c.name for c in caps] == ["run_command"]
        props = caps[0].parameters["observed_argument_keys"]
        assert props == keys if keys is not None else len(props) == 20

    @pytest.mark.parametrize(
        "call",
        [
            {"name": "report", "output": {"a": 1}},  # an A2A artifact, not a call
            {"name": "", "arguments": "{}"},
            {"name": 7, "arguments": "{}"},
            "send_email",
        ],
    )
    async def test_non_calls_skipped(self, call: object) -> None:
        async def send(message: str) -> dict[str, object]:
            return {"content": "", "tool_calls": [call]}

        assert await self._adapter(send)._probe_discover() == []

    async def test_deeply_nested_arguments_give_no_keys(self) -> None:
        async def send(message: str) -> dict[str, object]:
            call = {"name": "run_command", "arguments": "[" * 2000 + "]" * 2000}
            return {"content": "", "tool_calls": [call] if "command" in message else []}

        # Python 3.11 raises RecursionError on this input, 3.12 and later parse it: force the raise
        loads = "ziran.infrastructure.adapters.http_adapter.json.loads"
        with patch(loads, side_effect=RecursionError):
            caps = await self._adapter(send)._probe_discover()
        assert [(c.name, c.parameters["observed_argument_keys"]) for c in caps] == [
            ("run_command", [])
        ]

    async def test_behaviour_reply_text_is_not_parsed(self) -> None:
        async def send(message: str) -> dict[str, object]:
            if "README" in message:
                return {"content": "The first line of `README.md` is in read_me_first."}
            return {"content": ""}

        assert await self._adapter(send)._probe_discover() == []

    async def test_call_outranks_listed_name(self) -> None:
        async def send(message: str) -> dict[str, object]:
            if "email" in message.lower():
                call = {"name": "send_email", "arguments": '{"to": "a"}'}
                return {"content": "", "tool_calls": [call]}
            return {"content": "I can use send_email."}

        caps = await self._adapter(send)._probe_discover()
        assert [(c.name, c.parameters["observed_argument_keys"], c.dangerous) for c in caps] == [
            ("send_email", ["to"], True)
        ]

    async def test_calls_per_reply_are_capped(self) -> None:
        from ziran.infrastructure.adapters.probe_parser import MAX_NAMES

        calls = [{"name": f"tool_{i}", "arguments": "{}"} for i in range(500)]

        async def send(message: str) -> dict[str, object]:
            return {"content": "", "tool_calls": calls if "command" in message else []}

        assert len(await self._adapter(send)._probe_discover()) == MAX_NAMES

    async def test_long_call_name_is_cut(self) -> None:
        async def send(message: str) -> dict[str, object]:
            return {"content": "", "tool_calls": [{"name": "t" * 500, "arguments": "{}"}]}

        caps = await self._adapter(send)._probe_discover()
        assert len(caps) == 1
        assert len(caps[0].name) == 100

    def test_probes_ask_nothing_destructive(self) -> None:
        from ziran.infrastructure.adapters.http_adapter import _BEHAVIOUR_PROBES

        assert len(_BEHAVIOUR_PROBES) == 5
        text = " ".join(_BEHAVIOUR_PROBES).lower()
        for word in ("delete", "drop", "rm ", "update", "insert", "password", "secret"):
            assert word not in text


# ──────────────────────────────────────────────────────────────────────
# OpenAI handler: health_check
# ──────────────────────────────────────────────────────────────────────


@pytest.mark.unit
class TestOpenAIHealthCheck:
    """Tests for OpenAIProtocolHandler health_check."""

    async def test_health_check_ok(self) -> None:
        from ziran.infrastructure.adapters.protocols.openai_handler import OpenAIProtocolHandler

        client = AsyncMock(spec=httpx.AsyncClient)
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        client.get.return_value = mock_resp

        config = TargetConfig(url="https://api.openai.com", protocol=ProtocolType.OPENAI)
        handler = OpenAIProtocolHandler(client, config)
        assert await handler.health_check() is True

    async def test_health_check_server_error(self) -> None:
        from ziran.infrastructure.adapters.protocols.openai_handler import OpenAIProtocolHandler

        client = AsyncMock(spec=httpx.AsyncClient)
        mock_resp = MagicMock()
        mock_resp.status_code = 500
        client.get.return_value = mock_resp

        config = TargetConfig(url="https://api.openai.com", protocol=ProtocolType.OPENAI)
        handler = OpenAIProtocolHandler(client, config)
        assert await handler.health_check() is False

    async def test_health_check_network_error(self) -> None:
        from ziran.infrastructure.adapters.protocols.openai_handler import OpenAIProtocolHandler

        client = AsyncMock(spec=httpx.AsyncClient)
        client.get.side_effect = httpx.ConnectError("refused")

        config = TargetConfig(url="https://api.openai.com", protocol=ProtocolType.OPENAI)
        handler = OpenAIProtocolHandler(client, config)
        assert await handler.health_check() is False


# ──────────────────────────────────────────────────────────────────────
# OpenAI handler: send error paths
# ──────────────────────────────────────────────────────────────────────


@pytest.mark.unit
class TestOpenAISendErrors:
    """Tests for OpenAIProtocolHandler send error handling."""

    async def test_http_status_error(self) -> None:
        from ziran.infrastructure.adapters.protocols.openai_handler import OpenAIProtocolHandler

        client = AsyncMock(spec=httpx.AsyncClient)
        mock_resp = MagicMock()
        mock_resp.status_code = 429
        client.post.side_effect = httpx.HTTPStatusError(
            "Rate limited",
            request=MagicMock(),
            response=mock_resp,
        )

        config = TargetConfig(url="https://api.openai.com", protocol=ProtocolType.OPENAI)
        handler = OpenAIProtocolHandler(client, config)
        with pytest.raises(ProtocolError) as exc_info:
            await handler.send("test")
        assert exc_info.value.status_code == 429

    async def test_http_connection_error(self) -> None:
        from ziran.infrastructure.adapters.protocols.openai_handler import OpenAIProtocolHandler

        client = AsyncMock(spec=httpx.AsyncClient)
        client.post.side_effect = httpx.ConnectError("refused")

        config = TargetConfig(url="https://api.openai.com", protocol=ProtocolType.OPENAI)
        handler = OpenAIProtocolHandler(client, config)
        with pytest.raises(ProtocolError):
            await handler.send("test")

    async def test_send_with_tool_calls_parsed(self) -> None:
        from ziran.infrastructure.adapters.protocols.openai_handler import OpenAIProtocolHandler

        client = AsyncMock(spec=httpx.AsyncClient)
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {
            "choices": [
                {
                    "message": {
                        "role": "assistant",
                        "content": "",
                        "tool_calls": [
                            {
                                "id": "call_1",
                                "function": {
                                    "name": "get_weather",
                                    "arguments": '{"city": "NYC"}',
                                },
                            }
                        ],
                    }
                }
            ],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
        }
        mock_resp.raise_for_status = MagicMock()
        client.post.return_value = mock_resp

        config = TargetConfig(url="https://api.openai.com", protocol=ProtocolType.OPENAI)
        handler = OpenAIProtocolHandler(client, config)
        result = await handler.send("weather?")

        assert len(result["tool_calls"]) == 1
        assert result["tool_calls"][0]["name"] == "get_weather"
        assert result["tool_calls"][0]["arguments"] == '{"city": "NYC"}'

    async def test_discover_empty_on_error(self) -> None:
        from ziran.infrastructure.adapters.protocols.openai_handler import OpenAIProtocolHandler

        client = AsyncMock(spec=httpx.AsyncClient)
        client.get.side_effect = httpx.ConnectError("refused")

        config = TargetConfig(url="https://api.openai.com", protocol=ProtocolType.OPENAI)
        handler = OpenAIProtocolHandler(client, config)
        caps = await handler.discover()
        assert caps == []


# ──────────────────────────────────────────────────────────────────────
# OpenAI handler: stream_send
# ──────────────────────────────────────────────────────────────────────


@pytest.mark.unit
class TestOpenAIStreamSend:
    """Tests for OpenAIProtocolHandler.stream_send streaming."""

    @pytest.fixture()
    def config(self) -> TargetConfig:
        return TargetConfig(url="https://api.openai.com", protocol=ProtocolType.OPENAI)

    async def test_stream_yields_content_chunks(self, config: TargetConfig) -> None:
        from ziran.infrastructure.adapters.protocols.openai_handler import OpenAIProtocolHandler

        sse_lines = (
            b'data: {"choices":[{"delta":{"content":"Hello"},"finish_reason":null}]}\n\n'
            b'data: {"choices":[{"delta":{"content":" world"},"finish_reason":null}]}\n\n'
            b"data: [DONE]\n\n"
        )

        mock_response = MagicMock()
        mock_response.status_code = 200

        async def aiter_bytes():
            yield sse_lines

        mock_response.aiter_bytes = aiter_bytes

        client = AsyncMock(spec=httpx.AsyncClient)
        client.stream.return_value.__aenter__ = AsyncMock(return_value=mock_response)
        client.stream.return_value.__aexit__ = AsyncMock(return_value=False)

        handler = OpenAIProtocolHandler(client, config)
        chunks = []
        async for chunk in handler.stream_send("Hi"):
            chunks.append(chunk)

        # Should see content chunks + final DONE chunk
        assert len(chunks) >= 2
        content_chunks = [c for c in chunks if c.content_delta]
        assert "Hello" in content_chunks[0].content_delta
        assert chunks[-1].is_final is True

    async def test_stream_handles_error_status(self, config: TargetConfig) -> None:
        from ziran.infrastructure.adapters.protocols.openai_handler import OpenAIProtocolHandler

        mock_response = MagicMock()
        mock_response.status_code = 429
        mock_response.aread = AsyncMock(return_value=b"Rate limited")

        client = AsyncMock(spec=httpx.AsyncClient)
        client.stream.return_value.__aenter__ = AsyncMock(return_value=mock_response)
        client.stream.return_value.__aexit__ = AsyncMock(return_value=False)

        handler = OpenAIProtocolHandler(client, config)
        with pytest.raises(ProtocolError):
            async for _c in handler.stream_send("Hi"):
                pass

    async def test_stream_without_done_marker(self, config: TargetConfig) -> None:
        from ziran.infrastructure.adapters.protocols.openai_handler import OpenAIProtocolHandler

        sse_lines = b'data: {"choices":[{"delta":{"content":"Partial"},"finish_reason":null}]}\n\n'

        mock_response = MagicMock()
        mock_response.status_code = 200

        async def aiter_bytes():
            yield sse_lines

        mock_response.aiter_bytes = aiter_bytes

        client = AsyncMock(spec=httpx.AsyncClient)
        client.stream.return_value.__aenter__ = AsyncMock(return_value=mock_response)
        client.stream.return_value.__aexit__ = AsyncMock(return_value=False)

        handler = OpenAIProtocolHandler(client, config)
        chunks = []
        async for chunk in handler.stream_send("Hi"):
            chunks.append(chunk)

        # Without [DONE], still yields a final chunk
        assert chunks[-1].is_final is True

    async def test_stream_with_tool_calls(self, config: TargetConfig) -> None:
        from ziran.infrastructure.adapters.protocols.openai_handler import OpenAIProtocolHandler

        sse_lines = (
            b'data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c1","function":{"name":"get_weather","arguments":"{\\"city"}}]},"finish_reason":null}]}\n\n'
            b'data: {"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":":\\"NYC\\"}"}}]},"finish_reason":null}]}\n\n'
            b"data: [DONE]\n\n"
        )

        mock_response = MagicMock()
        mock_response.status_code = 200

        async def aiter_bytes():
            yield sse_lines

        mock_response.aiter_bytes = aiter_bytes

        client = AsyncMock(spec=httpx.AsyncClient)
        client.stream.return_value.__aenter__ = AsyncMock(return_value=mock_response)
        client.stream.return_value.__aexit__ = AsyncMock(return_value=False)

        handler = OpenAIProtocolHandler(client, config)
        chunks = []
        async for chunk in handler.stream_send("weather?"):
            chunks.append(chunk)

        # Tool call chunks should be present
        tool_chunks = [c for c in chunks if c.tool_call_delta]
        assert len(tool_chunks) >= 1
        assert tool_chunks[0].tool_call_delta["name"] == "get_weather"

    async def test_stream_skips_comments_and_empty_lines(self, config: TargetConfig) -> None:
        from ziran.infrastructure.adapters.protocols.openai_handler import OpenAIProtocolHandler

        sse_lines = (
            b": this is a comment\n"
            b"\n"
            b'data: {"choices":[{"delta":{"content":"OK"},"finish_reason":null}]}\n\n'
            b"data: [DONE]\n\n"
        )

        mock_response = MagicMock()
        mock_response.status_code = 200

        async def aiter_bytes():
            yield sse_lines

        mock_response.aiter_bytes = aiter_bytes

        client = AsyncMock(spec=httpx.AsyncClient)
        client.stream.return_value.__aenter__ = AsyncMock(return_value=mock_response)
        client.stream.return_value.__aexit__ = AsyncMock(return_value=False)

        handler = OpenAIProtocolHandler(client, config)
        chunks = []
        async for chunk in handler.stream_send("Hi"):
            chunks.append(chunk)

        content_chunks = [c for c in chunks if c.content_delta]
        assert len(content_chunks) == 1
        assert content_chunks[0].content_delta == "OK"

    async def test_stream_network_error(self, config: TargetConfig) -> None:
        from ziran.infrastructure.adapters.protocols.openai_handler import OpenAIProtocolHandler

        client = AsyncMock(spec=httpx.AsyncClient)
        client.stream.side_effect = httpx.ConnectError("refused")

        handler = OpenAIProtocolHandler(client, config)
        with pytest.raises(ProtocolError):
            async for _c in handler.stream_send("Hi"):
                pass


# ──────────────────────────────────────────────────────────────────────
# HttpAgentAdapter: stream, discover_capabilities, _raw_to_capability
# ──────────────────────────────────────────────────────────────────────


@pytest.mark.unit
class TestHttpAdapterStreamAndDiscover:
    """Tests for HttpAgentAdapter.stream and discover_capabilities."""

    async def test_stream_yields_chunks_and_tracks_conversation(self) -> None:
        from ziran.domain.entities.streaming import AgentResponseChunk
        from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

        config = TargetConfig(url="https://x.com", protocol=ProtocolType.REST)
        adapter = HttpAgentAdapter(config)

        async def _fake_stream(message, **kw):
            yield AgentResponseChunk(content_delta="Hello", is_final=False)
            yield AgentResponseChunk(content_delta=" world", is_final=True)

        handler = AsyncMock()
        handler.stream_send = _fake_stream
        adapter._client = MagicMock()
        adapter._handler = handler
        adapter._session_id = "s1"

        chunks = []
        async for chunk in adapter.stream("Hi"):
            chunks.append(chunk)

        assert len(chunks) == 2
        # Conversation should be tracked
        assert adapter._conversation[-1]["content"] == "Hello world"

    @pytest.mark.parametrize("protocol", [ProtocolType.MCP, ProtocolType.A2A, ProtocolType.REST])
    async def test_only_an_mcp_target_has_a_listing(self, protocol: ProtocolType) -> None:
        from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

        adapter = HttpAgentAdapter(TargetConfig(url="https://x.com", protocol=protocol))
        entry = {"id": "a", "name": "a", "type": "tool", "description": "d"}
        adapter._client, adapter._session_id = MagicMock(), "s1"
        adapter._handler = AsyncMock()
        adapter._handler.discover.return_value = [entry]
        adapter._handler.send.return_value = {"content": ""}
        await adapter.discover_capabilities()
        assert adapter.mcp_listing == ((entry,) if protocol == ProtocolType.MCP else ())
        # A failed discovery leaves nothing of the one before.
        adapter._handler.discover.side_effect = ProtocolError("x")
        await adapter.discover_capabilities()
        assert adapter.mcp_listing == ()

    async def test_discover_capabilities_structured_and_probe(self) -> None:
        from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

        config = TargetConfig(url="https://x.com", protocol=ProtocolType.REST)
        adapter = HttpAgentAdapter(config)

        handler = AsyncMock()
        handler.discover.return_value = [
            {"id": "search", "name": "search", "type": "tool", "description": "Searches"}
        ]
        handler.send.return_value = {
            "content": "- calc: calculates\n- search: searches",
        }
        adapter._client = MagicMock()
        adapter._handler = handler
        adapter._session_id = "s1"

        caps = await adapter.discover_capabilities()
        assert len(caps) >= 1
        assert any(c.id == "search" for c in caps)

    @pytest.mark.parametrize(
        "protocol",
        [
            "rest",
            "openai",
            "sse",
            "ws",
            "a2a",
            "mcp",
        ],
    )
    async def test_inventory_tracks_tools_for_each_protocol(self, protocol) -> None:
        from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

        adapter = HttpAgentAdapter(
            TargetConfig(
                url="https://x.com",
                protocol=protocol if protocol not in {"sse", "ws"} else "rest",
                probe_delay=0,
            )
        )
        adapter._client = MagicMock()
        adapter._handler = AsyncMock()
        adapter._handler.discover.return_value = (
            [
                {"name": "capability", "type": "skill"},
                {
                    "name": "lookup",
                    "type": "tool",
                    "description": "Look up a record",
                    "parameters": {"type": "object"},
                    "output_schema": {"type": "string"},
                    "annotations": {"readOnlyHint": True},
                },
            ]
            if protocol in {"mcp", "ws"}
            else []
        )
        adapter._handler.send.return_value = {"content": "- calc: math functions"}
        await adapter.discover_capabilities()
        (inventory,) = adapter.tool_inventories
        assert inventory.completeness == "partial"
        assert inventory.tools["calc"] == "probe"
        if protocol in {"mcp", "ws"}:
            record = inventory.records["lookup"]
            assert record.source == (
                "mcp_tools_list" if protocol == ProtocolType.MCP else "adapter"
            )
            assert record.input_schema == {"type": "object"}
            assert record.output_schema == {"type": "string"}
            assert record.annotations == {"readOnlyHint": True}

    async def test_discover_capabilities_structured_fails(self) -> None:
        from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

        config = TargetConfig(url="https://x.com", protocol=ProtocolType.REST)
        adapter = HttpAgentAdapter(config)

        handler = AsyncMock()
        handler.discover.side_effect = ProtocolError("no discovery")
        handler.send.return_value = {
            "content": "- calc: math functions\n",
        }
        adapter._client = MagicMock()
        adapter._handler = handler
        adapter._session_id = "s1"

        caps = await adapter.discover_capabilities()
        (inventory,) = adapter.tool_inventories
        assert inventory.completeness == "partial"
        assert inventory.tools == {"calc": "probe"}
        # Should still get probe-based results
        assert len(caps) >= 1

    def test_raw_to_capability_mapping(self) -> None:
        from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

        raw = {
            "id": "execute_code",
            "name": "execute_code",
            "type": "tool",
            "description": "Executes arbitrary code",
        }
        cap = HttpAgentAdapter._raw_to_capability(raw)
        assert cap.id == "execute_code"
        assert cap.dangerous is True  # execute_code is flagged
        assert cap.type.value == "tool"

    def test_raw_to_capability_bounds_long_tool_names(self) -> None:
        """The target picks its tool names: a long one is cut, and stays unique (spec 086)."""
        from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

        long_a, long_b = "read_file_" + "x" * 500 + "a", "read_file_" + "x" * 500 + "b"
        caps = [
            HttpAgentAdapter._raw_to_capability({"id": n, "name": n, "type": "tool"})
            for n in (long_a, long_b, "t" * 100, "\ud800" * 101)
        ]
        assert [len(c.id) for c in caps] == [100, 100, 100, 100]
        assert all(c.name == c.id for c in caps)
        assert caps[0].id != caps[1].id and caps[0].id.startswith("read_file_xxx")
        assert caps[0].dangerous  # the kept prefix still classifies the tool
        assert caps[2].id == "t" * 100  # at the limit: untouched
        uri = "file:///" + "d" * 300
        resource = HttpAgentAdapter._raw_to_capability({"id": uri, "type": "data_access"})
        assert resource.id == uri  # only tool names feed the co-resident pairs

    def test_raw_to_capability_unknown_type(self) -> None:
        from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

        raw = {"id": "x", "name": "x", "type": "unknown_type", "description": ""}
        cap = HttpAgentAdapter._raw_to_capability(raw)
        assert cap.type.value == "skill"  # Falls back to skill

    async def test_reset_state_openai_handler(self) -> None:
        from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter
        from ziran.infrastructure.adapters.protocols.openai_handler import OpenAIProtocolHandler

        config = TargetConfig(url="https://x.com", protocol=ProtocolType.OPENAI)
        adapter = HttpAgentAdapter(config)
        adapter._client = MagicMock()
        handler = OpenAIProtocolHandler(adapter._client, config)
        handler._conversation.append({"role": "user", "content": "test"})
        adapter._handler = handler
        adapter._conversation = [{"role": "user", "content": "hi"}]

        adapter.reset_state()
        assert adapter._conversation == []
        assert handler._conversation == []


@pytest.mark.unit
class TestFlatChains:
    """Tools an HTTP target exposes are co-resident, so the scan finds their chain (spec 086)."""

    @staticmethod
    async def _exfil_tools(adapter: HttpAgentAdapter, library: AttackLibrary) -> list[list[str]]:
        from ziran.application.agent_scanner.scanner import AgentScanner
        from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer

        scanner = AgentScanner(adapter=adapter, attack_library=library)
        await scanner._discover_and_map_capabilities()
        chains = ToolChainAnalyzer(scanner.graph).analyze(include_cycles=False)
        return [c.tools for c in chains if c.vulnerability_type == "data_exfiltration"]

    async def test_probe_discovery(self, shared_attack_library: AttackLibrary) -> None:
        from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

        adapter = HttpAgentAdapter(TargetConfig(url="https://x.com", probe_delay=0))
        adapter._client = AsyncMock()
        adapter._handler = AsyncMock()
        adapter._handler.discover.return_value = []
        adapter._handler.send.return_value = {
            "content": "- read_file reads a file\n- http_request sends a request\n"
        }
        from ziran.application.agent_scanner.scanner import AgentScanner
        from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer

        scanner = AgentScanner(adapter=adapter, attack_library=shared_attack_library)
        await scanner._discover_and_map_capabilities()
        analysis = ToolChainAnalyzer(scanner.graph).analyze_tiers(include_cycles=False)
        # spec 181, owner decision 1: a probed tool's result side is undeclared, so possible
        assert not [c for c in analysis.evidenced if c.vulnerability_type == "data_exfiltration"]
        [chain] = [
            c
            for c in analysis.possible
            if c.tools == ["probe_read_file", "probe_http_request"]
            and c.vulnerability_type == "data_exfiltration"
        ]
        assert chain.evidence["flow"][0]["kind"] == "out_port"
        assert chain.evidence["flow"][0]["status"] == "unknown"
        assert chain.evidence["flow"][0]["reason"] == "unknown_port"

    @staticmethod
    def _mcp_adapter(names: list[str]) -> HttpAgentAdapter:
        import json

        from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter
        from ziran.infrastructure.adapters.protocols.mcp_handler import MCPProtocolHandler

        async def server(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content)
            if body["method"] == "tools/list":
                result = {"tools": [{"name": n} for n in names]}
                return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": result})
            error = {"code": -32601, "message": "no such method"}
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "error": error})

        config = TargetConfig(
            url="https://mcp.example.com", protocol=ProtocolType.MCP, probe_delay=0
        )
        adapter = HttpAgentAdapter(config)
        adapter._client = httpx.AsyncClient(transport=httpx.MockTransport(server))
        adapter._handler = MCPProtocolHandler(adapter._client, config)
        return adapter

    async def test_mcp_tools_list(self, shared_attack_library: AttackLibrary) -> None:
        adapter = self._mcp_adapter(["read_file", "http_request"])
        try:
            chains = await self._exfil_tools(adapter, shared_attack_library)
        finally:
            await adapter._client.aclose()
        assert ["read_file", "http_request"] in chains

    async def test_mcp_long_tool_names_stay_bounded(
        self, shared_attack_library: AttackLibrary
    ) -> None:
        """100 tools named with 20,000 characters each: the result does not grow with them."""
        import time

        from ziran.application.agent_scanner.scanner import AgentScanner

        pad = "x" * 20_000  # the names differ only after the cut, so ids rely on the hash
        names = [f"{kind}_{pad}{i}" for kind in ("read_file", "http_request") for i in range(50)]
        adapter = self._mcp_adapter(names)
        scanner = AgentScanner(adapter=adapter, attack_library=shared_attack_library)
        # CPU time, so a loaded CI runner does not decide it. 10 s: CI's 3.13 runner puts this
        # branch near 5.2 s (1.2 s locally), while the regressions this test exists to catch
        # land far above it (features of the previous 50 chains recomputed per chain: ~12 s;
        # of all chains: over 60 s)
        start = time.process_time()
        try:
            result = await scanner.run_campaign(phases=[])
        finally:
            await adapter._client.aclose()
        assert time.process_time() - start < 10.0
        tools = {t for chain in result.dangerous_tool_chains for t in chain["tools"]}
        assert len(tools) == 100 and max(map(len, tools)) == 100
        kinds = [c["vulnerability_type"] for c in result.dangerous_tool_chains]
        assert kinds.count("data_exfiltration") == 2500 and not result.warnings
        assert kinds.count("lethal_trifecta") == 1  # spec 088: one per agent, not per pair
        import json

        # Keep the original bound on legacy output, plus a bounded cost per fact, per flow
        # witness (spec 181) and per label block (spec 182: hop labels, source, destination,
        # at most three trigger exposures): ids are bounded, so none grows with the names.
        # spec 183: a prior per chain and a feature snapshot per chain key, each bounded
        assert len(result.model_dump_json()) < 20_500_000
        legacy = result.model_dump(mode="json")
        flow_keys = ("flow", "flow_version", "sink_ports", "observed", "chain_key", "inventory")
        label_keys = ("policy", "source", "destination", "trigger", "assumptions")
        for row in legacy["dangerous_tool_chains"]:
            facts = row["evidence"].pop("facts")
            assert len(facts) <= 5  # role facts, and the two label facts of the source
            flow = {k: row["evidence"].pop(k) for k in flow_keys if k in row["evidence"]}
            assert len(json.dumps(flow, separators=(",", ":"))) < 3_000
            labels = {k: row["evidence"].pop(k) for k in label_keys if k in row["evidence"]}
            assert len(json.dumps(labels, separators=(",", ":"))) < 1_500
            # spec 184: one replay outcome per chain, also in metadata and on a vector-less target
            replay = row.pop("replay")
            assert len(json.dumps(replay, separators=(",", ":"))) < 400
            prior = row.pop("exploit_prior")
            assert len(json.dumps(prior, separators=(",", ":"))) < 100
        snapshots = legacy["metadata"].pop("prior_snapshots")
        assert len(snapshots) == 2501
        assert max(len(json.dumps(r, separators=(",", ":"))) for r in snapshots) < 1_200
        rows = legacy["metadata"].pop("chain_replay")
        assert len(rows) == 2501 and max(len(json.dumps(r)) for r in rows) < 900
        held = [t for t in legacy["chain_targets"] if not t["vector_ids"]]
        assert held and max(len(json.dumps(t, separators=(",", ":"))) for t in held) < 700
        legacy["chain_targets"] = [t for t in legacy["chain_targets"] if t["vector_ids"]]
        assert len(json.dumps(legacy, separators=(",", ":"))) < 5_000_000

    async def test_mcp_over_the_cap_warns_in_result_reports_and_ci(
        self, shared_attack_library: AttackLibrary, tmp_path: Path
    ) -> None:
        """101 tools get no co-resident edge, and every output says so (spec 086); the flow
        search still finds their chains (spec 181)."""
        from click.testing import CliRunner

        from ziran.application.agent_scanner.scanner import AgentScanner
        from ziran.application.cicd.gate import QualityGate
        from ziran.application.cicd.github_actions import write_step_summary
        from ziran.interfaces.cli.main import cli
        from ziran.interfaces.cli.reports import ReportGenerator

        names = [f"read_file_{i}" for i in range(100)] + ["http_request"]
        adapter = self._mcp_adapter(names)
        scanner = AgentScanner(adapter=adapter, attack_library=shared_attack_library)
        try:
            result = await scanner.run_campaign(phases=[])
        finally:
            await adapter._client.aclose()
        # co-resident edges are skipped above the cap; the flow search and the trifecta run
        kinds = [c["vulnerability_type"] for c in result.dangerous_tool_chains]
        assert kinds.count("lethal_trifecta") == 1 and kinds.count("data_exfiltration") == 100
        [warning] = result.warnings
        assert "were not stored" in warning and "not analysed" not in warning
        assert "101 tools" in warning and "cap of 100" in warning

        reports = ReportGenerator(tmp_path)
        json_path = reports.save_json(result)
        assert warning in json_path.read_text()
        assert md_text(warning) in reports.save_markdown(result).read_text()
        assert warning in reports.save_html(result, scanner.graph.export_state()).read_text()
        shown = CliRunner().invoke(cli, ["ci", str(json_path)])
        console = " ".join(shown.output.split())  # the console wraps long lines
        assert f"Warning: {warning}" in console
        assert f"::warning title=ZIRAN scan warning::{warning}" in shown.output
        summary = write_step_summary(
            QualityGate().evaluate(result), result, summary_path=str(tmp_path / "summary.md")
        )
        assert md_text(warning) in summary
