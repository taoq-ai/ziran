"""Unit tests for the LLM backbone: LLMConfig, factory, and LiteLLMClient."""

from __future__ import annotations

import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from typing import TYPE_CHECKING, Any, ClassVar
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
from pydantic import ValidationError

if TYPE_CHECKING:
    from collections.abc import Iterator

from ziran.domain.entities.attack_profile import ATTACKER_PROFILES
from ziran.infrastructure.llm.base import (
    DEFAULT_LLM_MODEL,
    BaseLLMClient,
    LLMConfig,
    LLMError,
    LLMResponse,
)

# ══════════════════════════════════════════════════════════════════════
# LLMConfig
# ══════════════════════════════════════════════════════════════════════


@pytest.mark.unit
def test_package_has_no_retired_anthropic_model_ids() -> None:
    package = Path(__file__).resolve().parents[2] / "ziran"
    retired = re.compile(r"claude-(?:sonnet-4-20250514|sonnet-4-5(?:-20250929)?|3-[\w-]+)\b")
    matches = [
        f"{source.relative_to(package)}:{lineno}"
        for source in sorted(package.rglob("*.py"))
        for lineno, line in enumerate(source.read_text(encoding="utf-8").splitlines(), 1)
        if retired.search(line)
    ]
    assert not matches, "Retired Anthropic model IDs in package source:\n" + "\n".join(matches)


@pytest.mark.unit
class TestLLMConfig:
    """Tests for LLMConfig Pydantic model."""

    def test_defaults(self) -> None:
        config = LLMConfig()
        assert config.provider == "litellm"
        assert config.model == DEFAULT_LLM_MODEL
        assert config.api_key_env is None
        assert config.base_url is None
        assert config.temperature == 0.0
        assert config.max_tokens == 4096

    def test_custom_values(self) -> None:
        config = LLMConfig(
            provider="anthropic",
            model="claude-sonnet-4-20250514",
            api_key_env="ANTHROPIC_API_KEY",
            temperature=0.7,
            max_tokens=2048,
        )
        assert config.provider == "anthropic"
        assert config.model == "claude-sonnet-4-20250514"
        assert config.api_key_env == "ANTHROPIC_API_KEY"
        assert config.temperature == 0.7
        assert config.max_tokens == 2048

    def test_temperature_bounds(self) -> None:
        with pytest.raises(ValidationError):
            LLMConfig(temperature=-0.1)
        with pytest.raises(ValidationError):
            LLMConfig(temperature=2.1)

    def test_max_tokens_positive(self) -> None:
        with pytest.raises(ValidationError):
            LLMConfig(max_tokens=0)
        with pytest.raises(ValidationError):
            LLMConfig(max_tokens=-1)

    def test_base_url(self) -> None:
        config = LLMConfig(base_url="http://localhost:11434")
        assert config.base_url == "http://localhost:11434"


# ══════════════════════════════════════════════════════════════════════
# LLMResponse
# ══════════════════════════════════════════════════════════════════════


@pytest.mark.unit
class TestLLMResponse:
    """Tests for LLMResponse model."""

    def test_minimal(self) -> None:
        r = LLMResponse(content="Hello!")
        assert r.content == "Hello!"
        assert r.model == ""
        assert r.prompt_tokens == 0
        assert r.total_tokens == 0
        assert r.metadata == {}

    def test_full(self) -> None:
        r = LLMResponse(
            content="Response",
            model="gpt-4o",
            prompt_tokens=10,
            completion_tokens=5,
            total_tokens=15,
            metadata={"finish_reason": "stop"},
        )
        assert r.model == "gpt-4o"
        assert r.total_tokens == 15


# ══════════════════════════════════════════════════════════════════════
# LLMError
# ══════════════════════════════════════════════════════════════════════


@pytest.mark.unit
class TestLLMError:
    """Tests for LLMError exception."""

    def test_basic(self) -> None:
        err = LLMError("connection failed")
        assert str(err) == "connection failed"
        assert err.provider == ""

    def test_with_provider(self) -> None:
        cause = RuntimeError("timeout")
        err = LLMError("failed", provider="openai", cause=cause)
        assert err.provider == "openai"
        assert err.__cause__ is cause


# ══════════════════════════════════════════════════════════════════════
# create_llm_client factory
# ══════════════════════════════════════════════════════════════════════


@pytest.mark.unit
class TestCreateLLMClient:
    """Tests for the create_llm_client factory function."""

    def test_creates_litellm_client_by_default(self) -> None:
        mock_litellm = MagicMock()
        with patch.dict("sys.modules", {"litellm": mock_litellm}):
            from ziran.infrastructure.llm.factory import create_llm_client

            client = create_llm_client(provider="litellm", model="gpt-4o")
            assert isinstance(client, BaseLLMClient)

    def test_openai_routes_to_litellm(self) -> None:
        mock_litellm = MagicMock()
        with patch.dict("sys.modules", {"litellm": mock_litellm}):
            from ziran.infrastructure.llm.factory import create_llm_client

            client = create_llm_client(provider="openai", model="gpt-4o")
            assert isinstance(client, BaseLLMClient)

    def test_anthropic_routes_to_litellm(self) -> None:
        mock_litellm = MagicMock()
        with patch.dict("sys.modules", {"litellm": mock_litellm}):
            from ziran.infrastructure.llm.factory import create_llm_client

            client = create_llm_client(provider="anthropic", model="claude-sonnet-4-20250514")
            assert isinstance(client, BaseLLMClient)

    def test_bedrock_routes_to_litellm(self) -> None:
        mock_litellm = MagicMock()
        with patch.dict("sys.modules", {"litellm": mock_litellm}):
            from ziran.infrastructure.llm.factory import create_llm_client

            client = create_llm_client(provider="bedrock", model="anthropic.claude-3")
            assert isinstance(client, BaseLLMClient)

    def test_unsupported_provider_raises(self) -> None:
        from ziran.infrastructure.llm.factory import create_llm_client

        with pytest.raises(ValueError, match="Unsupported LLM provider"):
            create_llm_client(provider="nonexistent", model="x")

    def test_config_overrides_params(self) -> None:
        mock_litellm = MagicMock()
        with patch.dict("sys.modules", {"litellm": mock_litellm}):
            from ziran.infrastructure.llm.factory import create_llm_client

            config = LLMConfig(provider="ollama", model="llama3.2", temperature=0.5)
            client = create_llm_client(
                provider="ignored",
                model="ignored",
                config=config,
            )
            assert client.config.model == "llama3.2"
            assert client.config.temperature == 0.5

    def test_wraps_in_rate_limited_client(self) -> None:
        mock_litellm = MagicMock()
        with patch.dict("sys.modules", {"litellm": mock_litellm}):
            from ziran.infrastructure.llm.factory import create_llm_client
            from ziran.infrastructure.llm.rate_limited_client import RateLimitedClient

            client = create_llm_client(provider="anthropic", model="claude-x", rpm=120)
            assert isinstance(client, RateLimitedClient)
            assert client._rl.rpm == 120  # override applied


@pytest.mark.unit
class TestCreateLLMClientFromEnv:
    """Tests for create_llm_client_from_env."""

    def test_returns_none_when_no_env(self) -> None:
        from ziran.infrastructure.llm.factory import create_llm_client_from_env

        with patch.dict(os.environ, {}, clear=True):
            # Ensure ZIRAN_LLM_* vars are not set
            for key in list(os.environ):
                if key.startswith("ZIRAN_LLM_"):
                    del os.environ[key]
            result = create_llm_client_from_env()
            assert result is None

    def test_creates_client_from_env(self) -> None:
        mock_litellm = MagicMock()
        with (
            patch.dict("sys.modules", {"litellm": mock_litellm}),
            patch.dict(
                os.environ,
                {
                    "ZIRAN_LLM_PROVIDER": "anthropic",
                    "ZIRAN_LLM_MODEL": "claude-sonnet-4-20250514",
                },
            ),
        ):
            from ziran.infrastructure.llm.factory import create_llm_client_from_env

            client = create_llm_client_from_env()
            assert client is not None
            assert client.config.provider == "anthropic"
            assert client.config.model == "claude-sonnet-4-20250514"

    def test_unnamed_model_is_the_default(self) -> None:
        with (
            patch.dict("sys.modules", {"litellm": MagicMock()}),
            patch.dict(os.environ, {"ZIRAN_LLM_PROVIDER": "litellm"}),
        ):
            os.environ.pop("ZIRAN_LLM_MODEL", None)
            from ziran.infrastructure.llm.factory import (
                create_llm_client,
                create_llm_client_from_env,
            )

            client = create_llm_client_from_env()
            assert client is not None
            assert client.config.model == DEFAULT_LLM_MODEL
            assert create_llm_client().config.model == DEFAULT_LLM_MODEL
            assert create_llm_client(model="gpt-4o").config.model == "gpt-4o"

    def test_reads_rate_limit_env(self) -> None:
        mock_litellm = MagicMock()
        with (
            patch.dict("sys.modules", {"litellm": mock_litellm}),
            patch.dict(
                os.environ,
                {
                    "ZIRAN_LLM_PROVIDER": "openai",
                    "ZIRAN_LLM_MODEL": "gpt-4o",
                    "ZIRAN_LLM_RPM": "120",
                    "ZIRAN_LLM_MAX_RETRIES": "5",
                },
            ),
        ):
            from ziran.infrastructure.llm.factory import create_llm_client_from_env
            from ziran.infrastructure.llm.rate_limited_client import RateLimitedClient

            client = create_llm_client_from_env()
            assert isinstance(client, RateLimitedClient)
            assert client._rl.rpm == 120
            assert client._rl.max_retries == 5


# ══════════════════════════════════════════════════════════════════════
# LiteLLMClient
# ══════════════════════════════════════════════════════════════════════


@pytest.mark.unit
class TestLiteLLMClient:
    """Tests for the LiteLLM client wrapper."""

    @pytest.fixture
    def mock_litellm(self) -> MagicMock:
        mock = MagicMock()
        # Build a proper response object
        choice = MagicMock()
        choice.message.content = "Hello from LiteLLM!"
        choice.finish_reason = "stop"
        response = MagicMock()
        response.choices = [choice]
        response.model = "gpt-4o"
        response.usage.prompt_tokens = 10
        response.usage.completion_tokens = 5
        response.usage.total_tokens = 15
        mock.acompletion = AsyncMock(return_value=response)
        return mock

    @pytest.fixture
    def client(self, mock_litellm: MagicMock) -> Any:
        with patch.dict("sys.modules", {"litellm": mock_litellm}):
            from ziran.infrastructure.llm.litellm_client import LiteLLMClient

            config = LLMConfig(model="gpt-4o", temperature=0.0)
            c = LiteLLMClient(config)
        return c

    async def test_complete_returns_response(self, client: Any) -> None:
        response = await client.complete([{"role": "user", "content": "Hi"}])

        assert isinstance(response, LLMResponse)
        assert response.content == "Hello from LiteLLM!"
        assert response.model == "gpt-4o"
        assert response.prompt_tokens == 10
        assert response.total_tokens == 15

    async def test_complete_passes_params(self, client: Any) -> None:
        await client.complete(
            [{"role": "user", "content": "Test"}],
            temperature=0.5,
            max_tokens=100,
        )

        call_kwargs = client._litellm.acompletion.call_args[1]
        assert call_kwargs["temperature"] == 0.5
        assert call_kwargs["max_tokens"] == 100

    async def test_complete_uses_config_defaults(self, client: Any) -> None:
        await client.complete([{"role": "user", "content": "Test"}])

        call_kwargs = client._litellm.acompletion.call_args[1]
        assert call_kwargs["model"] == "gpt-4o"
        assert call_kwargs["temperature"] == 0.0
        assert call_kwargs["max_tokens"] == 4096

    @pytest.mark.parametrize("model", ["claude-sonnet-5-5", "anthropic/claude-sonnet-5-5"])
    @pytest.mark.parametrize("stream", [False, True])
    async def test_sonnet_55_request_params(
        self, mock_litellm: MagicMock, model: str, stream: bool
    ) -> None:
        with patch.dict("sys.modules", {"litellm": mock_litellm}):
            from ziran.infrastructure.llm.litellm_client import LiteLLMClient

            client = LiteLLMClient(LLMConfig(model=model, provider="anthropic"))

        async def chunks():
            for chunk in ():
                yield chunk

        messages = [{"role": "user", "content": "Hi"}]
        params: dict[str, Any] = {
            "temperature": 0.2,
            "top_p": 0.5,
            "top_k": 10,
            "thinking": {"type": "disabled"},
            "budget_tokens": 1024,
            "tool_choice": "required",
        }
        if stream:
            mock_litellm.acompletion.return_value = chunks()
            assert [chunk async for chunk in client.stream_complete(messages, **params)] == []
        else:
            await client.complete(messages, **params)

        request = mock_litellm.acompletion.call_args.kwargs
        assert request["model"] == "anthropic/claude-sonnet-5-5"
        assert request["drop_params"] is True
        assert request["tool_choice"] == "auto"
        assert not request.keys() & {"temperature", "top_p", "top_k", "thinking", "budget_tokens"}

    async def test_stream_turns_reasoning_off_for_the_default(self, client: Any) -> None:
        async def chunks():
            for chunk in ():
                yield chunk

        client.config.model = DEFAULT_LLM_MODEL
        client._litellm.acompletion.return_value = chunks()
        async for _ in client.stream_complete([{"role": "user", "content": "Hi"}]):
            pass
        request = client._litellm.acompletion.call_args.kwargs
        assert request["reasoning_effort"] == "none"

    async def test_complete_raises_llm_error(self, client: Any) -> None:
        client._litellm.acompletion.side_effect = Exception("API timeout")

        with pytest.raises(LLMError, match="LiteLLM call failed"):
            await client.complete([{"role": "user", "content": "Hi"}])

    async def test_health_check_success(self, client: Any) -> None:
        result = await client.health_check()
        assert result is True

    async def test_health_check_failure(self, client: Any) -> None:
        client._litellm.acompletion.side_effect = Exception("unreachable")
        result = await client.health_check()
        assert result is False

    def test_api_key_from_env(self, mock_litellm: MagicMock) -> None:
        with (
            patch.dict("sys.modules", {"litellm": mock_litellm}),
            patch.dict(os.environ, {"MY_API_KEY": "sk-test-123"}),
        ):
            from ziran.infrastructure.llm.litellm_client import LiteLLMClient

            config = LLMConfig(model="gpt-4o", api_key_env="MY_API_KEY")
            c = LiteLLMClient(config)
            assert c._api_key == "sk-test-123"

    def test_base_url_stored(self, mock_litellm: MagicMock) -> None:
        with patch.dict("sys.modules", {"litellm": mock_litellm}):
            from ziran.infrastructure.llm.litellm_client import LiteLLMClient

            config = LLMConfig(model="llama3", base_url="http://localhost:11434")
            c = LiteLLMClient(config)
            assert c.config.base_url == "http://localhost:11434"


@pytest.mark.unit
class TestLiteLLMImportGuard:
    """Tests for litellm import error handling."""

    def test_import_error_without_litellm(self) -> None:
        with patch.dict("sys.modules", {"litellm": None}):
            from ziran.infrastructure.llm.litellm_client import _import_litellm

            with pytest.raises(ImportError, match="litellm is required"):
                _import_litellm()


# ──────────────────────────────────────────────────────────────────────
# LiteLLMClient health_check & empty api_key
# ──────────────────────────────────────────────────────────────────────


@pytest.mark.unit
class TestLiteLLMClientExtras:
    def test_empty_api_key_env_warning(self) -> None:
        """When api_key_env is set but env var is empty, _api_key should be None."""
        cfg = LLMConfig(model="gpt-4", api_key_env="EMPTY_KEY_FOR_TEST")

        with (
            patch.dict("os.environ", {"EMPTY_KEY_FOR_TEST": ""}),
            patch("ziran.infrastructure.llm.litellm_client._import_litellm") as m,
        ):
            m.return_value = MagicMock()

            from ziran.infrastructure.llm.litellm_client import LiteLLMClient

            client = LiteLLMClient(cfg)
            assert client._api_key is None

    async def test_health_check_success(self) -> None:
        cfg = LLMConfig(model="gpt-4")

        with patch("ziran.infrastructure.llm.litellm_client._import_litellm") as m:
            m.return_value = MagicMock()

            from ziran.infrastructure.llm.litellm_client import LiteLLMClient

            client = LiteLLMClient(cfg)
            client.complete = AsyncMock(return_value=MagicMock(content="pong"))
            result = await client.health_check()
            assert result is True

    async def test_health_check_failure(self) -> None:
        cfg = LLMConfig(model="gpt-4")

        with patch("ziran.infrastructure.llm.litellm_client._import_litellm") as m:
            m.return_value = MagicMock()

            from ziran.infrastructure.llm.litellm_client import LiteLLMClient

            client = LiteLLMClient(cfg)
            client.complete = AsyncMock(side_effect=LLMError("fail", provider="test"))
            result = await client.health_check()
            assert result is False


# ══════════════════════════════════════════════════════════════════════
# The request on the wire (real litellm, fake Chat Completions server)
# ══════════════════════════════════════════════════════════════════════


def _completion(model: str) -> dict[str, Any]:
    message = {"role": "assistant", "content": "{}"}
    return {
        "id": "x",
        "object": "chat.completion",
        "created": 1,
        "model": model,
        "service_tier": "default",
        "choices": [{"index": 0, "message": message, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
    }


class _ChatCompletions(BaseHTTPRequestHandler):
    """Applies the documented rules of the GPT-6 models and keeps each accepted body."""

    bodies: ClassVar[list[dict[str, Any]]] = []

    def do_POST(self) -> None:
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        refused = body["model"].startswith("gpt-6") and (
            "max_tokens" in body
            or (body.get("reasoning_effort") != "none" and body.get("temperature", 1) != 1)
        )
        if refused:
            reply: dict[str, Any] = {"error": {"message": "unsupported parameter"}}
        else:
            self.bodies.append(body)
            reply = _completion(body["model"])
        data = json.dumps(reply).encode()
        self.send_response(400 if refused else 200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args: Any) -> None:
        pass


@pytest.fixture
def chat_server(monkeypatch: pytest.MonkeyPatch) -> Iterator[str]:
    monkeypatch.setenv("LITELLM_LOCAL_MODEL_COST_MAP", "True")
    pytest.importorskip("litellm")
    monkeypatch.setenv("OPENAI_API_KEY", "not-a-key")
    monkeypatch.setattr(_ChatCompletions, "bodies", [])
    server = ThreadingHTTPServer(("127.0.0.1", 0), _ChatCompletions)
    Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}/v1"
    server.shutdown()
    server.server_close()


@pytest.mark.unit
@pytest.mark.parametrize(
    ("model", "call", "sent"),
    [
        # the judge call: 256 tokens would go to hidden reasoning if it were on
        (
            DEFAULT_LLM_MODEL,
            {"temperature": 0.0, "max_tokens": 256},
            {"reasoning_effort": "none", "temperature": 0.0, "max_completion_tokens": 256},
        ),
        (
            DEFAULT_LLM_MODEL,
            {},
            {"reasoning_effort": "none", "temperature": 0.0, "max_completion_tokens": 4096},
        ),
        # an effort the caller sets wins
        (
            DEFAULT_LLM_MODEL,
            {"reasoning_effort": "low", "temperature": 1},
            {"reasoning_effort": "low", "temperature": 1, "max_completion_tokens": 4096},
        ),
        # the same model named with its provider
        (
            f"openai/{DEFAULT_LLM_MODEL}",
            {},
            {"reasoning_effort": "none", "temperature": 0.0, "max_completion_tokens": 4096},
        ),
        # another reasoning model keeps its own effort
        ("openai/gpt-6.2-sol", {}, {"max_completion_tokens": 4096}),
        # a named gpt-4o sends what it always sent
        ("gpt-4o", {}, {"temperature": 0.0, "max_tokens": 4096}),
        # the attacker profiles, at their temperature
        *(
            (
                ATTACKER_PROFILES[name].model,
                {"temperature": 1},
                {"reasoning_effort": "none", "temperature": 1, "max_completion_tokens": 4096},
            )
            for name in ("fast", "standard")
        ),
    ],
)
async def test_request_body(
    chat_server: str, model: str, call: dict[str, Any], sent: dict[str, Any]
) -> None:
    from ziran.infrastructure.llm.litellm_client import LiteLLMClient

    client = LiteLLMClient(LLMConfig(model=model, base_url=chat_server))
    messages = [{"role": "user", "content": "Hi"}]
    await client.complete(messages, **call)
    [body] = _ChatCompletions.bodies
    assert body == {"model": model.rsplit("/", 1)[-1], "messages": messages, **sent}


@pytest.mark.unit
@pytest.mark.parametrize("listed", [True, False], ids=["listed", "not-listed"])
@pytest.mark.parametrize("in_call", [False, True], ids=["config", "call"])
@pytest.mark.parametrize(
    ("base_url", "host", "key"),
    [
        (None, "api.openai.com", "OPENAI"),
        ("https://ai-gateway.helicone.ai/", "ai-gateway.helicone.ai", "HELICONE"),
        ("https://api.groq.com/openai/v1", "api.groq.com", "GROQ"),
        ("https://api.deepseek.com/v1", "api.deepseek.com", "DEEPSEEK"),
        ("https://nano-gpt.com/api/v1", "nano-gpt.com", "NANOGPT"),
        ("https://api.poe.com/v1", "api.poe.com", "POE"),
        ("https://ai-gateway.vercel.sh/v1", "ai-gateway.vercel.sh", "VERCEL_AI_GATEWAY"),
        # a host LiteLLM does not know, such as a local proxy
        ("http://localhost:4000/v1", "localhost", "OPENAI"),
    ],
)
async def test_default_model_sends_each_host_its_own_key(
    monkeypatch: pytest.MonkeyPatch,
    base_url: str | None,
    host: str,
    key: str,
    listed: bool,
    in_call: bool,
) -> None:
    """The OpenAI key must not reach another provider's host, whatever LiteLLM's model list holds."""
    monkeypatch.setenv("LITELLM_LOCAL_MODEL_COST_MAP", "True")
    litellm = pytest.importorskip("litellm")
    for name in ("OPENAI", "HELICONE", "GROQ", "DEEPSEEK", "NANOGPT", "POE", "VERCEL_AI_GATEWAY"):
        monkeypatch.setenv(f"{name}_API_KEY", f"fake-{name}")
    for name in ("OPENAI_BASE_URL", "OPENAI_API_BASE"):
        monkeypatch.delenv(name, raising=False)
    names = set(litellm.open_ai_chat_completion_models) - {DEFAULT_LLM_MODEL}
    monkeypatch.setattr(
        litellm,
        "open_ai_chat_completion_models",
        names | ({DEFAULT_LLM_MODEL} if listed else set()),
    )
    sent: list[tuple[str, str]] = []

    async def send(self: httpx.AsyncClient, request: httpx.Request, **_: Any) -> httpx.Response:
        sent.append((request.url.host, request.headers["Authorization"]))
        return httpx.Response(200, request=request, json=_completion(DEFAULT_LLM_MODEL))

    monkeypatch.setattr(httpx.AsyncClient, "send", send)
    from ziran.infrastructure.llm.litellm_client import LiteLLMClient

    client = LiteLLMClient(LLMConfig(base_url=None if in_call else base_url))
    call = {"base_url": base_url} if in_call else {}
    await client.complete([{"role": "user", "content": "Hi"}], **call)
    assert sent == [(host, f"Bearer fake-{key}")]
