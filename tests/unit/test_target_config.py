"""Unit tests for target configuration models and protocol entities."""

from __future__ import annotations

import os
import re
import textwrap
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml
from pydantic import ValidationError

from ziran.domain.entities.target import (
    A2AConfig,
    AuthConfig,
    AuthType,
    OpenAIConfig,
    ProtocolType,
    RestConfig,
    RetryConfig,
    TargetConfig,
    TargetConfigError,
    TlsConfig,
    load_target_config,
)

# ──────────────────────────────────────────────────────────────────────
# ProtocolType enum
# ──────────────────────────────────────────────────────────────────────


class TestProtocolType:
    """Tests for the ProtocolType enum."""

    def test_all_values(self) -> None:
        assert ProtocolType.REST == "rest"
        assert ProtocolType.OPENAI == "openai"
        assert ProtocolType.MCP == "mcp"
        assert ProtocolType.A2A == "a2a"
        assert ProtocolType.AUTO == "auto"

    def test_from_string(self) -> None:
        assert ProtocolType("a2a") == ProtocolType.A2A

    def test_invalid_raises(self) -> None:
        with pytest.raises(ValueError):
            ProtocolType("graphql")


# ──────────────────────────────────────────────────────────────────────
# AuthConfig
# ──────────────────────────────────────────────────────────────────────


class TestAuthConfig:
    """Tests for authentication configuration."""

    def test_bearer_with_token(self) -> None:
        auth = AuthConfig(type=AuthType.BEARER, token="sk-test-123")
        assert auth.get_resolved_token() == "sk-test-123"

    def test_bearer_with_env_var(self) -> None:
        auth = AuthConfig(type=AuthType.BEARER, env_var="TEST_TOKEN")
        with patch.dict(os.environ, {"TEST_TOKEN": "env-value"}):
            assert auth.get_resolved_token() == "env-value"

    def test_an_unset_variable_is_warned_about_without_its_name(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        monkeypatch.delenv("ZIRAN_TEST_UNSET", raising=False)
        with caplog.at_level("WARNING"):
            AuthConfig(type=AuthType.BEARER, env_var="ZIRAN_TEST_UNSET")
        assert "env_var of an auth block" in caplog.text
        assert "ZIRAN_TEST_UNSET" not in caplog.text

    def test_bearer_missing_token_raises(self) -> None:
        auth = AuthConfig(type=AuthType.BEARER)
        with pytest.raises(ValueError, match="No token"):
            auth.get_resolved_token()

    def test_api_key_custom_header(self) -> None:
        auth = AuthConfig(
            type=AuthType.API_KEY,
            token="key-abc",
            header_name="X-Custom-Key",
        )
        assert auth.header_name == "X-Custom-Key"
        assert auth.get_resolved_token() == "key-abc"

    def test_basic_auth(self) -> None:
        auth = AuthConfig(
            type=AuthType.BASIC,
            username="user",
            password="pass",
        )
        assert auth.username == "user"
        assert auth.password == "pass"

    def test_oauth2_fields(self) -> None:
        auth = AuthConfig(
            type=AuthType.OAUTH2,
            client_id="cid",
            client_secret="csecret",
            token_url="https://auth.example.com/token",
            scopes=["read", "write"],
        )
        assert auth.type == AuthType.OAUTH2
        assert auth.scopes == ["read", "write"]


# ──────────────────────────────────────────────────────────────────────
# TlsConfig
# ──────────────────────────────────────────────────────────────────────


class TestTlsConfig:
    """Tests for TLS configuration."""

    def test_defaults(self) -> None:
        tls = TlsConfig()
        assert tls.verify is True
        assert tls.client_cert is None
        assert tls.client_key is None

    def test_disable_verification(self) -> None:
        tls = TlsConfig(verify=False)
        assert tls.verify is False


# ──────────────────────────────────────────────────────────────────────
# RetryConfig
# ──────────────────────────────────────────────────────────────────────


class TestRetryConfig:
    """Tests for retry configuration."""

    def test_defaults(self) -> None:
        retry = RetryConfig()
        assert retry.max_retries == 3
        assert retry.backoff_factor == 0.5
        assert 429 in retry.retry_on
        assert 503 in retry.retry_on

    def test_custom_values(self) -> None:
        retry = RetryConfig(max_retries=5, backoff_factor=1.0, retry_on=[500])
        assert retry.max_retries == 5
        assert retry.retry_on == [500]


# ──────────────────────────────────────────────────────────────────────
# RestConfig
# ──────────────────────────────────────────────────────────────────────


class TestRestConfig:
    """Tests for REST-specific configuration."""

    def test_defaults(self) -> None:
        rest = RestConfig()
        assert rest.method == "POST"
        assert rest.message_field == "message"
        assert rest.response_field == "response"

    def test_custom(self) -> None:
        rest = RestConfig(
            method="PUT",
            request_path="/api/v2/chat",
            message_field="input.text",
            response_field="output.message",
        )
        assert rest.method == "PUT"
        assert rest.request_path == "/api/v2/chat"


# ──────────────────────────────────────────────────────────────────────
# A2AConfig
# ──────────────────────────────────────────────────────────────────────


class TestA2AConfig:
    """Tests for A2A-specific configuration."""

    def test_defaults(self) -> None:
        a2a = A2AConfig()
        assert a2a.protocol_binding == "HTTP+JSON"
        assert a2a.a2a_version == "1.0"
        assert a2a.blocking is True
        assert a2a.use_extended_card is False
        assert a2a.enable_streaming is False

    def test_custom(self) -> None:
        a2a = A2AConfig(
            agent_card_url="https://example.com/card.json",
            protocol_binding="JSONRPC",
            blocking=False,
        )
        assert a2a.agent_card_url == "https://example.com/card.json"
        assert a2a.protocol_binding == "JSONRPC"
        assert a2a.blocking is False


# ──────────────────────────────────────────────────────────────────────
# TargetConfig
# ──────────────────────────────────────────────────────────────────────


class TestTargetConfig:
    """Tests for the main target configuration."""

    def test_minimal(self) -> None:
        config = TargetConfig(url="https://agent.example.com")
        assert config.url == "https://agent.example.com"
        assert config.protocol == ProtocolType.AUTO
        assert config.timeout == 30.0

    def test_normalized_url(self) -> None:
        config = TargetConfig(url="https://agent.example.com/")
        assert config.normalized_url == "https://agent.example.com"

    def test_full_config(self) -> None:
        config = TargetConfig(
            url="https://agent.example.com",
            protocol=ProtocolType.A2A,
            auth=AuthConfig(type=AuthType.BEARER, token="tok"),
            tls=TlsConfig(verify=False),
            retry=RetryConfig(max_retries=5),
            timeout=60.0,
            headers={"X-Custom": "value"},
            proxy="http://proxy:8080",
        )
        assert config.protocol == ProtocolType.A2A
        assert config.auth is not None
        assert config.auth.token == "tok"
        assert config.tls.verify is False
        assert config.retry.max_retries == 5
        assert config.timeout == 60.0
        assert config.headers["X-Custom"] == "value"
        assert config.proxy == "http://proxy:8080"


_ONE = {"type": "bearer", "token": "tok-first"}
_TWO = {"type": "bearer", "token": "tok-second"}
_BASIC = {"type": "basic", "username": "alice", "password": "pw-first"}
_KEY = {"type": "api_key", "token": "tok-second", "header_name": "X-Api-Key"}
_SET = {"type": "bearer", "env_var": "ZIRAN_TEST_SET"}
_UNSET = {"type": "bearer", "env_var": "ZIRAN_TEST_UNSET"}
_PADDED = {"type": "bearer", "env_var": "ZIRAN_TEST_PADDED"}


class TestPeerAuth:
    """``auth`` and ``peer_auth`` must be two users (spec 251)."""

    @pytest.mark.parametrize(
        ("auth", "peer"),
        [
            (_ONE, _TWO),
            (_ONE, _KEY),
            (_ONE, _BASIC),
            (_BASIC, _BASIC | {"username": "bob"}),
            (_BASIC, _BASIC | {"password": "pw-second"}),  # one name, the key as password
            (_SET | _ONE, _SET | _TWO),  # an inline token wins over the variable
        ],
    )
    def test_two_users_load(self, auth: dict[str, str], peer: dict[str, str]) -> None:
        config = TargetConfig(url="https://x.com", auth=auth, peer_auth=peer)
        assert config.peer_auth is not None

    @pytest.mark.parametrize(
        ("target", "said"),
        [
            ({"peer_auth": _TWO}, "first user's credential in auth"),
            ({"auth": _ONE, "peer_auth": _ONE}, "same user"),
            ({"auth": _ONE, "peer_auth": _ONE | {"token": " tok-first "}}, "same user"),
            ({"auth": _KEY | {"token": "Bearer tok-first"}, "peer_auth": _ONE}, "same user"),
            ({"auth": _KEY, "peer_auth": _TWO}, "same user"),
            ({"auth": _BASIC, "peer_auth": _BASIC}, "same user"),
            ({"auth": _SET, "peer_auth": _SET}, "same user"),
            ({"auth": _ONE, "peer_auth": _UNSET}, "peer_auth holds no value"),
            ({"auth": _ONE, "peer_auth": _TWO | {"token": " "}}, "peer_auth holds no value"),
            ({"auth": _ONE, "peer_auth": {"type": "basic"}}, "peer_auth holds no value"),
            ({"auth": _UNSET, "peer_auth": _TWO}, "auth holds no value"),
            *(
                ({"auth": _ONE, "peer_auth": _TWO | {"token": token}}, "peer_auth holds a space")
                for token in ("tok-2\n", "tok-2 ", " tok-2", "tok-\x0b2", "tok-\x012", "tok-\xf12")
            ),
            ({"auth": _ONE, "peer_auth": _PADDED}, "peer_auth holds a space"),
            ({"auth": _ONE | {"token": "tok-1 "}, "peer_auth": _TWO}, "auth holds a space"),
            ({"auth": _ONE, "peer_auth": {"type": "oauth2", "client_id": "c"}}, "oauth2"),
            ({"auth": {"type": "oauth2", "client_id": "c"}, "peer_auth": _TWO}, "oauth2"),
            ({"auth": _ONE, "peer_auth": _TWO, "headers": {"authorization": "x"}}, "headers"),
            ({"auth": _ONE, "peer_auth": _TWO, "headers": {"Cookie": "sid=1"}}, "headers"),
            ({"auth": _ONE, "peer_auth": _KEY, "headers": {"x-api-key": "x"}}, "headers"),
            ({"auth": _ONE, "peer_auth": _TWO, "url": "https://bob:pw-url@x.com"}, "url"),
        ],
    )
    def test_one_user_or_nobody_is_refused(
        self,
        target: dict[str, object],
        said: str,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        monkeypatch.setenv("ZIRAN_TEST_SET", "tok-env")
        monkeypatch.setenv("ZIRAN_TEST_PADDED", "tok-padded ")
        monkeypatch.delenv("ZIRAN_TEST_UNSET", raising=False)
        path = tmp_path / "target.yaml"
        path.write_text(yaml.safe_dump({"url": "https://x.com"} | target))
        with pytest.raises(TargetConfigError, match=said) as refused:
            load_target_config(path)
        assert not re.search("tok-|pw-", str(refused.value) + caplog.text)


# ──────────────────────────────────────────────────────────────────────
# load_target_config
# ──────────────────────────────────────────────────────────────────────


class TestLoadTargetConfig:
    """Tests for YAML config loading."""

    def test_load_valid_yaml(self, tmp_path: Path) -> None:
        yaml_content = textwrap.dedent("""\
            url: https://agent.example.com
            protocol: openai
            timeout: 45.0
            auth:
              type: bearer
              token: sk-test
        """)
        config_file = tmp_path / "target.yaml"
        config_file.write_text(yaml_content)

        config = load_target_config(config_file)
        assert config.url == "https://agent.example.com"
        assert config.protocol == ProtocolType.OPENAI
        assert config.timeout == 45.0
        assert config.auth is not None
        assert config.auth.token == "sk-test"

    def test_load_minimal_yaml(self, tmp_path: Path) -> None:
        yaml_content = "url: https://agent.example.com\n"
        config_file = tmp_path / "target.yaml"
        config_file.write_text(yaml_content)

        config = load_target_config(config_file)
        assert config.url == "https://agent.example.com"
        assert config.protocol == ProtocolType.AUTO

    def test_load_a2a_config(self, tmp_path: Path) -> None:
        yaml_content = textwrap.dedent("""\
            url: https://a2a-agent.example.com
            protocol: a2a
            a2a:
              blocking: false
              use_extended_card: true
        """)
        config_file = tmp_path / "target.yaml"
        config_file.write_text(yaml_content)

        config = load_target_config(config_file)
        assert config.protocol == ProtocolType.A2A
        assert config.a2a.blocking is False
        assert config.a2a.use_extended_card is True

    def test_load_nonexistent_raises(self) -> None:
        with pytest.raises(TargetConfigError, match="not found"):
            load_target_config(Path("/nonexistent/path.yaml"))

    def test_load_invalid_yaml(self, tmp_path: Path) -> None:
        config_file = tmp_path / "bad.yaml"
        config_file.write_text("not: [valid: yaml: {{}")

        with pytest.raises(TargetConfigError):
            load_target_config(config_file)


# ──────────────────────────────────────────────────────────────────────
# OpenAIConfig
# ──────────────────────────────────────────────────────────────────────


@pytest.mark.unit
class TestOpenAIConfig:
    """Tests for the OpenAI-compatible protocol configuration."""

    def test_defaults(self) -> None:
        config = OpenAIConfig()
        assert config.model == "gpt-6-luna"
        assert config.temperature is None
        assert config.max_tokens is None

    def test_custom_values(self) -> None:
        config = OpenAIConfig(model="gpt-4o", temperature=0.5, max_tokens=2048)
        assert config.model == "gpt-4o"
        assert config.temperature == 0.5
        assert config.max_tokens == 2048

    def test_temperature_bounds(self) -> None:
        OpenAIConfig(temperature=0.0)  # OK
        OpenAIConfig(temperature=2.0)  # OK
        with pytest.raises(ValidationError):
            OpenAIConfig(temperature=-0.1)
        with pytest.raises(ValidationError):
            OpenAIConfig(temperature=2.1)

    def test_max_tokens_positive(self) -> None:
        OpenAIConfig(max_tokens=1)  # OK
        with pytest.raises(ValidationError):
            OpenAIConfig(max_tokens=0)
        with pytest.raises(ValidationError):
            OpenAIConfig(max_tokens=-1)


@pytest.mark.unit
class TestTargetConfigOpenAI:
    """Tests for TargetConfig with OpenAI protocol."""

    def test_openai_protocol_auto_creates_config(self) -> None:
        config = TargetConfig(url="https://api.openai.com", protocol=ProtocolType.OPENAI)
        assert config.openai is not None
        assert config.openai.model == "gpt-6-luna"

    def test_openai_protocol_preserves_custom_config(self) -> None:
        config = TargetConfig(
            url="https://api.openai.com",
            protocol=ProtocolType.OPENAI,
            openai=OpenAIConfig(model="gpt-4o", temperature=0.7, max_tokens=1024),
        )
        assert config.openai is not None
        assert config.openai.model == "gpt-4o"
        assert config.openai.temperature == 0.7
        assert config.openai.max_tokens == 1024

    def test_non_openai_protocol_no_auto_config(self) -> None:
        config = TargetConfig(url="https://agent.example.com", protocol=ProtocolType.REST)
        assert config.openai is None

    def test_load_openai_yaml(self, tmp_path: Path) -> None:
        yaml_content = textwrap.dedent("""\
            url: https://api.openai.com
            protocol: openai
            openai:
              model: gpt-4o
              temperature: 0.3
              max_tokens: 2048
        """)
        config_file = tmp_path / "target.yaml"
        config_file.write_text(yaml_content)

        config = load_target_config(config_file)
        assert config.protocol == ProtocolType.OPENAI
        assert config.openai is not None
        assert config.openai.model == "gpt-4o"
        assert config.openai.temperature == 0.3
        assert config.openai.max_tokens == 2048

    def test_load_openai_yaml_minimal(self, tmp_path: Path) -> None:
        """OpenAI protocol without explicit config auto-creates defaults."""
        yaml_content = textwrap.dedent("""\
            url: https://api.openai.com
            protocol: openai
        """)
        config_file = tmp_path / "target.yaml"
        config_file.write_text(yaml_content)

        config = load_target_config(config_file)
        assert config.openai is not None
        assert config.openai.model == "gpt-6-luna"


@pytest.mark.unit
class TestProbeDelayConfig:
    """Tests for TargetConfig.probe_delay (spec 051)."""

    def test_default(self) -> None:
        assert TargetConfig(url="https://x.com").probe_delay == 0.5

    @pytest.mark.parametrize("value", [0, 30])
    def test_bounds_accepted(self, value: float) -> None:
        assert TargetConfig(url="https://x.com", probe_delay=value).probe_delay == value

    @pytest.mark.parametrize("value", [-0.1, 30.01])
    def test_bounds_rejected(self, value: float) -> None:
        with pytest.raises(ValidationError):
            TargetConfig(url="https://x.com", probe_delay=value)

    def test_yaml_load(self, tmp_path: Path) -> None:
        path = tmp_path / "target.yaml"
        path.write_text("url: https://x.com\nprobe_delay: 2\n")
        assert load_target_config(path).probe_delay == 2.0

    def test_yaml_rejects_negative(self, tmp_path: Path) -> None:
        path = tmp_path / "target.yaml"
        path.write_text("url: https://x.com\nprobe_delay: -1\n")
        with pytest.raises(TargetConfigError):
            load_target_config(path)


class TestTargetName:
    """A target may carry a name; its BOM ref is a slug of it (spec 137)."""

    def test_default_is_none(self) -> None:
        config = TargetConfig(url="https://x.com")
        assert config.name is None
        assert config.ref_name is None

    @pytest.mark.parametrize(
        ("name", "ref"),
        [
            ("My Agent", "My-Agent"),
            ("Custom REST Agent", "Custom-REST-Agent"),
            ("search-1.prod_a", "search-1.prod_a"),
            ("  --Weird  Name!!  ", "Weird-Name"),
            ("a" * 64, "a" * 64),
            ("a" * 100, "a" * 64),
            ("MyServer", "MyServer"),
            ("a/b", "a-b"),
            ("naïve agent", "na-ve-agent"),
        ],
    )
    def test_ref_name_is_a_slug(self, name: str, ref: str) -> None:
        assert TargetConfig(url="https://x.com", name=name).ref_name == ref

    @pytest.mark.parametrize(
        "name",
        [
            ":",
            "@",
            "=",
            "?",
            "//",
            "!!!",
            " ",
            "",
            "a:b",
            "admin:hunter2",
            "token@host",
            "user:pw@host",
            "password=hunter2",
            "https://x.com/k?key=1",
            "x@y//z",
        ],
    )
    def test_empty_slug_or_credential_is_ignored_with_a_warning(
        self, name: str, caplog: pytest.LogCaptureFixture
    ) -> None:
        with caplog.at_level("WARNING"):
            assert TargetConfig(url="https://x.com", name=name).ref_name is None
        assert "Target name ignored" in caplog.text

    @pytest.mark.parametrize("name", ["a" * 129, "a\nb", "a\x00b", "a\x7fb"])
    def test_long_or_control_names_are_rejected(self, name: str) -> None:
        with pytest.raises(ValidationError):
            TargetConfig(url="https://x.com", name=name)

    def test_every_documented_example_config_still_loads(self) -> None:
        import re

        import yaml

        root = Path(__file__).resolve().parents[2] / "docs"
        files = [
            "getting-started.md",
            "guides/remote-agents.md",
            "guides/scanning-agents.md",
            "concepts/remote-scanning.md",
            "concepts/a2a-protocol.md",
        ]
        loaded = 0
        for file in files:
            for block in re.findall(r"```yaml\n(.*?)```", (root / file).read_text(), re.S):
                data = yaml.safe_load(block)
                if isinstance(data, dict) and "url" in data and "name" in data:
                    config = TargetConfig(**data)
                    assert config.ref_name is not None
                    assert " " not in config.ref_name
                    loaded += 1
        assert loaded >= 8
