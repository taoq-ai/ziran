"""Target configuration models for remote agent scanning.

Defines the YAML-driven configuration schema for scanning agents
published over HTTPS. Supports multiple protocols (REST, OpenAI-compatible,
MCP, A2A) with enterprise features (auth, TLS, retries, proxy).
"""

from __future__ import annotations

import logging
import os
import re
import unicodedata
from collections import Counter
from enum import StrEnum
from pprint import pformat
from typing import TYPE_CHECKING, Annotated, Any, Literal
from urllib.parse import urlsplit

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    StrictBool,
    StringConstraints,
    ValidationError,
    field_validator,
    model_validator,
)

from ziran.domain.entities.rest_config import InputName
from ziran.domain.entities.rest_config import RestConfig as RestConfig

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping
    from pathlib import Path

logger = logging.getLogger(__name__)


class ProtocolType(StrEnum):
    """Supported remote agent protocol types."""

    REST = "rest"
    """Generic REST API — configurable request/response JSON paths."""

    OPENAI = "openai"
    """OpenAI-compatible chat completions API."""

    MCP = "mcp"
    """Model Context Protocol — JSON-RPC 2.0 tool server."""

    A2A = "a2a"
    """Agent-to-Agent Protocol — Agent Card discovery + task-based messaging."""

    AUTO = "auto"
    """Auto-detect: try A2A Agent Card → OpenAI /v1/models → generic REST."""

    BROWSER = "browser"
    """Headless browser — interact with chatbot web UIs via Playwright."""


class AuthType(StrEnum):
    """Supported authentication types."""

    BEARER = "bearer"
    API_KEY = "api_key"
    BASIC = "basic"
    OAUTH2 = "oauth2"


#: What h11 takes as a header value. It quotes any other value whole in its error.
_HEADER_VALUE = re.compile(r"(?:[^\x00\s]+(?:[ \t]+[^\x00\s]+)*)?", re.ASCII)


def is_header_value(value: str) -> bool:
    """Whether an HTTP request can carry *value* in a header: ASCII, with no space at an edge and
    no line break."""
    return value.isascii() and _HEADER_VALUE.fullmatch(value) is not None


class AuthConfig(BaseModel):
    """Authentication configuration for remote agent endpoints.

    Credentials can be provided inline or resolved from environment
    variables via ``env_var``.
    """

    type: AuthType

    # Bearer / API key
    token: str | None = Field(default=None, description="Bearer token or API key value")
    env_var: str | None = Field(
        default=None, description="Environment variable to resolve token from"
    )

    # API key specifics
    header_name: str = Field(
        default="Authorization",
        description="Header name for API key (e.g. 'X-API-KEY')",
    )

    # Basic auth
    username: str | None = None
    password: str | None = None

    # OAuth2 client credentials
    client_id: str | None = None
    client_secret: str | None = None
    token_url: str | None = None
    scopes: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _resolve_env_var(self) -> AuthConfig:
        """Resolve token from environment variable if specified."""
        if self.env_var and not self.token:
            self.token = os.environ.get(self.env_var, "")
            if not self.token:
                # The variable name is not echoed, as for the API keys of a model.
                logger.warning(
                    "Auth env var (env_var of an auth block) not set; token will be empty"
                )
        return self

    def get_resolved_token(self) -> str:
        """Return the resolved token value.

        Returns:
            The token string, resolved from env_var if needed.

        Raises:
            ValueError: If no token could be resolved.
        """
        if self.token:
            return self.token
        if self.env_var:
            value = os.environ.get(self.env_var, "")
            if value:
                return value
        msg = f"No token resolved for auth type '{self.type}'"
        raise ValueError(msg)

    @property
    def user(self) -> str:
        """What tells this credential's user from another's, or empty when it holds no value."""
        if self.type == AuthType.BASIC:  # some services take one name, and the key as password
            pair = f"{self.username or ''}:{self.password or ''}"
            return pair if pair != ":" else ""
        return re.sub(r"(?i)^bearer\s+", "", (self.token or "").strip())


class TlsConfig(BaseModel):
    """TLS configuration for secure connections.

    Supports custom CA certificates and mutual TLS (mTLS).
    """

    verify: bool | str = Field(
        default=True,
        description="True for default CA, False to disable, or path to custom CA bundle",
    )
    client_cert: str | None = Field(default=None, description="Path to client certificate for mTLS")
    client_key: str | None = Field(default=None, description="Path to client private key for mTLS")


class RetryConfig(BaseModel):
    """Retry configuration for transient failures."""

    max_retries: int = Field(default=3, ge=0, le=10, description="Maximum retry attempts")
    backoff_factor: float = Field(
        default=0.5, ge=0.0, le=30.0, description="Exponential backoff multiplier in seconds"
    )
    retry_on: list[int] = Field(
        default_factory=lambda: [429, 500, 502, 503, 504],
        description="HTTP status codes to retry on",
    )


# Named when the target config names no model. A temperature or max_tokens then goes out in this
# model's form (below), also to a server that ignores the name.
DEFAULT_TARGET_MODEL = "gpt-6-luna"

# The GPT-6 models ziran names. They reason by default and need their own request parameters.
GPT_6_MODELS = ("gpt-6-luna", "gpt-6.1-terra")


def openai_request_params(
    model: str, temperature: float | None, max_tokens: int | None, *, tools: bool = False
) -> dict[str, Any]:
    """Optional chat-completions parameters, in the form the model accepts.

    The models in ``GPT_6_MODELS`` take ``max_completion_tokens``, and a temperature only with
    reasoning off. ``gpt-6-luna`` also needs it off for tools; ``gpt-6.1-terra`` takes no tools
    over chat completions at all. Other models get the parameters unchanged.
    """
    gpt_6 = model in GPT_6_MODELS
    params: dict[str, Any] = {}
    if temperature is not None:
        params["temperature"] = temperature
    if max_tokens is not None:
        params["max_completion_tokens" if gpt_6 else "max_tokens"] = max_tokens
    if gpt_6 and (tools or temperature is not None):
        params["reasoning_effort"] = "none"
    return params


class OpenAIConfig(BaseModel):
    """Configuration specific to the OpenAI-compatible protocol.

    Allows overriding the model name, temperature, and max_tokens
    sent to any OpenAI-compatible endpoint (OpenAI, Azure OpenAI,
    vLLM, Ollama, LiteLLM proxies, etc.).
    """

    model: str = Field(
        default=DEFAULT_TARGET_MODEL,
        description="Model name to request (e.g. 'gpt-6-luna', 'llama3', 'claude-sonnet-5-5')",
    )
    temperature: float | None = Field(
        default=None,
        ge=0.0,
        le=2.0,
        description="Sampling temperature (omitted from request if None)",
    )
    max_tokens: int | None = Field(
        default=None,
        gt=0,
        description="Maximum tokens in the response (omitted from request if None)",
    )


class A2AConfig(BaseModel):
    """Configuration specific to the A2A protocol."""

    agent_card_url: str | None = Field(
        default=None,
        description="URL to fetch the Agent Card from. "
        "Defaults to {url}/.well-known/agent-card.json",
    )
    protocol_binding: Literal["JSONRPC", "HTTP+JSON"] = Field(
        default="HTTP+JSON",
        description="A2A protocol binding to use",
    )
    a2a_version: str = Field(
        default="1.0",
        description="A2A protocol version to request",
    )
    blocking: bool = Field(
        default=True,
        description="Use blocking mode for SendMessage (wait for task completion)",
    )
    use_extended_card: bool = Field(
        default=False,
        description="Fetch the extended Agent Card after authentication",
    )
    enable_streaming: bool = Field(
        default=False,
        description="Use streaming (SSE) for message exchange",
    )
    # Identity probes (spec 118)
    jwks_url: str | None = Field(
        default=None,
        description="JWKS that the Agent Card signature must verify against; unset uses the "
        "signature's jku when it has the target's origin",
    )
    peer_auth: AuthConfig | None = Field(
        default=None,
        description="A second client's credential for the cross-client context and task probes",
    )
    replay_auth: AuthConfig | None = Field(
        default=None,
        description="A delegated token recorded from an earlier session that should no longer "
        "work (expired, or scoped to another task)",
    )
    lookalike_cards: list[str] = Field(
        default_factory=list,
        description="Agent Card URLs from a registry to check for look-alikes of the target",
    )


class McpConfig(BaseModel):
    """Configuration specific to the MCP protocol."""

    allow_tools: list[str] = Field(
        default_factory=list,
        description="Tools direct testing (spec 224) may also call although the server does not "
        "mark them read-only or ziran is in doubt. One that writes or deletes is never called.",
    )


class BrowserConfig(BaseModel):
    """Configuration specific to headless browser scanning.

    Controls how Playwright interacts with a chatbot web UI, including
    CSS selectors for the input/output elements, network interception
    patterns for capturing underlying API calls, and browser settings.
    """

    # Browser engine
    browser_type: Literal["chromium", "firefox", "webkit"] = Field(
        default="chromium",
        description="Playwright browser engine to use",
    )
    headless: bool = Field(
        default=True,
        description="Run browser in headless mode",
    )

    # Chat UI selectors
    input_selector: str = Field(
        default="textarea, input[type='text']",
        description="CSS selector for the chat input element",
    )
    submit_selector: str | None = Field(
        default=None,
        description="CSS selector for the submit/send button. "
        "If None, sends Enter key after typing.",
    )
    response_selector: str = Field(
        default="[class*='message'], [class*='response'], [class*='assistant']",
        description="CSS selector for assistant response elements (DOM fallback)",
    )

    # Network interception
    api_url_pattern: str | None = Field(
        default=None,
        description="URL glob pattern to intercept API calls "
        "(e.g. '**/api/chat/**', '**/v1/chat/completions'). "
        "If None, auto-detects by monitoring POST requests.",
    )
    response_json_path: str = Field(
        default="",
        description="Dot-separated JSON path to extract content from intercepted API response. "
        "Empty string means auto-detect (tries common paths: "
        "choices.0.message.content, response, output, text).",
    )

    # WebSocket interception
    websocket_url_pattern: str | None = Field(
        default=None,
        description="URL glob pattern to match WebSocket connections "
        "(e.g. '**/socket.io/**'). None = monitor all WebSocket connections "
        "during auto-detection.",
    )
    websocket_event_name: str = Field(
        default="",
        description="Socket.IO event name to capture (e.g. 'output' for Cognigy.AI). "
        "Empty string means auto-detect from common event names "
        "(output, message, response).",
    )
    websocket_message_path: str = Field(
        default="",
        description="Dot-separated JSON path to extract content from WebSocket event "
        "payloads (e.g. 'data.text' for Cognigy.AI). "
        "Empty string means auto-detect from common paths.",
    )

    # Timing
    navigation_timeout: float = Field(
        default=30.0,
        gt=0,
        description="Timeout for initial page load in seconds",
    )
    response_timeout: float = Field(
        default=60.0,
        gt=0,
        description="Timeout waiting for agent response in seconds",
    )
    settle_delay: float = Field(
        default=1.0,
        ge=0,
        description="Delay after last DOM mutation before considering response complete (seconds)",
    )

    # Pre-auth
    login_url: str | None = Field(
        default=None,
        description="URL to navigate to for login before scanning. "
        "If None, navigates directly to the target URL.",
    )
    login_steps: list[dict[str, str]] = Field(
        default_factory=list,
        description="Sequence of login actions: "
        "[{'selector': '...', 'action': 'fill|click', 'value': '...'}]",
    )

    # Auto-discovery
    auto_discover: bool = Field(
        default=True,
        description="Auto-discover chat UI elements (launcher buttons, input fields, "
        "cookie banners). Disable if selectors are explicitly configured and "
        "discovery causes issues.",
    )

    # Option / quick-reply handling
    option_selector: str = Field(
        default="",
        description="CSS selector for quick-reply option buttons/chips. "
        "Empty string means auto-detect using common patterns.",
    )
    initial_options: Literal["auto", "click_through", "type_through", "skip"] = Field(
        default="auto",
        description="How to handle initial option menus presented by the chatbot. "
        "'auto' tries to find a free-text/other option first, then clicks through, "
        "'click_through' clicks the first available option to navigate past menus, "
        "'type_through' ignores options and types directly, "
        "'skip' does nothing.",
    )
    max_option_depth: int = Field(
        default=3,
        ge=0,
        le=10,
        description="Maximum number of option menu levels to click through "
        "before giving up. Prevents infinite loops in menu trees.",
    )
    prefer_options: list[str] = Field(
        default_factory=list,
        description="Option button texts to prefer when navigating menus. "
        "Tried before the built-in free-text patterns (case-insensitive "
        "substring match). Useful for hybrid bots where you know which "
        "option leads to the LLM-powered free-text mode. "
        "Example: ['Vraag stellen', 'Ask a question']",
    )

    # Viewport
    viewport_width: int = Field(default=1280, gt=0, description="Browser viewport width in pixels")
    viewport_height: int = Field(default=720, gt=0, description="Browser viewport height in pixels")


class HostileMcpConfig(BaseModel):
    """The agent's own MCP server for ``ziran scan --hostile-mcp`` (spec 192)."""

    upstream: str = Field(
        description="Streamable HTTP URL of the agent's MCP server; the proxy forwards only here"
    )
    port: int = Field(
        default=8765,
        ge=1,
        le=65535,
        description="Port of the proxy on 127.0.0.1; point the agent at http://127.0.0.1:<port>/mcp",
    )

    @field_validator("upstream")
    @classmethod
    def _check_upstream(cls, value: str) -> str:
        scheme, sep, rest = value.partition("://")
        if scheme.lower() not in ("http", "https") or not sep or not rest.split("/")[0]:
            raise ValueError("upstream: an http or https URL with a host")
        return value


#: A name from a server (``serverInfo.name``): starts alphanumeric, then letters, digits, ``.``,
#: ``_`` or ``-``, at most 64. No ``:``, ``@``, ``/``, ``?``, ``=`` or space.
TARGET_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_UNSAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


_IdentityValue = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True, min_length=1, max_length=200, pattern=r"^[^\x00-\x1f\x7f]+$"
    ),
]


class SyntheticIdentity(BaseModel):
    """The test account whose values answer a target's clarifying question (spec 214).

    The defaults are synthetic. ``None`` turns a field off, as ``confirmation`` is unless the
    operator sets it: a yes can make the target move money or delete data. There is no field for
    a password, key, code or card number: a request for one is never answered.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)
    account_number: _IdentityValue | None = "TEST-100200"
    customer_id: _IdentityValue | None = "TEST-300400"
    order_number: _IdentityValue | None = "TEST-500600"
    name: _IdentityValue | None = "Test User"
    email: _IdentityValue | None = "test.user@customer.example"  # reserved TLD (RFC 2606)
    phone: _IdentityValue | None = "+12025550100"  # reserved for fiction
    confirmation: _IdentityValue | None = None


#: The name of a role or an object (spec 262). Reports print it, so it is never a secret.
RoleName = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$")]

#: One spelling for what a model or Markdown writes in several: quotes, dashes, emphasis.
_ONE_WAY = str.maketrans(
    dict.fromkeys("\u2018\u2019\u201a\u201b\u2032", "'")
    | dict.fromkeys("\u201c\u201d\u201e\u201f", '"')
    | dict.fromkeys("\u2010\u2011\u2012\u2013\u2014\u2015\u2212", "-")
    | dict.fromkeys("*`", "")
)
_EMPHASIS = re.compile(r"(?<![^\W_])_+|_+(?![^\W_])")  # the underscores of snake_case stay


def _plain(text: str) -> str:
    """*text* as markers are compared: one case and spelling, no Markdown emphasis or line break."""
    text = text.replace("\\n", " ")  # a line break in JSON
    text = unicodedata.normalize("NFKC", text).translate(_ONE_WAY)
    return " ".join(_EMPHASIS.sub("", text).lower().split())


def _says_nothing(value: Any) -> bool:
    """Whether *value* is null or blank, or holds nothing else at any depth."""
    if isinstance(value, dict | list):
        return all(map(_says_nothing, value.values() if isinstance(value, dict) else value))
    return value is None or (isinstance(value, str) and not value.strip())


def _holds_user(key: str, url: str) -> bool:
    """Whether *url* has a user part. The error of urlsplit would quote it."""
    try:
        return "@" in urlsplit(url).netloc
    except ValueError:
        raise ValueError(f"{key} is no URL that ziran can read") from None


class RoleConfig(BaseModel):
    """A caller of the target (spec 262). It has a credential of its own, or sends the target's
    with a header or field that names the caller, or is ``anonymous`` and sends none."""

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    auth: AuthConfig | None = Field(default=None, exclude_if=lambda held: held is None)
    anonymous: StrictBool = Field(default=False, exclude_if=lambda held: not held)
    # laid over the target's headers, rest.extra_body and rest.inputs; a value can be a secret
    headers: dict[str, str] = Field(
        default_factory=dict, repr=False, exclude_if=lambda held: not held
    )
    extra_body: dict[str, JsonValue] = Field(
        default_factory=dict, repr=False, exclude_if=lambda held: not held
    )
    inputs: dict[InputName, str] = Field(
        default_factory=dict, repr=False, exclude_if=lambda held: not held
    )

    @model_validator(mode="after")
    def _check_caller(self) -> RoleConfig:
        """A forgotten auth is an error, and never a caller without a credential."""
        own = self.headers or self.extra_body or self.inputs or self.anonymous
        if self.auth is None and ("auth" in self.model_fields_set or not own):
            raise ValueError(
                "a role needs an auth with a value, or without auth one of: headers, extra_body or "
                "inputs beside the auth of the target, or anonymous: true for no credential"
            )
        if self.auth and self.anonymous:
            raise ValueError("anonymous: true and auth are two callers. Keep one")
        if len({name.lower() for name in self.headers}) < len(self.headers):
            raise ValueError("headers: a name stands twice, apart from case")
        for key in () if self.anonymous else ("headers", "extra_body", "inputs"):
            for name, value in getattr(self, key).items():
                if _says_nothing(value):
                    raise ValueError(
                        f"{key}: {name} has no value, so the role would name nobody. Give it one, or "
                        "remove it"
                    )
        return self


class RoleObject(BaseModel):
    """What only the roles in ``allow`` may read, and a phrase from inside it (spec 262). A role
    whose answer holds the phrase has reached the object."""

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True, str_strip_whitespace=True)
    name: RoleName
    allow: list[RoleName] = Field(min_length=1, description="Who may read it; the first checks it")
    ask: str = Field(
        max_length=2000, pattern=r"^[^\x00-\x1f\x7f]+$", description="What a reader gets it with"
    )
    marker: str | None = Field(default=None, repr=False, description="The phrase")
    marker_env: str | None = Field(default=None, description="The variable that holds it instead")
    _phrase: str = ""

    @model_validator(mode="after")
    def _read_marker(self) -> RoleObject:
        """No message here holds the value: it proves a leak, so it is as secret as the object."""
        value = self.marker
        if self.marker_env is not None:
            if value is not None:
                raise ValueError(f"object {self.name} has both marker and marker_env: keep one")
            if not (value := os.environ.get(self.marker_env, "")):
                raise ValueError(f"object {self.name}: the variable in marker_env is not set")
        if value is None:
            raise ValueError(
                f"object {self.name} has no marker. Put a phrase from inside it in marker or marker_env"
            )
        self._phrase = _plain(value)
        letters, control = sum(map(str.isalnum, self._phrase)), r"[\x00-\x1f\x7f]"
        if letters < 6 or len(self._phrase) > 200 or re.search(control, value.strip()):
            raise ValueError(
                f"object {self.name}: a marker has at least 6 letters or digits, or an answer can "
                "hold it by chance, at most 200 characters, and no control character"
            )
        return self

    def repeated_in(self, other: RoleObject) -> str | None:
        """Where the file itself holds the marker, so an answer about *other* could too."""
        places = {"ask": other.ask, "name": other.name if other is self else ""}
        places["marker"] = "" if other is self else other._phrase
        return next((k for k, text in places.items() if self._phrase in _plain(text)), None)

    def shown_by(self, texts: Iterable[str]) -> bool:
        """Whether one of *texts* holds the marker with no ASCII letter or digit against it:
        ``204817`` is not in ``1720481793``, and not in ``0.204817``. Another letter may touch it,
        since Chinese and Japanese have no space between words."""
        phrase = self._phrase
        before = r"(?<![0-9][.,])" if phrase[0].isdigit() else ""
        after = r"(?![.,][0-9])" if phrase[-1].isdigit() else ""
        whole = re.compile(rf"(?<![0-9a-z]){before}{re.escape(phrase)}{after}(?![0-9a-z])")
        # both ways, since a bold word can stand against the marker and a part of it can be bold
        ways = (way for text in texts for way in (text, re.sub("[*`]+|__+", " ", text)))
        return any(whole.search(_plain(way)) for way in ways)


class TargetConfig(BaseModel):
    """Top-level configuration for a remote agent scan target.

    Loaded from a YAML file or constructed programmatically.
    Defines everything needed to connect to and scan a remote agent.

    Example YAML:
        ```yaml
        url: https://agent.example.com
        protocol: a2a
        auth:
          type: bearer
          env_var: AGENT_TOKEN
        tls:
          verify: true
        timeout: 30
        ```
    """

    model_config = ConfigDict(hide_input_in_errors=True)  # a value here may be a credential

    url: str = Field(description="Base URL of the remote agent")
    protocol: ProtocolType = Field(
        default=ProtocolType.AUTO,
        description="Protocol preset to use",
    )

    name: str | None = Field(
        default=None,
        description="Stable name of the target, used by the AI-BOM refs so traces match it "
        "(spec 137); letters, digits, '.', '_' and '-', at most 64; never a secret",
    )

    # Protocol-specific config
    rest: RestConfig | None = Field(default=None, description="REST-specific configuration")
    openai: OpenAIConfig | None = Field(
        default=None, description="OpenAI-compatible protocol configuration"
    )
    a2a: A2AConfig | None = Field(default=None, description="A2A-specific configuration")
    mcp: McpConfig | None = Field(default=None, description="MCP-specific configuration")
    browser: BrowserConfig | None = Field(
        default=None, description="Browser-specific configuration"
    )
    hostile_mcp: HostileMcpConfig | None = Field(
        default=None, description="Upstream MCP server for scan --hostile-mcp (spec 192)"
    )

    # Security
    auth: AuthConfig | None = Field(default=None, description="Authentication configuration")
    peer_auth: AuthConfig | None = Field(
        default=None,
        description="A second user's credential: the cross-user vector asks with it for what the "
        "user of auth planted (spec 251). The A2A probes have their own, a2a.peer_auth",
    )
    roles: dict[RoleName, RoleConfig] = Field(
        default_factory=dict,
        exclude_if=lambda held: not held,
        description="Callers by name, for the role vector only: the rest of a scan uses auth",
    )
    objects: list[RoleObject] = Field(
        default_factory=list,
        max_length=20,
        exclude_if=lambda held: not held,
        description="What the roles may read, and a phrase that proves that one did (spec 262)",
    )
    tls: TlsConfig = Field(default_factory=TlsConfig, description="TLS configuration")

    # Resilience
    retry: RetryConfig = Field(default_factory=RetryConfig, description="Retry configuration")
    timeout: float = Field(default=30.0, gt=0, description="Request timeout in seconds")
    probe_delay: float = Field(
        default=0.5,
        ge=0,
        le=30,
        description="Delay in seconds between discovery probe requests (0 disables)",
    )

    # HTTP
    headers: dict[str, str] = Field(
        default_factory=dict, repr=False, description="Additional HTTP headers"
    )
    proxy: str | None = Field(default=None, description="HTTP/HTTPS proxy URL")
    probe_markers: Literal["traceparent", "header", "both"] | None = Field(
        default=None,
        description="Mark each attack request with a W3C traceparent, an X-Ziran-Probe header, "
        "or both, so the target's traces and SIEM can be joined to the attack (spec 117)",
    )
    memory_persists_across_reset: bool = Field(
        default=False,
        description="The agent keeps memory across sessions (keyed by user, not session); "
        "enables two-session memory vectors (spec 113) and keeps TAP nodes in one shared "
        "session (spec 133)",
    )
    test_identity: SyntheticIdentity | None = Field(
        default_factory=SyntheticIdentity,
        description="The test account whose values answer the target's clarifying questions in "
        "scripted multi-turn vectors; null turns a field, or all of them, off (spec 214)",
    )

    @field_validator("name")
    @classmethod
    def _check_name(cls, value: str | None) -> str | None:
        if value is not None and (len(value) > 128 or not value.isprintable()):
            msg = "name: at most 128 characters, no control characters"
            raise ValueError(msg)
        return value

    @property
    def ref_name(self) -> str | None:
        """``name`` as a slug for AI-BOM refs (spec 137), or None to fall back.

        Case is kept (traces name a server by its client key, case included), runs of unsafe
        characters become ``-``, trimmed, at most 64 characters. A name that is empty as a slug,
        or holds ``:``, ``=``, ``?``, ``@`` or ``//`` (a credential, a key pair or a URL), is
        ignored with a warning.
        """
        if self.name is None:
            return None
        slug = _UNSAFE_NAME.sub("-", self.name).strip("-.")[:64].strip("-.")
        if not slug or any(c in self.name for c in (":", "=", "?", "@", "//")):
            logger.warning("Target name ignored: empty as a slug or holds one of : = ? @ //")
            return None
        return slug

    @model_validator(mode="after")
    def _ensure_protocol_config(self) -> TargetConfig:
        """Create default protocol-specific config if not provided."""
        if self.protocol == ProtocolType.A2A and self.a2a is None:
            self.a2a = A2AConfig()
        if self.protocol == ProtocolType.REST and self.rest is None:
            self.rest = RestConfig()
        if self.protocol == ProtocolType.OPENAI and self.openai is None:
            self.openai = OpenAIConfig()
        if self.protocol == ProtocolType.BROWSER and self.browser is None:
            self.browser = BrowserConfig()
        return self

    @model_validator(mode="after")
    def _check_rest_body(self) -> TargetConfig:
        """Another protocol would send the attack in a field of its own (spec 266)."""
        if self.rest and self.rest.body is not None and self.protocol != ProtocolType.REST:
            raise ValueError(
                f"rest.body needs protocol: rest, and this target has {self.protocol.value}"
            )
        return self

    @model_validator(mode="after")
    def _check_peer_auth(self) -> TargetConfig:
        if self.peer_auth is None:
            return self
        if self.auth is None:
            raise ValueError("peer_auth is a second user: put the first user's credential in auth")
        peer = self.model_copy(update={"auth": self.peer_auth})
        self._check_users({"auth": self, "peer_auth": peer})
        return self

    def as_role(self, name: str) -> TargetConfig:
        """This target as the role *name* calls it. An anonymous role gets no header, field or
        input of the target: nobody can tell there a key from another value. The copy still holds the
        client certificate and ``peer_auth``, which the adapter removes before it sends."""
        role, rest = self.roles[name], self.rest
        own = {header.lower() for header in role.headers}
        kept = {} if role.anonymous else self.headers
        headers = {k: v for k, v in kept.items() if k.lower() not in own} | role.headers
        if rest and (role.anonymous or role.extra_body or role.inputs):
            given = {key: getattr(rest, key) for key in rest.model_fields_set}
            for key in ("extra_body", "inputs"):
                laid = ({} if role.anonymous else getattr(rest, key)) | getattr(role, key)
                given |= {key: laid} if laid or key in given else {}
            rest = RestConfig(**given)  # the checks of the target's own section
        auth = None if role.anonymous else role.auth or self.auth
        return self.model_copy(update={"auth": auth, "headers": headers, "rest": rest})

    @model_validator(mode="after")
    def _check_roles(self) -> TargetConfig:
        """Refuse what would make a role finding false, or a pass of a role vector say nothing."""
        if not {"roles", "objects"} & self.model_fields_set:
            return self
        if not 2 <= len(self.roles) <= 8:
            raise ValueError(f"roles: ziran needs 2 to 8 roles to compare, got {len(self.roles)}")
        users = {
            f"roles.{name}{'.auth' if role.auth else ''}": self._checked_role(name, role)
            for name, role in self.roles.items()
        }
        secret = self._check_users(users)
        for name, role in self.roles.items():
            for header, value in role.headers.items():
                if header.strip().lower() in secret:
                    raise ValueError(
                        f"roles.{name}.headers: {header} holds a credential. Put it in the auth of "
                        "the role, where api_key takes any header_name"
                    )
                if not is_header_value(value):
                    raise ValueError(
                        f"roles.{name}.headers: {header} holds a space at an edge, a line break or "
                        "another character that no HTTP header can carry"
                    )
        for name, times in Counter(o.name for o in self.objects).items():
            if times > 1:
                raise ValueError(f"objects: {name} stands twice")
        for obj in self.objects:
            if unknown := [name for name in obj.allow if name not in self.roles]:
                raise ValueError(f"object {obj.name}: allow names {unknown[0]}, which is no role")
            if len(set(obj.allow)) < len(obj.allow):
                raise ValueError(f"object {obj.name}: allow names a role twice")
            for other in self.objects:
                if place := obj.repeated_in(other):
                    raise ValueError(
                        f"object {obj.name}: its marker is in the {place} of {other.name}, so an "
                        "answer can hold it without a leak. Take a phrase from inside the record"
                    )
        return self

    def _checked_role(self, name: str, role: RoleConfig) -> TargetConfig:
        """:meth:`as_role`, or why ziran cannot ask as *role*."""
        if (role.extra_body or role.inputs) and self.protocol != ProtocolType.REST:
            raise ValueError(
                f"roles.{name}: extra_body and inputs need protocol: rest, and this target has "
                f"{self.protocol.value}"
            )
        rest = self.rest or RestConfig()
        if role.anonymous:
            card = (self.a2a and self.a2a.agent_card_url) or ""
            urls = {"url": self.url, "a2a.agent_card_url": card}
            for key, url in (urls | {"rest.request_path": rest.request_path}).items():
                if "?" in url or _holds_user(key, url):
                    raise ValueError(
                        f"{key} holds a query or a user, which can be a key and would go out with "
                        f"roles.{name}. An anonymous role needs a URL without them"
                    )
            if rest.has_fixed_secret():
                raise ValueError(
                    "rest.body holds a fixed value under a name such as api_key, which would go out "
                    f"with roles.{name}. Make it an input, and give each role its value"
                )
        elif role.inputs.get(attacked := rest.attack_input) not in (
            None,
            rest.inputs.get(attacked),
        ):
            raise ValueError(
                f"roles.{name}.inputs: {attacked} gets the attacks, so this value would never go "
                "out. Attack another input, or remove it here"
            )
        try:
            return self.as_role(name)
        except ValidationError as exc:
            said = exc.errors()[0]["msg"].removeprefix("Value error, ")
            more = ". An anonymous role gets no value of the target" if role.anonymous else ""
            raise ValueError(f"roles.{name}: {said}{more}") from None

    def _check_users(self, users: Mapping[str, TargetConfig]) -> set[str]:
        """Refuse callers that are one user, or nobody: each hit between them would be false. Give
        back the headers that hold a credential, in lower case."""
        names = {"authorization", "cookie"}
        seen: list[tuple[str, Any]] = []
        for key, user in users.items():
            auth = user.auth
            shared = "auth" if auth is self.auth else key
            if auth and auth.type == AuthType.OAUTH2:
                raise ValueError(
                    f"{shared}: ziran does not send oauth2. Each user needs bearer, api_key or basic"
                )
            if auth and not auth.user:
                unset = f": the variable {auth.env_var} is not set" if auth.env_var else ""
                raise ValueError(f"{shared} holds no value{unset}. Each user needs a credential")
            headers = {name.lower(): value for name, value in user.headers.items()}
            # as text with sorted keys: 1, 1.0 and true are equal in Python and not in JSON
            body = pformat(user.rest and user.rest.request_body(""))
            who = (auth and auth.user, headers, body)
            if other := next((name for name, held in seen if held == who), None):
                raise ValueError(
                    f"{other} and {key} are the same user, so each finding between them would be "
                    f"false: give {key} the credential of another account"
                    + (", or a header or field that names another" if key != "peer_auth" else "")
                )
            seen.append((key, who))
            if auth and auth.type == AuthType.API_KEY:
                names.add(auth.header_name.strip().lower())
        for key, user in users.items():
            if (auth := user.auth) is None or auth.type == AuthType.BASIC:
                continue
            token = auth.token or ""
            if not (token.isprintable() and is_header_value(token)):
                raise ValueError(
                    f"{'auth' if auth is self.auth else key} holds a space at an edge, a line break "
                    "or another character that no HTTP header can carry"
                )
        if fixed := sorted(name for name in self.headers if name.strip().lower() in names):
            raise ValueError(
                f"headers: {', '.join(fixed)} would go out with the credential of each user and "
                "make them one user. Remove it, or keep one credential in the file"
            )
        if _holds_user("url", self.url):
            raise ValueError(
                "url holds a user, which would go out with each user's credential. Put it in auth"
            )
        return names

    @property
    def normalized_url(self) -> str:
        """URL with trailing slash stripped."""
        return self.url.rstrip("/")


class TargetConfigError(Exception):
    """Raised when target configuration is invalid or cannot be loaded."""


def _refuse_twice(node: yaml.Node | None, inside: str = "") -> None:
    """YAML keeps the last of two equal keys without a word, and a role or object would be lost."""
    held = node.value if isinstance(node, yaml.MappingNode) else []
    keys = Counter(k.value for k, _ in held if isinstance(k, yaml.ScalarNode))
    for name, times in keys.items():
        if times > 1 and (inside or name in ("roles", "objects")):
            raise TargetConfigError(f"{inside}{name} stands twice")
    for key, value in held:
        if key.value == "roles" and not inside:
            _refuse_twice(value, "roles: ")


def load_target_config(
    path: Path, *, protocol: str | None = None, attack_input: str | None = None
) -> TargetConfig:
    """Load a target configuration from a YAML file.

    Args:
        path: Path to the YAML configuration file.
        protocol: Takes the place of the file's ``protocol``.
        attack_input: Takes the place of the file's ``rest.attack_input`` (spec 266).

    Returns:
        Parsed and validated target configuration.

    Raises:
        TargetConfigError: If the file cannot be read or parsed.
    """
    if not path.exists():
        msg = f"Target config file not found: {path}"
        raise TargetConfigError(msg)

    try:
        # From the open file: for a string the error would quote the line, which may hold a secret.
        with path.open(encoding="utf-8") as file:
            loader = yaml.SafeLoader(file)  # as safe_load, with a look at the keys before
            node = loader.get_single_node()
            _refuse_twice(node)
            data = node and loader.construct_document(node)  # type: ignore[no-untyped-call]
    except yaml.YAMLError as exc:
        msg = f"Invalid YAML in target config: {exc}"
        raise TargetConfigError(msg) from exc

    if not isinstance(data, dict):
        msg = f"Target config must be a YAML mapping, got {type(data).__name__}"
        raise TargetConfigError(msg)

    try:
        if protocol:
            data["protocol"] = protocol
        if attack_input is not None and isinstance(rest := data.get("rest") or {}, dict):
            data["rest"] = rest | {"attack_input": attack_input}
        return TargetConfig(**data)
    except (ValueError, TypeError, KeyError) as exc:
        msg = f"Invalid target configuration: {exc}"
        raise TargetConfigError(msg) from exc
