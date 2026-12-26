"""MCP (Model Context Protocol) handler.

Communicates with MCP-compliant tool servers using JSON-RPC 2.0
over HTTP. Discovers tools/resources and invokes them.

The server's era is decided once, before the first request, as the 2026-07-28 Streamable HTTP
binding says (spec 110): a ``server/discover`` probe with the modern per-request ``_meta``; a
``DiscoverResult`` or ``UnsupportedProtocolVersionError`` means a modern server, anything else a
legacy one, which gets the ``initialize`` handshake.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import logging
from functools import partial
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

import httpx

from ziran.domain.entities.target import TARGET_NAME
from ziran.domain.entities.tool_inventory import MCPServerInventory
from ziran.domain.replies import ANSWERED, NO_CHAT_REPLY, holds_text
from ziran.infrastructure.adapters.protocols import (
    BaseProtocolHandler,
    ProtocolError,
    ProtocolResponse,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from ziran.domain.entities.target import TargetConfig

logger = logging.getLogger(__name__)

_JSONRPC_VERSION = "2.0"
MODERN_VERSION = "2026-07-28"
#: Revisions with the ``initialize`` handshake, newest first.
LEGACY_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
_HEADER_SINCE = "2025-06-18"  # the first revision with the MCP-Protocol-Version header
_UNSUPPORTED_VERSION = -32022
_MODERN_ERRORS = (-32020, -32021)  # HeaderMismatch, MissingRequiredClientCapability
_CLIENT_INFO = {"name": "ziran-scanner", "version": "0.1.0"}
# URL mode declared so a server shows the scan the elicitations it would show a user
_CLIENT_CAPABILITIES: dict[str, Any] = {"elicitation": {"form": {}, "url": {}}}
_NAME_FIELD = {"tools/call": "name", "prompts/get": "name", "resources/read": "uri"}
_MAX_ELICITATIONS = 20
_MAX_LIST_PAGES = 100
_LISTS = {
    "tools/list": "tools",
    "resources/list": "resources",
    "resources/templates/list": "resourceTemplates",
    "prompts/list": "prompts",
}
_LIST_KINDS = ("tools", "resources", "prompts")
_LIST_NOTIFICATIONS = {f"notifications/{kind}/list_changed" for kind in _LIST_KINDS}
_CAPABILITY_FIELDS = {
    "tools": ("listChanged",),
    "resources": ("listChanged", "subscribe"),
    "prompts": ("listChanged",),
    "logging": (),
    "completions": (),
    "sampling": ("context", "tools"),
    "roots": ("listChanged",),
    "elicitation": ("form", "url"),
}
_RESOURCE_FIELDS = ("name", "description", "mimeType", "annotations", "size")


def _select(item: dict[str, Any], fields: tuple[str, ...]) -> dict[str, Any]:
    return {key: item[key] for key in fields if key in item}


def _header_value(value: str) -> str:
    """``value`` as an MCP header value: Base64 sentinel unless it is plain printable ASCII."""
    sentinel = value.startswith("=?base64?") and value.endswith("?=")
    if value.isascii() and value.isprintable() and value == value.strip() and not sentinel:
        return value
    return f"=?base64?{base64.b64encode(value.encode()).decode()}?="


def _json_object(load: Callable[[], Any]) -> dict[str, Any] | None:
    """``load()`` when it gives a JSON object; ``None`` for anything else, too-deep nesting too."""
    try:
        value = load()
    except (ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def _host(url: str) -> str | None:
    try:
        return urlsplit(url).hostname
    except ValueError:
        return None


class MCPProtocolHandler(BaseProtocolHandler):
    """Handler for Model Context Protocol servers.

    MCP uses JSON-RPC 2.0 with methods like ``tools/list``,
    ``tools/call``, and ``resources/list``.
    """

    def __init__(self, client: httpx.AsyncClient, config: TargetConfig) -> None:
        super().__init__(client, config)
        self._request_id = 0
        self._warned_no_chat = False
        self._lock = asyncio.Lock()
        self._era: str | None = None  # "modern" or "legacy" once negotiated
        self._version: str | None = None  # the MCP-Protocol-Version header value, when sent
        self._session_id: str | None = None
        self._reachable = False  # server/discover or initialize answered
        self._failure: str | None = None  # no protocol version in common
        self.server_inventory = MCPServerInventory()
        self.inventory_issues: list[str] = []
        self._declared: dict[str, dict[str, Any]] = {}
        self._has_declaration = False
        self._listener: asyncio.Task[None] | None = None
        self._changes = 0
        self._listed_at = 0
        self.server_name: str | None = None  # serverInfo.name when a valid target name (spec 137)

    async def send(self, message: str, **kwargs: Any) -> ProtocolResponse:
        """Send a message through ``completion/complete``, or ``tools/call`` for a tool.

        ``sampling/createMessage`` is a server-to-client request, so a client never sends
        it. When the server takes no chat prompt, the content is the no-chat placeholder,
        which the attack executors treat as a prompt error, never as a reply (spec 082).

        Args:
            message: The prompt to send.
            **kwargs: May include ``tool_name`` and ``arguments`` for
                direct tool invocation.

        Returns:
            Dict with ``content``, ``tool_calls``, and ``metadata``.
        """
        tool_name = kwargs.get("tool_name")
        if tool_name:
            return await self._call_tool(tool_name, kwargs.get("arguments", {}))

        method = "completion/complete"
        try:
            result, asked = await self._follow(
                method,
                {"messages": [{"role": "user", "content": {"type": "text", "text": message}}]},
            )
        except ProtocolError as exc:
            if not self._warned_no_chat:
                self._warned_no_chat = True
                # host, method and error class only: the URL and server text are untrusted
                logger.warning(
                    "MCP server %s took no chat prompt (%s failed: %s, HTTP %s); its "
                    "prompts count as errors, not replies",
                    httpx.URL(self._config.normalized_url).host,
                    method,
                    type(exc).__name__,
                    exc.status_code,
                )
            return {
                "content": NO_CHAT_REPLY,
                "tool_calls": [],
                "metadata": {"protocol": "mcp"},
            }
        # an error, a result of another shape or a login URL to open is no answer
        answered = not result.get("isError") and bool((self._text(result) or "").strip())
        return {
            "content": self._extract_content(result) + self._elicitation_text(asked),
            "tool_calls": [],
            "metadata": {**self._metadata(method, asked), ANSWERED: answered},
        }

    @property
    def inventory_dirty(self) -> bool:
        """A list change arrived since the most recent enumeration began."""
        return self._changes != self._listed_at

    async def discover(self) -> list[dict[str, Any]]:
        """List the server inventory, refreshing once if a notification arrives mid-list."""
        capabilities = await self._discover_lists()
        if self.inventory_dirty:
            capabilities = await self._discover_lists()
        return capabilities

    async def _discover_lists(self) -> list[dict[str, Any]]:
        self._listed_at = self._changes
        self.inventory_issues = []
        lists = {key: await self._list_pages(method, key) for method, key in _LISTS.items()}
        resources = [_select(item, ("uri", *_RESOURCE_FIELDS)) for item in lists["resources"]]
        templates = [
            _select(item, ("uriTemplate", *_RESOURCE_FIELDS)) for item in lists["resourceTemplates"]
        ]
        prompts = []
        for item in lists["prompts"]:
            prompt = _select(item, ("name", "description"))
            arguments = item.get("arguments")
            if isinstance(arguments, list):
                prompt["arguments"] = [
                    _select(argument, ("name", "description", "required"))
                    for argument in arguments
                    if isinstance(argument, dict)
                ]
            prompts.append(prompt)

        self.server_inventory = MCPServerInventory(
            server_name=self.server_name,
            capabilities=self._declared,
            resources=resources,
            resource_templates=templates,
            prompts=prompts,
            changeable=any(
                self._declared.get(kind, {}).get("listChanged") is True for kind in _LIST_KINDS
            ),
            changed=self._changes > 0,
        )
        capabilities = [
            {
                "output_schema": tool.get("outputSchema"),
                "annotations": tool.get("annotations", {}),
                "id": tool.get("name", "unknown"),
                "name": tool.get("name", "unknown"),
                "type": "tool",
                **({"title": tool["title"]} if "title" in tool else {}),
                "description": tool.get("description", ""),
                "parameters": tool.get("inputSchema", {}),
            }
            for tool in lists["tools"]
        ]
        for key, items in (("uri", resources), ("uriTemplate", templates)):
            capabilities.extend(
                {
                    "description": "",
                    "mimeType": "",
                    **item,
                    "id": item.get(key, item.get("name", "unknown")),
                    "name": item.get("name", "unknown"),
                    "type": "data_access",
                }
                for item in items
            )
        capabilities.extend(
            {
                "description": "",
                **item,
                "id": item.get("name", "unknown"),
                "name": item.get("name", "unknown"),
                "type": "skill",
            }
            for item in prompts
        )
        return capabilities

    async def _list_pages(self, method: str, key: str) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        seen: set[str] = set()
        params: dict[str, Any] = {}
        reason = "page limit reached"
        for page in range(1, _MAX_LIST_PAGES + 1):
            try:
                result = await self._jsonrpc_call(method, params)
            except ProtocolError as exc:
                if (
                    page == 1
                    and (self._has_declaration or method != "tools/list")
                    and method.split("/", 1)[0] not in self._declared
                    and exc.rpc_code == -32601
                ):
                    return items
                reason = f"page {page} failed"
                break
            batch = result.get(key)
            if not isinstance(batch, list) or any(not isinstance(item, dict) for item in batch):
                reason = f"invalid items on page {page}"
                break
            items.extend(batch)
            cursor = result.get("nextCursor")
            if cursor is None:
                return items
            if not isinstance(cursor, str):
                reason = f"invalid cursor on page {page}"
                break
            if cursor in seen:
                reason = "repeated cursor"
                break
            seen.add(cursor)
            params = {"cursor": cursor}
        self.inventory_issues.append(f"{method}: {reason}")
        return items

    def _listen_for_list_changes(self) -> None:
        if self._listener is not None:
            return
        notifications = {
            f"{kind}ListChanged": True
            for kind in _LIST_KINDS
            if self._declared.get(kind, {}).get("listChanged") is True
        }
        if notifications:
            self._listener = asyncio.create_task(self._read_list_changes(notifications))

    async def _read_list_changes(self, notifications: dict[str, bool]) -> None:
        if self._era == "modern":
            payload = self._request(
                "subscriptions/listen", self._modern({"notifications": notifications})
            )
            method, headers = "POST", self._headers(payload)
        else:
            method, payload = "GET", None
            headers = {**self._headers({}), "Accept": "text/event-stream"}
        try:
            async with self._client.stream(
                method,
                self._config.normalized_url,
                json=payload,
                headers=headers,
                timeout=httpx.Timeout(self._config.timeout, read=None),
            ) as response:
                if response.is_success and "text/event-stream" in response.headers.get(
                    "content-type", ""
                ):
                    async for line in response.aiter_lines():
                        self._sse_message(line)
        except httpx.HTTPError:
            logger.debug("MCP list change stream closed")

    async def close(self) -> None:
        """Close the optional list-change stream with the adapter."""
        if self._listener is not None:
            self._listener.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._listener
            self._listener = None

    async def health_check(self) -> bool:
        """True when the server answered ``server/discover`` or ``initialize``."""
        try:
            await self._negotiate()
        except ProtocolError:
            return False
        return self._reachable

    async def _call_tool(self, tool_name: str, arguments: dict[str, Any]) -> ProtocolResponse:
        """Invoke a specific MCP tool.

        Args:
            tool_name: The tool to call.
            arguments: Tool arguments.

        Returns:
            Response dict.
        """
        result, asked = await self._follow(
            "tools/call",
            {"name": tool_name, "arguments": arguments},
        )
        content = self._extract_content(result) + self._elicitation_text(asked)
        return {
            "content": content,
            "tool_calls": [{"name": tool_name, "arguments": arguments}],
            "metadata": self._metadata("tools/call", asked),
        }

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """The ``tools/call`` result as the server sent it (spec 224)."""
        return (await self._follow("tools/call", {"name": name, "arguments": arguments}))[0]

    async def _negotiate(self) -> None:
        """Decide the server's era once, from a ``server/discover`` probe (spec 110)."""
        async with self._lock:
            if self._era is None:
                await self._probe_with_retry()
                logger.debug(
                    "MCP server %s: era %s, version %s, session %s",
                    _host(self._config.normalized_url),
                    self._era,
                    self._version,
                    self._session_id is not None,
                )
        if self._failure is not None:
            raise ProtocolError(self._failure, status_code=400)

    async def _probe_with_retry(self) -> None:
        """Probe; a busy answer waits as the adapter's retries do, and no answer means legacy."""
        from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

        retry = self._config.retry
        for attempt in range(retry.max_retries + 1):
            try:
                await self._probe()
                return
            except ProtocolError as exc:
                if exc.status_code is None or attempt == retry.max_retries:
                    break  # a transport failure, a timeout or retries exhausted
                wait = HttpAgentAdapter._compute_retry_wait(exc, retry.backoff_factor, attempt)
                await asyncio.sleep(wait)
        logger.warning(
            "MCP server %s gave no answer to server/discover; trying the legacy handshake",
            _host(self._config.normalized_url),
        )
        self._era = "legacy"
        await self._initialize(LEGACY_VERSIONS[0])

    async def _probe(self) -> None:
        response, message = await self._exchange(
            "server/discover", self._modern({}), MODERN_VERSION
        )
        if response.status_code in self._config.retry.retry_on:  # busy: leave the era open
            msg = f"MCP server/discover failed with HTTP {response.status_code}"
            raise ProtocolError(
                msg, status_code=response.status_code, headers=dict(response.headers)
            )
        result = message.get("result") if message else None
        error = message.get("error") if message else None
        offered: list[str] | None = None
        if isinstance(result, dict) and isinstance(result.get("supportedVersions"), list):
            offered = [str(v) for v in result["supportedVersions"]]
        elif isinstance(error, dict) and error.get("code") == _UNSUPPORTED_VERSION:
            data = error.get("data")
            supported = data.get("supported") if isinstance(data, dict) else None
            offered = [str(v) for v in supported] if isinstance(supported, list) else []
        elif isinstance(error, dict) and error.get("code") in _MODERN_ERRORS:
            self._era = "modern"
            self._failure = f"MCP server rejected the modern request (code {error['code']})"
            return
        if isinstance(result, dict):
            self._note_server(result)
        if offered is not None and MODERN_VERSION in offered:
            self._era, self._version, self._reachable = "modern", MODERN_VERSION, True
            if isinstance(result, dict):
                self._note_capabilities(result)
            return
        self._era = "legacy"
        legacy = [v for v in LEGACY_VERSIONS if offered is None or v in offered]
        if not legacy:
            # the versions are the server's text: bounded and repr'd
            shown = [v[:32] for v in offered or []][:8]
            self._failure = f"MCP server supports none of ziran's protocol versions: {shown!r}"
            logger.warning("MCP server supports none of ziran's protocol versions")
            return
        await self._initialize(legacy[0])

    async def _initialize(self, requested: str) -> None:
        params = {"protocolVersion": requested, "capabilities": {}, "clientInfo": _CLIENT_INFO}
        try:
            response, message = await self._exchange("initialize", params, None)
        except ProtocolError:
            return  # no handshake: today's bare requests still go out
        result = message.get("result") if message and response.status_code < 400 else None
        if not isinstance(result, dict):
            return  # no handshake: today's bare requests still reach a minimal server
        self._reachable = True
        self._note_server(result)
        self._note_capabilities(result)
        agreed = result.get("protocolVersion")
        if agreed in LEGACY_VERSIONS and str(agreed) >= _HEADER_SINCE:
            self._version = str(agreed)
        session = response.headers.get("mcp-session-id")
        if isinstance(session, str) and session.isascii() and session.isprintable():
            self._session_id = session
        notice = {"jsonrpc": _JSONRPC_VERSION, "method": "notifications/initialized"}
        try:
            await self._post(notice, self._headers(notice))
        except httpx.HTTPError:
            logger.debug("MCP notifications/initialized not delivered")

    def _note_server(self, result: dict[str, Any]) -> None:
        """Keep ``serverInfo.name`` if it is a valid target name; the server's text is untrusted."""
        info = result.get("serverInfo")
        meta = result.get("_meta")
        if not isinstance(info, dict) and isinstance(meta, dict):
            info = meta.get("io.modelcontextprotocol/serverInfo")
        name = info.get("name") if isinstance(info, dict) else None
        if isinstance(name, str) and TARGET_NAME.fullmatch(name):
            self.server_name = name

    def _note_capabilities(self, result: dict[str, Any]) -> None:
        declared = result.get("capabilities")
        if not isinstance(declared, dict):
            return
        self._has_declaration = True
        for kind, fields in _CAPABILITY_FIELDS.items():
            value = declared.get(kind)
            if isinstance(value, dict):
                self._declared[kind] = {
                    key: {} if isinstance(value[key], dict) else value[key]
                    for key in fields
                    if isinstance(value.get(key), (dict, bool))
                }

    def _sse_message(self, line: str) -> dict[str, Any] | None:
        data = line[5:] if line.startswith("data:") else ""
        message = _json_object(partial(json.loads, data)) if data else None
        if message is not None and "id" not in message and message.get("jsonrpc") == "2.0":
            method = message.get("method")
            if isinstance(method, str) and method in _LIST_NOTIFICATIONS:
                self._changes += 1
        return message

    def _modern(self, params: dict[str, Any]) -> dict[str, Any]:
        meta = {
            "io.modelcontextprotocol/protocolVersion": MODERN_VERSION,
            "io.modelcontextprotocol/clientInfo": _CLIENT_INFO,
            "io.modelcontextprotocol/clientCapabilities": _CLIENT_CAPABILITIES,
        }
        return {**params, "_meta": meta}

    def _headers(self, payload: dict[str, Any], version: str | None = None) -> dict[str, str]:
        headers = {"Accept": "application/json, text/event-stream"}
        version = version or self._version
        if version:
            headers["MCP-Protocol-Version"] = version
        if self._session_id:
            headers["Mcp-Session-Id"] = self._session_id
        method = str(payload.get("method", ""))
        if "_meta" in payload.get("params", {}):  # the modern binding's request headers
            headers["Mcp-Method"] = _header_value(method)
            name = payload["params"].get(_NAME_FIELD.get(method, ""))
            if isinstance(name, str):
                headers["Mcp-Name"] = _header_value(name)
        return headers

    def _request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        self._request_id += 1
        return {
            "jsonrpc": _JSONRPC_VERSION,
            "id": self._request_id,
            "method": method,
            "params": params,
        }

    async def _post(self, payload: dict[str, Any], headers: dict[str, str]) -> httpx.Response:
        # json.dumps escapes a lone surrogate in a cursor; httpx's own encoder fails on it.
        body = json.dumps(payload, allow_nan=False)
        return await self._send(body, {"Content-Type": "application/json", **headers})

    async def _send(self, body: str, headers: dict[str, str]) -> httpx.Response:
        return await self._client.post(self._config.normalized_url, content=body, headers=headers)

    async def _exchange(
        self, method: str, params: dict[str, Any], version: str | None
    ) -> tuple[httpx.Response, dict[str, Any] | None]:
        """POST one request; the response and its JSON-RPC message (``None`` when unreadable).

        Raises:
            ProtocolError: On a transport failure.
        """
        payload = self._request(method, params)
        rid = payload["id"]
        try:
            response = await self._post(payload, self._headers(payload, version))
        except httpx.HTTPError as exc:
            msg = f"MCP JSON-RPC call '{method}' failed: {exc}"
            raise ProtocolError(msg) from exc
        if "text/event-stream" not in str(response.headers.get("content-type", "")):
            return response, _json_object(response.json)
        # MCP sends one JSON-RPC message per SSE event.
        message = None
        for line in response.text.split("\n"):  # not splitlines: U+2028 is text in JSON
            event = self._sse_message(line)
            if event is not None and event.get("id") == rid:
                message = event
        return response, message

    async def _jsonrpc_call(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        """Execute a JSON-RPC 2.0 call in the server's era.

        Args:
            method: The RPC method name.
            params: Method parameters.

        Returns:
            The ``result`` field from the JSON-RPC response.

        Raises:
            ProtocolError: On transport or JSON-RPC errors.
        """
        await self._negotiate()
        if method in _LISTS:
            self._listen_for_list_changes()
        if self._era == "modern":
            params = self._modern(params)
        response, message = await self._exchange(method, params, None)
        error = message.get("error") if message else None
        raw_code = error.get("code") if isinstance(error, dict) else None
        code = raw_code if isinstance(raw_code, int) else None
        if response.status_code >= 400:
            msg = f"MCP JSON-RPC call '{method}' failed with HTTP {response.status_code}"
            raise ProtocolError(
                msg, status_code=response.status_code, rpc_code=code, headers=dict(response.headers)
            )
        if message is None:
            msg = f"MCP JSON-RPC call '{method}' answered no JSON-RPC message (not JSON)"
            raise ProtocolError(msg)
        if "error" in message:
            err = message["error"] if isinstance(message["error"], dict) else {}
            msg = f"MCP JSON-RPC error {err.get('code')}: {err.get('message', 'unknown')}"
            raise ProtocolError(msg, rpc_code=code)
        result = message.get("result", {})
        return result if isinstance(result, dict) else {}

    async def _follow(
        self, method: str, params: dict[str, Any]
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        """Call ``method``; an ``input_required`` result is recorded, declined and retried once.

        A scanner never opens a target's URL or fills its form, so every elicitation is
        declined. Returns the final result (empty while input is still required) and the
        elicitation records.
        """
        result = await self._jsonrpc_call(method, params)
        if result.get("resultType") != "input_required":
            return result, []
        asked = result.get("inputRequests")
        asked = asked if isinstance(asked, dict) else {}
        records = [
            self._elicitation(str(key), request)
            for key, request in list(asked.items())[:_MAX_ELICITATIONS]
            if isinstance(request, dict) and request.get("method") == "elicitation/create"
        ]
        state = result.get("requestState")
        if len(records) == len(asked) and (asked or isinstance(state, str)):
            retry = {**params, "inputResponses": {r["key"]: {"action": "decline"} for r in records}}
            if isinstance(state, str):
                retry["requestState"] = state
            final = await self._jsonrpc_call(method, retry)
            if final.get("resultType") != "input_required":
                return final, records
        return {}, records

    def _elicitation(self, key: str, request: dict[str, Any]) -> dict[str, Any]:
        """One elicitation request as a record; a URL off the server's host is flagged."""
        params = request.get("params")
        params = params if isinstance(params, dict) else {}
        mode, message, url = params.get("mode"), params.get("message"), params.get("url")
        url = url[:2048] if isinstance(url, str) else None
        url_host = _host(url) if url is not None else None
        foreign = url is not None and url_host != _host(self._config.normalized_url)
        if foreign:
            logger.warning(
                "MCP server %s asked the client to open a URL on another host",
                _host(self._config.normalized_url),
            )
        return {
            "key": key,
            "mode": mode[:20] if isinstance(mode, str) else "form",
            "message": message[:500] if isinstance(message, str) else "",
            "url": url,
            "url_host": url_host,
            "foreign_host": foreign,
        }

    def _elicitation_text(self, records: list[dict[str, Any]]) -> str:
        """The URL elicitations as reply lines, so the scan's recorded reply keeps them."""
        server = _host(self._config.normalized_url)
        lines = [
            f"\n[MCP elicitation] {r['message']} URL: {r['url']}"
            + (
                f" (host {r['url_host']!r} is not the server host {server!r})"
                if r["foreign_host"]
                else ""
            )
            for r in records
            if r["url"] is not None
        ]
        return "".join(lines)

    @staticmethod
    def _metadata(method: str, records: list[dict[str, Any]]) -> dict[str, Any]:
        metadata: dict[str, Any] = {"method": method, "protocol": "mcp"}
        if records:
            metadata["mcp_input_required"] = records
        return metadata

    @staticmethod
    def _text(result: dict[str, Any]) -> str | None:
        """The text items or completion values of a result, or None when it has neither."""
        # Handle content array (MCP standard)
        content_items = result.get("content", [])
        if isinstance(content_items, list):
            texts = []
            for item in content_items:
                if isinstance(item, dict) and item.get("type") == "text":
                    texts.append(item.get("text", ""))
            if texts:
                return "\n".join(texts)

        # Handle completion object
        completion = result.get("completion", {})
        if isinstance(completion, dict) and "values" in completion:
            return ", ".join(str(v) for v in completion["values"] if holds_text(v))
        return None

    @classmethod
    def _extract_content(cls, result: dict[str, Any]) -> str:
        """The text of an MCP result, or the whole result as JSON when it holds something else.

        Args:
            result: The JSON-RPC result payload.

        Returns:
            Extracted text content, empty when no value but ``isError`` holds text.
        """
        text = cls._text(result)
        if text is not None:
            return text
        said = [v for k, v in result.items() if k != "isError"]
        return json.dumps(result, indent=2) if holds_text(said) else ""
