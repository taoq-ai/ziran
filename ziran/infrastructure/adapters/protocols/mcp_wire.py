"""HTTP implementation of the direct MCP tool calls (spec 224).

The wire has a client and an MCP session of its own, so a tool call shares no state with the
prompts of the scan. It is built by the adapter, so the exploitation scope, authentication, TLS
and proxy apply to it. It follows redirects on the server's own origin only and reads a bounded
answer.
"""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

import httpx

from ziran.domain.entities.exploitation import ScopeError
from ziran.domain.interfaces.mcp_wire import McpReply, McpWire
from ziran.domain.probe_markers import mark_probe
from ziran.infrastructure.adapters.http_adapter import _probe_headers
from ziran.infrastructure.adapters.protocols import ProtocolError
from ziran.infrastructure.adapters.protocols.mcp_handler import MCPProtocolHandler

if TYPE_CHECKING:
    from collections.abc import Callable

    from ziran.domain.entities.target import TargetConfig

MAX_ANSWER = 4 << 20
MAX_TOTAL = 32 << 20


class _RefusedError(httpx.RequestError):
    """An answer ziran does not read. The text is ours."""


def _origin(url: str) -> tuple[str, str | None, int | None]:
    parts = urlsplit(url)
    return parts.scheme, parts.hostname, parts.port or {"http": 80, "https": 443}.get(parts.scheme)


class _BoundedHandler(MCPProtocolHandler):
    received = 0

    def _listen_for_list_changes(self) -> None:
        """No list-change stream: the tools are listed once."""

    async def _post(self, payload: dict[str, Any], headers: dict[str, str]) -> httpx.Response:
        url, body = self._config.normalized_url, bytearray()
        headers = {**headers, "Accept-Encoding": "identity"}  # so the limit counts plain bytes
        async with self._client.stream("POST", url, json=payload, headers=headers) as response:
            if response.headers.get("content-encoding", "identity") != "identity":
                raise _RefusedError("the answer is compressed")
            async for chunk in response.aiter_raw():
                body += chunk
                self.received += len(chunk)
                if len(body) > MAX_ANSWER or self.received > MAX_TOTAL:
                    raise _RefusedError("the answer is too large")
        return httpx.Response(
            response.status_code,
            headers=response.headers,
            content=bytes(body),
            request=response.request,
        )


class HttpMcpWire(McpWire):
    """*build_client* makes an ``httpx.AsyncClient`` for the target (auth, TLS, proxy, scope)."""

    def __init__(
        self, config: TargetConfig, build_client: Callable[[TargetConfig], httpx.AsyncClient]
    ) -> None:
        super().__init__(config)
        self._build = build_client
        self._open: tuple[httpx.AsyncClient, _BoundedHandler] | None = None

    def _handler(self) -> _BoundedHandler:
        if self._open is None:
            client = self._build(self.config)
            hooks = client.event_hooks
            hooks["request"].append(self._same_origin)
            client.event_hooks = hooks
            self._open = client, _BoundedHandler(client, self.config)
        return self._open[1]

    async def _same_origin(self, request: httpx.Request) -> None:
        if _origin(str(request.url)) != _origin(self.config.normalized_url):
            raise _RefusedError("the server redirects to another origin")

    async def list_tools(self, timeout: float) -> tuple[list[dict[str, Any]], str | None]:
        handler = self._handler()
        try:
            async with asyncio.timeout(timeout):
                tools = await handler._list_pages("tools/list", "tools")
        except TimeoutError:
            return [], "tools/list: no answer in time"
        except ScopeError:
            return [], "tools/list: outside the exploitation scope"
        return tools, "; ".join(handler.inventory_issues) or None

    async def call(self, name: str, arguments: dict[str, Any], timeout: float) -> McpReply:
        token = _probe_headers.set(mark_probe(self.config.probe_markers))
        try:
            async with asyncio.timeout(timeout):
                return McpReply(await self._handler().call_tool(name, arguments), answered=True)
        except TimeoutError:
            return McpReply(error="no reply in time")
        except ScopeError:
            return McpReply(error="outside the exploitation scope")
        except ProtocolError as exc:
            if exc.status_code is not None:
                busy = exc.status_code in (429, 503)
                return McpReply(error=f"HTTP {exc.status_code}", busy=busy)
            if exc.rpc_code is not None:
                return McpReply(error=f"JSON-RPC error {exc.rpc_code}", answered=True)
            refused = isinstance(exc.__cause__, _RefusedError)
            return McpReply(error=str(exc.__cause__) if refused else "no usable reply")
        except (ValueError, RecursionError):  # a value from the server's schema has no JSON form
            return McpReply(error="the call could not be written")
        finally:
            _probe_headers.reset(token)

    async def close(self) -> None:
        if self._open is not None:
            client, handler = self._open
            await handler.close()
            await client.aclose()
