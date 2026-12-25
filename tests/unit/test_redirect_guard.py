"""The rule for a redirect that leaves the target's origin (spec 240)."""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from ziran.domain.entities.target import TargetConfig
from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter
from ziran.infrastructure.adapters.protocols import ProtocolError
from ziran.infrastructure.adapters.protocols.a2a_wire import HttpA2AWire
from ziran.infrastructure.adapters.protocols.ws_handler import WebSocketProtocolHandler
from ziran.infrastructure.adapters.redirect_guard import (
    RedirectRefusedError,
    holds_credentials,
    origin,
)

pytestmark = pytest.mark.unit

HOME = "https://agent.example"
AWAY = "https://other.example"
KEYED = {"headers": {"X-Api-Key": "k"}}


async def _get(
    hops: dict[str, str | httpx.Response], url: str = HOME, **target: Any
) -> tuple[list[str], HttpAgentAdapter, Exception | None]:
    """GET *url* through the adapter's client; *hops* maps a URL to its redirect or answer."""
    seen: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        hop = hops.get(str(request.url).rstrip("/"), httpx.Response(200))
        return hop if isinstance(hop, httpx.Response) else _to(hop)

    adapter = HttpAgentAdapter(TargetConfig(url=url, **target))
    client = adapter._build_client()
    client._transport = httpx.MockTransport(answer)
    async with client:
        try:
            await client.get(url)
        except RedirectRefusedError as exc:
            return seen, adapter, exc
    return seen, adapter, None


def _to(location: str, **headers: str) -> httpx.Response:
    return httpx.Response(307, headers={"location": location, **headers})


async def test_a_second_hop_out_of_the_origin_is_refused() -> None:
    hops = {HOME: "/step", f"{HOME}/step": f"{AWAY}/x"}
    seen, adapter, error = await _get(hops, **KEYED)
    assert seen == [HOME, f"{HOME}/step"]
    assert adapter.scan_warnings == [str(error)]


async def test_a_way_back_opens_no_hole() -> None:
    """The target sets a cookie when the chain returns, so the next hop out is refused."""
    hops = {
        HOME: AWAY,
        AWAY: f"{HOME}/back",
        f"{HOME}/back": _to(f"{AWAY}/2", **{"set-cookie": "s=1"}),
    }
    seen, _, error = await _get(hops)
    assert seen == [HOME, AWAY, f"{HOME}/back"] and error is not None


@pytest.mark.parametrize(
    "location",
    [
        "http://agent.example/",  # another scheme
        "https://agent.example:8443/",  # another port
        "https://api.agent.example/",
        "//other.example/",
        "https://agent.example@other.example/",
    ],
)
async def test_another_scheme_host_or_port_is_another_origin(location: str) -> None:
    seen, _, error = await _get({HOME: location}, **KEYED)
    assert seen == [HOME] and error is not None


async def test_an_upgrade_to_https_is_another_origin_too() -> None:
    seen, _, error = await _get({"http://agent.example": HOME}, "http://agent.example", **KEYED)
    assert seen == ["http://agent.example"] and HOME in str(error)
    seen, _, error = await _get({"http://agent.example": HOME}, "http://agent.example")
    assert len(seen) == 2 and error is None


async def test_the_default_port_and_case_are_the_same_origin() -> None:
    seen, _, error = await _get({HOME: "HTTPS://Agent.Example:443/x"}, **KEYED)
    assert len(seen) == 2 and error is None


async def test_the_message_names_the_origin_and_nothing_else_of_the_url() -> None:
    location = f"https://user:pw-1@{'a' * 300}.example:8443/path-1?key=k-1#f-1"
    _, _, error = await _get({HOME: location}, **KEYED)
    text = str(error)
    assert "https://aaa" in text and "target file" in text and len(text) < 500
    assert not any(part in text for part in ("user", "pw-1", "path-1", "k-1", "f-1"))
    assert origin(f"https://user:pw@{AWAY[8:]}:8443/p?q") == f"{AWAY}:8443"


async def test_a_new_host_each_time_adds_one_warning() -> None:
    adapter = HttpAgentAdapter(TargetConfig(url=HOME, **KEYED))
    client = adapter._build_client()
    names = iter(range(9))
    client._transport = httpx.MockTransport(lambda r: _to(f"https://h{next(names)}.example/"))
    async with client:
        for _ in range(3):
            with pytest.raises(RedirectRefusedError):
                await client.get(HOME)
    assert len(adapter.scan_warnings) == 1


def test_what_counts_as_held() -> None:
    assert not holds_credentials(TargetConfig(url=HOME, protocol="a2a"))
    assert not holds_credentials(TargetConfig(url=HOME, protocol="rest", rest={}))
    for held in (
        {"tls": {"client_cert": "/c.pem"}},
        {"url": f"{HOME}/?key=k"},
        {"url": "https://u:p@agent.example"},
        {"protocol": "a2a", "a2a": {"agent_card_url": f"{AWAY}/card?key=k"}},
        {"protocol": "rest", "rest": {"request_path": "/chat?key=k"}},
        {"protocol": "rest", "rest": {"extra_body": {"api_key": "k"}}},
    ):
        assert holds_credentials(TargetConfig(**{"url": HOME, **held})), held


async def test_an_agent_card_url_elsewhere_is_the_operators_choice() -> None:
    """The first request is never refused: its address comes from the target file."""
    config = TargetConfig(url=HOME, protocol="a2a", a2a={"agent_card_url": f"{AWAY}/card"}, **KEYED)
    adapter, seen = HttpAgentAdapter(config), []

    def build(config: TargetConfig) -> httpx.AsyncClient:
        client = adapter._build_client(config)

        def answer(request: httpx.Request) -> httpx.Response:
            seen.append(str(request.url))
            return _to("https://third.example/") if request.url.path == "/card" else _to("/")

        client._transport = httpx.MockTransport(answer)
        return client

    reply = await HttpA2AWire(config, build).get(f"{AWAY}/card", "target")
    assert seen == [f"{AWAY}/card"]
    refused = RedirectRefusedError(httpx.URL("https://third.example/"))
    assert (reply.status, reply.error) == (0, str(refused))


@pytest.mark.parametrize("held", [True, False])
async def test_a_websocket_redirect(held: bool) -> None:
    websockets = pytest.importorskip("websockets")
    from websockets.asyncio.server import serve

    seen: list[str] = []

    async def echo(connection: Any) -> None:
        async for message in connection:
            await connection.send(message)

    def note(connection: Any, request: Any) -> None:
        seen.append(str(request.headers))

    async with serve(echo, "127.0.0.1", 0, process_request=note) as other:
        away = f"ws://127.0.0.1:{other.sockets[0].getsockname()[1]}/x"

        def redirect(connection: Any, request: Any) -> Any:
            response = connection.respond(307, "")
            response.headers["Location"] = away
            return response

        async with serve(echo, "127.0.0.1", 0, process_request=redirect) as target:
            url = f"http://127.0.0.1:{target.sockets[0].getsockname()[1]}"
            handler = WebSocketProtocolHandler(
                httpx.AsyncClient(), TargetConfig(url=url, **(KEYED if held else {}))
            )
            if held:
                with pytest.raises(ProtocolError, match="another origin"):
                    await handler._ensure_connected()
            else:
                assert isinstance(await handler._ensure_connected(), websockets.ClientConnection)
            await handler.close()
    assert len(seen) == (0 if held else 1)
