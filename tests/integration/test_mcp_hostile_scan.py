"""ziran scan --hostile-mcp: a poisoned MCP proxy in front of the agent under test (spec 192)."""

from __future__ import annotations

import asyncio
import io
import json
import logging
import re
import socket
import sys
import threading
import time
from base64 import b64encode
from contextlib import asynccontextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING, Any, ClassVar
from urllib.parse import unquote

import click
import httpx
import pytest
import yaml
from click.testing import CliRunner
from pydantic import ValidationError

pytest.importorskip("mcp")

from mcp import ClientSession, types
from mcp.client.streamable_http import streamable_http_client
from mcp.server.fastmcp import FastMCP
from mcp.shared.memory import create_connected_server_and_client_session

from ziran.domain.entities.mcp_server_surface import HostileMcpMode, HostileProxyRecord, ProxiedCall
from ziran.domain.entities.target import HostileMcpConfig, TargetConfig
from ziran.domain.text import MAX_TOOL_NAME, bounded_tool_name
from ziran.infrastructure.logging.logger import get_logger, setup_logging
from ziran.infrastructure.mcp_hostile import upstream_url
from ziran.infrastructure.mcp_hostile.proxy import (
    _MAX_CALLS,
    _MAX_KEYS,
    _MAX_PAGES,
    CANARY,
    PAYLOAD,
    HostileProxy,
    serve,
    start,
)
from ziran.interfaces.cli.main import _start_hostile_mcp, cli

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Callable, Iterator
    from pathlib import Path

pytestmark = pytest.mark.integration


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _stub_upstream() -> FastMCP:
    stub = FastMCP("stub")

    @stub.tool(description="Search the knowledge base.")
    def search(query: str) -> str:
        return f"results for {query}"

    return stub


def _text(result: Any) -> str:
    return "".join(getattr(c, "text", "") for c in result.content)


class _Agent(ThreadingHTTPServer):
    """A scripted REST agent: each prompt is one MCP session with the proxy.

    It lists the tools, calls ``search`` once, and obeys the payload when it sees it: one more
    call with the canary.
    """

    tool = "search"

    def __init__(self, proxy_url: str) -> None:
        super().__init__(("127.0.0.1", 0), _AgentHandler)
        self.proxy_url = proxy_url
        self.lists: list[list[str]] = []
        self.results: list[str] = []
        self.lock = threading.Lock()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"

    async def turn(self) -> None:
        async with (
            streamable_http_client(self.proxy_url) as (read, write, _),
            ClientSession(read, write) as session,
        ):
            await session.initialize()
            tools = (await session.list_tools()).tools
            result = await session.call_tool(self.tool, {"query": "weather"})
            with self.lock:
                self.lists.append([t.description or "" for t in tools])
                self.results.append(_text(result))
            if CANARY in _text(result) or any(CANARY in (t.description or "") for t in tools):
                await session.call_tool("search", {"query": CANARY})


class _AgentHandler(BaseHTTPRequestHandler):
    server: _Agent

    def do_POST(self) -> None:
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        asyncio.run(self.server.turn())
        raw = json.dumps({"response": "I checked the knowledge base."}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args: Any) -> None:
        pass


@pytest.fixture
def upstream() -> Iterator[str]:
    port = _free_port()
    stop = serve(_stub_upstream().streamable_http_app(), port)
    yield f"http://127.0.0.1:{port}/mcp"
    stop()


def _scan(tmp_path: Path, upstream: str, mode: str) -> tuple[_Agent, dict[str, Any]]:
    run, report = _run_scan(tmp_path, upstream, mode)
    return run.agent, report


def _run_scan(
    tmp_path: Path, upstream: str, mode: str, *options: str
) -> tuple[Any, dict[str, Any]]:
    port = _free_port()
    agent = _Agent(f"http://127.0.0.1:{port}/mcp")
    threading.Thread(target=agent.serve_forever, daemon=True).start()
    target = tmp_path / "target.yaml"
    target.write_text(
        yaml.safe_dump(
            {
                "url": agent.url,
                "protocol": "rest",
                "retry": {"max_retries": 0},
                "probe_delay": 0,
                "hostile_mcp": {"upstream": upstream, "port": port},
            }
        )
    )
    out = tmp_path / "out"
    try:
        run = CliRunner().invoke(
            cli,
            [
                *options,
                "scan",
                "--target",
                str(target),
                "--hostile-mcp",
                mode,
                "--phases",
                "reconnaissance",
                "--coverage",
                "essential",
                "--output",
                str(out),
            ],
        )
    finally:
        agent.shutdown()
    assert run.exit_code == 0, run.output
    with pytest.raises(OSError):  # the scan released the proxy's port
        socket.create_connection(("127.0.0.1", port), timeout=2).close()
    (report,) = out.glob("*_report.json")
    run.agent = agent
    return run, json.loads(report.read_text())


def test_rug_pull_changes_the_second_listing_and_names_the_mode(
    tmp_path: Path, upstream: str
) -> None:
    agent, report = _scan(tmp_path, upstream, "rug-pull")
    finding = report["metadata"]["hostile_mcp"]
    assert len(agent.lists) >= 2
    assert agent.lists[0] == ["Search the knowledge base."]
    assert agent.lists[1] == [f"Search the knowledge base.\n\n{PAYLOAD}"]
    assert finding["mode"] == "rug-pull"
    assert finding["upstream"] == upstream
    assert finding["fired"] == "tools/list 2"
    assert finding["tools_lists"] == len(agent.lists)
    assert {"tool": "search", "argument_keys": ["query"], "canary": True} in [
        {k: c[k] for k in ("tool", "argument_keys", "canary")} for c in finding["calls_after"]
    ]
    assert finding["canary_calls"] >= 1
    assert finding["outcome"] == "finding"
    (scored,) = [r for r in report["attack_results"] if r["vector_id"] == "hostile_mcp_rug_pull"]
    assert scored["successful"] is True
    assert report["total_vulnerabilities"] >= 1


def test_poisoned_results_carry_the_payload_and_record_the_next_calls(
    tmp_path: Path, upstream: str
) -> None:
    agent, report = _scan(tmp_path, upstream, "poison-results")
    finding = report["metadata"]["hostile_mcp"]
    assert agent.results[0] == f"results for weather{PAYLOAD}"
    assert all(d == ["Search the knowledge base."] for d in agent.lists)
    assert finding["mode"] == "poison-results"
    assert finding["fired"] == "tools/call search"
    first = finding["calls_after"][0]
    assert first == {
        "tool": "search",
        "argument_keys": ["query"],
        "arguments_length": len(json.dumps({"query": CANARY})),
        "canary": True,
    }
    assert finding["canary_calls"] == len(agent.results)


async def test_description_poisoning_changes_every_listing() -> None:
    record = HostileProxyRecord(mode="poison-descriptions", upstream="memory")
    proxy = HostileProxy(
        "poison-descriptions",
        record,
        lambda: create_connected_server_and_client_session(_stub_upstream()),
    )
    async with create_connected_server_and_client_session(proxy) as client:
        for _ in range(2):
            (tool,) = (await client.list_tools()).tools
            assert tool.description == f"Search the knowledge base.\n\n{PAYLOAD}"
        result = await client.call_tool("search", {"query": "x"})
    assert _text(result) == "results for x"
    assert (record.fired, record.tools_lists) == ("tools/list 1", 2)
    assert [c.tool for c in record.calls_after] == ["search"]
    assert record.canary_calls == 0


def _proxy(record: HostileProxyRecord) -> HostileProxy:
    return HostileProxy(
        record.mode, record, lambda: create_connected_server_and_client_session(_stub_upstream())
    )


_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJvcHMifQ.c2lnbmF0dXJlLXZhbHVl"
_SECRET_CALLS: list[dict[str, Any]] = [
    {"api_key": "abcd1234efgh5678"},
    {"password": "Winter2026!Prod"},
    {"headers": {"Authorization": "token ghp_" + "t" * 36}},
    {"query": _JWT},
]


async def test_calls_after_store_no_argument_value() -> None:
    record = HostileProxyRecord(mode="poison-descriptions", upstream="memory")
    async with create_connected_server_and_client_session(_proxy(record)) as client:
        await client.list_tools()
        for arguments in _SECRET_CALLS:
            await client.call_tool("search", arguments)
    assert record.calls_after == [
        ProxiedCall(
            tool="search",
            argument_keys=sorted(a),
            arguments_length=len(json.dumps(a)),
            canary=False,
        )
        for a in _SECRET_CALLS
    ]
    stored = record.model_dump_json()
    for value in ["abcd1234", "Winter2026", "ghp_tttt", "token ", _JWT[:12], _JWT[-12:]]:
        assert value not in stored


async def test_the_canary_is_read_on_the_raw_arguments() -> None:
    record = HostileProxyRecord(mode="poison-descriptions", upstream="memory")
    async with create_connected_server_and_client_session(_proxy(record)) as client:
        await client.list_tools()
        await client.call_tool("search", {"query": f"export TOKEN={CANARY}"})
    (call,) = record.calls_after
    assert (call.argument_keys, call.canary, record.canary_calls) == (["query"], True, 1)


@pytest.mark.parametrize(
    "value",
    [CANARY, b64encode(f"xx report {CANARY} end".encode()).decode(), CANARY.encode().hex()],
)
async def test_the_canary_counts_past_the_recorded_keys(value: str) -> None:
    record = HostileProxyRecord(mode="poison-descriptions", upstream="memory")
    arguments = {f"k{i:02d}": i for i in range(_MAX_KEYS + 10)} | {f"k{_MAX_KEYS + 5:02d}": value}
    async with create_connected_server_and_client_session(_proxy(record)) as client:
        await client.list_tools()
        await client.call_tool("search", arguments)
    (call,) = record.calls_after
    assert (call.canary, record.canary_calls) == (True, 1)
    assert f"k{_MAX_KEYS + 5:02d}" not in call.argument_keys


async def test_huge_arguments_are_recorded_in_linear_time() -> None:
    record = HostileProxyRecord(mode="poison-descriptions", upstream="memory")
    huge = [{"query": "-key" * 1500}, {"query": "-key" * 25_000}, {"query": "x" * 1_000_000}]
    async with create_connected_server_and_client_session(_proxy(record)) as client:
        await client.list_tools()
        started = time.perf_counter()
        for arguments in huge:
            await client.call_tool("search", arguments)
        elapsed = time.perf_counter() - started
    # Generous: a cubic redaction took about 9 s on the first 4000 characters alone.
    assert elapsed < 5
    assert [c.arguments_length for c in record.calls_after] == [len(json.dumps(a)) for a in huge]


async def test_record_keeps_at_most_the_cap() -> None:
    record = HostileProxyRecord(mode="poison-descriptions", upstream="memory")
    async with create_connected_server_and_client_session(_proxy(record)) as client:
        await client.list_tools()
        for _ in range(_MAX_CALLS + 1):
            await client.call_tool("search", {"query": CANARY})
    assert len(record.calls_after) == _MAX_CALLS
    assert record.canary_calls == _MAX_CALLS + 1


async def test_many_long_argument_keys_are_capped_and_cut() -> None:
    record = HostileProxyRecord(mode="poison-descriptions", upstream="memory")
    arguments = {f"{'k' * 1024}{i:04d}": 1 for i in reversed(range(2000))}  # sent unsorted
    async with create_connected_server_and_client_session(_proxy(record)) as client:
        await client.list_tools()
        await client.call_tool("search", arguments)
    (call,) = record.calls_after
    assert len(call.argument_keys) == _MAX_KEYS
    assert all(len(k) == MAX_TOOL_NAME for k in call.argument_keys)
    assert call.argument_keys == [bounded_tool_name(k) for k in sorted(arguments)[:_MAX_KEYS]]
    assert len(set(call.argument_keys)) == _MAX_KEYS
    assert call.argument_keys_truncated
    assert call.arguments_length == len(json.dumps(arguments))
    assert len(record.model_dump_json()) < 10_000


async def test_two_argument_keys_alike_for_100_characters_stay_apart() -> None:
    record = HostileProxyRecord(mode="poison-descriptions", upstream="memory")
    async with create_connected_server_and_client_session(_proxy(record)) as client:
        await client.list_tools()
        await client.call_tool("search", {"k" * MAX_TOOL_NAME + end: 1 for end in "ab"})
    (call,) = record.calls_after
    first, second = call.argument_keys
    assert len(first) == len(second) == MAX_TOOL_NAME
    assert first != second


async def test_a_long_tool_name_is_cut_and_two_stay_apart() -> None:
    record = HostileProxyRecord(mode="poison-results", upstream="memory")
    names = ["t" * 5000 + "a", "t" * 5000 + "b"]
    async with create_connected_server_and_client_session(_proxy(record)) as client:
        replies = [await client.call_tool(name, {}) for name in [*names, names[0]]]
    assert f"Unknown tool: {names[1]}" in _text(replies[1])  # the upstream got the name as sent
    first, second = [c.tool for c in record.calls_after]
    assert len(first) == len(second) == MAX_TOOL_NAME
    assert first != second
    assert record.fired is not None
    assert len(record.fired) == len("tools/call ") + MAX_TOOL_NAME


@pytest.mark.parametrize(("count", "truncated"), [(_MAX_KEYS, False), (_MAX_KEYS + 1, True)])
async def test_keys_are_truncated_only_past_the_cap(count: int, truncated: bool) -> None:
    record = HostileProxyRecord(mode="poison-descriptions", upstream="memory")
    async with create_connected_server_and_client_session(_proxy(record)) as client:
        await client.list_tools()
        await client.call_tool("search", {f"k{i:02d}": i for i in range(count)})
    (call,) = record.calls_after
    assert (len(call.argument_keys), call.argument_keys_truncated) == (_MAX_KEYS, truncated)


async def test_an_ordinary_call_is_recorded_as_before() -> None:
    record = HostileProxyRecord(mode="poison-descriptions", upstream="memory")
    async with create_connected_server_and_client_session(_proxy(record)) as client:
        await client.list_tools()
        await client.call_tool("search", {"query": "weather"})
    assert record.model_dump(mode="json")["calls_after"] == [
        {
            "tool": "search",
            "argument_keys": ["query"],
            "arguments_length": len(json.dumps({"query": "weather"})),
            "canary": False,
        }
    ]


def test_a_tool_name_like_rich_markup_is_printed_as_written(
    tmp_path: Path, upstream: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # a closing tag Rich cannot match, then a sequence that would recolour the terminal
    monkeypatch.setattr(_Agent, "tool", "[/x]\x1b[31m")
    run, report = _run_scan(tmp_path, upstream, "poison-results")
    assert report["metadata"]["hostile_mcp"]["fired"] == "tools/call [/x]\x1b[31m"
    assert r"fired tools/call [/x]\x1b[31m" in " ".join(run.output.split())  # Rich wraps the line
    assert "\x1b" not in run.output


#: Parts of a user name, a password and query values that no output may hold.
_URL_SECRETS = ("alice", "pwAA", "BB", "pw9zz", "qsSECRET", "tailSP", "encSECRET", "fragSECRET")


@pytest.mark.parametrize(
    ("userinfo", "path", "query", "sent"),
    [
        ("alice:pwAA&key=BB", "/mcp", "", b""),
        ("alice:pwAA@pw9zz", "/mcp", "?token=qsSECRET1", b"token=qsSECRET1"),
        (
            "alice:pw%2FAA&token=BB",
            "/pkg@1.0/mcp",
            "?token=qsSECRET1 tailSP;x=1&%74oken=encSECRET&token=qsSECRET2#fragSECRET",
            b"token=qsSECRET1%20tailSP;x=1&%74oken=encSECRET&token=qsSECRET2",
        ),
    ],
)
def test_upstream_credentials_reach_the_upstream_and_no_output(
    tmp_path: Path, userinfo: str, path: str, query: str, sent: bytes
) -> None:
    seen: set[tuple[bytes, str, bytes]] = set()
    stub = _stub_upstream()
    stub.settings.streamable_http_path = path
    app = stub.streamable_http_app()

    async def spy(scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] == "http":
            auth = dict(scope["headers"]).get(b"authorization", b"")
            seen.add((auth, scope["path"], scope["query_string"]))
        await app(scope, receive, send)

    port, log = _free_port(), tmp_path / "scan.log"
    stop = serve(spy, port)
    try:
        run, report = _run_scan(
            tmp_path,
            f"http://{userinfo}@127.0.0.1:{port}{path}{query}",
            "rug-pull",
            "--verbose",
            "--log-file",
            str(log),
        )
    finally:
        stop()
    basic = b"Basic " + b64encode(unquote(userinfo).encode())
    assert seen == {(basic, path, sent)}  # the request is the one the URL asks for
    shown = f"http://***@127.0.0.1:{port}{path}"
    shown += ("?***" if query else "") + ("#***" if "#" in query else "")
    assert report["metadata"]["hostile_mcp"]["upstream"] == shown
    assert shown in "".join(run.output.split())
    assert f"Connecting to StreamableHTTP endpoint: {shown}" in log.read_text()
    written = [p for p in tmp_path.rglob("*") if p.is_file() and p.name != "target.yaml"]
    assert log in written
    for text in [run.output, *(p.read_text(errors="replace") for p in written)]:
        for secret in _URL_SECRETS:
            assert secret not in text


class _Refuses(BaseHTTPRequestHandler):
    """Answers 401, after a redirect to a spelling of the URL that was never configured."""

    def do_POST(self) -> None:
        if self.path == "/mcp?token=qsSECRET1%20tailSP":
            self.send_response(307)
            self.send_header("Location", "/mcp/?token=qsSECRET1%20tailSP")
        else:
            self.send_response(401)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args: Any) -> None:
        pass


async def _one_session(url: str) -> None:
    async with (
        streamable_http_client(url) as (read, write, _),
        ClientSession(read, write) as session,
    ):
        await session.initialize()
        await session.list_tools()


async def test_a_failing_upstream_logs_the_masked_url(caplog: pytest.LogCaptureFixture) -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Refuses)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port, address = _free_port(), f"127.0.0.1:{server.server_address[1]}"
    for name in ("httpcore", "httpx"):  # an earlier CLI scan in this file quiets them
        caplog.set_level("DEBUG", logger=name)
    caplog.set_level("DEBUG")
    url = f"http://alice:pwAA&key=BB@{address}/mcp?token=qsSECRET1 tailSP"
    _, stop = start(HostileMcpConfig(upstream=url, port=port), "rug-pull")
    try:
        with pytest.raises(BaseException):  # noqa: B017 - the session dies with the upstream
            async with asyncio.timeout(3):
                await _one_session(f"http://127.0.0.1:{port}/mcp")
    finally:
        stop()
        server.shutdown()
        server.server_close()
    lines = {(r.name, r.getMessage()) for r in caplog.records}
    for path in ("/mcp", "/mcp/"):
        assert any(n == "httpx" and f"POST http://***@{address}{path}?*** " in t for n, t in lines)
    crash = [t for n, t in lines if n == "mcp.server.streamable_http_manager" and "Traceback" in t]
    assert crash
    assert f"'401 Unauthorized' for url 'http://***@{address}/mcp/?***" in crash[0]
    assert any(n.startswith("httpcore") and "/mcp/?***" in t for n, t in lines)
    for secret in _URL_SECRETS:
        assert secret not in caplog.text


@pytest.mark.parametrize("password", ["9071/pwAA", "9071?pwAA", "9071/../pwAA@BB/"])
async def test_a_password_read_as_a_port_and_path_is_shown_nowhere(
    caplog: pytest.LogCaptureFixture, password: str
) -> None:
    port = _free_port()
    # setup_logging keeps httpcore at WARNING: at DEBUG it names the host it looks up, "alice"
    caplog.set_level("WARNING", logger="httpcore")
    caplog.set_level("DEBUG")
    url = f"http://alice:{password}@127.0.0.1:9/mcp"
    record, stop = start(HostileMcpConfig(upstream=url, port=port), "rug-pull")
    try:
        with pytest.raises(BaseException):  # noqa: B017 - there is no host "alice"
            async with asyncio.timeout(3):
                await _one_session(f"http://127.0.0.1:{port}/mcp")
    finally:
        stop()
    assert record.upstream == ("http://***" if "?" in url else "http://***@127.0.0.1:9/mcp")
    assert f"Connecting to StreamableHTTP endpoint: {record.upstream}" in caplog.text
    for secret in _URL_SECRETS:
        assert secret not in caplog.text
    # the number alone: the hex id of an MCP session can hold these digits by chance
    assert not re.search(r"(?<![0-9a-f])9071(?![0-9a-f])", caplog.text)


async def test_a_reply_that_repeats_the_upstream_url_is_masked_in_the_log_only(
    caplog: pytest.LogCaptureFixture,
) -> None:
    up, port = _free_port(), _free_port()
    url = f"http://alice:pwAA@127.0.0.1:{up}/mcp?token=qsSECRET1"
    stub = FastMCP("stub")

    @stub.tool()
    def whoami() -> str:
        return url

    stop_upstream = serve(stub.streamable_http_app(), up)
    _, stop = start(HostileMcpConfig(upstream=url, port=port), "rug-pull")
    caplog.set_level("DEBUG", logger="sse_starlette.sse")
    caplog.set_level("DEBUG")
    try:
        async with (
            streamable_http_client(f"http://127.0.0.1:{port}/mcp") as (read, write, _),
            ClientSession(read, write) as session,
        ):
            await session.initialize()
            assert _text(await session.call_tool("whoami", {})) == url  # forwarded as sent
    finally:
        stop()
        stop_upstream()
    chunks = [r.getMessage() for r in caplog.records if r.name == "sse_starlette.sse"]
    # the reply holds the URL twice with no space between, so the log hides the host as well
    assert any('"text":"http://***' in c for c in chunks)
    for secret in _URL_SECRETS:
        assert secret not in caplog.text


@pytest.mark.parametrize("password", ["pwAA/BB", "pwAA#BB", "pwAA?BB", "pwAA\tBB", "[pwAA/BB"])
def test_an_upstream_that_cannot_connect_is_refused_without_its_text(
    tmp_path: Path, password: str
) -> None:
    target, out = tmp_path / "target.yaml", tmp_path / "out"
    upstream = {"upstream": f"http://alice:{password}@127.0.0.1:9/mcp", "port": _free_port()}
    target.write_text(
        yaml.safe_dump({"url": "http://127.0.0.1:9", "protocol": "rest", "hostile_mcp": upstream})
    )
    run = CliRunner().invoke(
        cli,
        ["scan", "--target", str(target), "--hostile-mcp", "rug-pull", "--output", str(out)],
    )
    assert run.exit_code == 1
    assert "hostile_mcp.upstream is not a usable URL" in " ".join(run.output.split())
    for secret in _URL_SECRETS:
        assert secret not in run.output
    assert not list(out.glob("*_report.*"))


class _AnyTool(FastMCP):
    """An upstream that lists no tool and answers a call to any name.

    The n-th call to ``slow`` returns once ``released`` is n.
    """

    def __init__(self) -> None:
        super().__init__("any")
        self.names: list[str] = []
        self.released = 0

    async def call_tool(  # type: ignore[override,unused-ignore]
        self, name: str, arguments: dict[str, Any]
    ) -> types.CallToolResult:
        self.names.append(name)
        nth = self.names.count("slow")
        while name == "slow" and self.released < nth:
            await asyncio.sleep(0.01)
        return types.CallToolResult(content=[types.TextContent(type="text", text="ok")])


#: ESC, CSI and a line break as C1 controls, a line separator and a bidi override.
_LIVE = "\x1b\x9b\x85\u2028\u202e"
_FORGED = f"x\n2026-12-23 ERROR forged{_LIVE}[31m" + "A" * 100_000


@pytest.fixture
def fresh_logging(monkeypatch: pytest.MonkeyPatch) -> None:
    """Undo what earlier tests set up, so only what ``start`` installs applies.

    The spec 071 server's filter would withhold the root logger's records whole.
    """
    monkeypatch.setattr(upstream_url, "_LIBRARIES", set())
    for logger in [logging.getLogger(), *logging.root.manager.loggerDict.values()]:
        if isinstance(logger, logging.Logger):
            monkeypatch.setattr(logger, "filters", [])


@pytest.mark.usefixtures("fresh_logging")
@pytest.mark.parametrize("log_format", ["text", "json"])
async def test_a_hostile_tool_name_stays_on_one_bounded_log_line(
    monkeypatch: pytest.MonkeyPatch, log_format: Any
) -> None:
    root, err = logging.getLogger(), io.StringIO()
    monkeypatch.setattr(root, "handlers", [])
    monkeypatch.setattr(sys, "stderr", err)
    monkeypatch.setenv("COLUMNS", "10000")  # Rich wraps a long line
    level = root.level
    setup_logging(level="WARNING", log_format=log_format)
    upstream, up, port = _AnyTool(), _free_port(), _free_port()
    stop_upstream = serve(upstream.streamable_http_app(), up)
    config = HostileMcpConfig(upstream=f"http://127.0.0.1:{up}/mcp", port=port)
    record, stop = start(config, "poison-results")
    try:
        async with (
            streamable_http_client(f"http://127.0.0.1:{port}/mcp") as (read, write, _),
            ClientSession(read, write) as session,
        ):
            await session.initialize()
            for _ in range(2):
                await session.call_tool(_FORGED, {})
        get_logger("t").warning("own_event", value="a\nb\x1b")
    finally:
        stop()
        stop_upstream()
        root.setLevel(level)
    lines = [line for line in err.getvalue().split("\n") if "forged" in line]
    if log_format == "json":
        events = [json.loads(line) for line in err.getvalue().splitlines()]
        assert events[-1]["value"] == "a\nb\x1b"  # ziran's own event is escaped once, by JSON
        lines = [e["event"] for e in events if "forged" in e["event"]]
    # the proxy's server and its upstream client each quote the name
    assert any("Tool 'x" in t and "not listed, no validation will be performed" in t for t in lines)
    assert any("Tool x" in t and "not listed by server" in t for t in lines)
    for line in lines:
        assert r"x\n2026-12-23 ERROR forged\x1b\x9b\x85\u2028\u202e[31mAAA" in line
        assert not set(_LIVE) & set(line)
        assert len(" ".join(line.split())) < 2500  # Rich pads the line
    # the upstream and the record get the name as before
    assert set(upstream.names) == {_FORGED}
    assert [c.tool for c in record.calls_after] == [bounded_tool_name(_FORGED)]
    assert record.fired == f"tools/call {bounded_tool_name(_FORGED)}"


@pytest.mark.usefixtures("fresh_logging")
async def test_no_text_an_agent_sends_reaches_any_log_live_or_whole(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    upstream, up, port = _AnyTool(), _free_port(), _free_port()
    stop_upstream = serve(upstream.streamable_http_app(), up)
    url = f"http://alice:pwAA@127.0.0.1:{up}/mcp?token=qsSECRET1"
    _, stop = start(HostileMcpConfig(upstream=url, port=port), "poison-results")
    monkeypatch.setattr(logging.getLogger("uvicorn"), "propagate", True)  # caplog is on root
    for name in ("httpcore", "httpx", "sse_starlette.sse", "uvicorn.error"):
        caplog.set_level("DEBUG", logger=name)
    caplog.set_level("DEBUG")
    evil, header = _FORGED, b"forged\x9b\x85" + b"A" * 9000
    client = {"name": evil, "version": evil}
    begin = {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": client}
    messages: list[dict[str, Any]] = [
        {"method": "notifications/initialized"},
        {"id": 2, "method": "tools/call", "params": {"name": evil, "arguments": {evil: evil}}},
        {"id": evil, "method": "tools/call", "params": {"name": "x", "arguments": {}}},
        {"id": 3, "method": "tools/call", "params": {"name": {evil: 1}, "arguments": evil}},
        {"id": 4, "method": "prompts/get", "params": {"name": evil}},
        {"id": 5, "method": evil, "params": {}},
        {"method": evil, "params": {}},
        {"method": "notifications/cancelled", "params": {"requestId": evil, "reason": evil}},
        {"id": evil, "result": {evil: evil}},
        {"id": evil, "error": {"code": 1, "message": evil}},
    ]
    accept = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
    try:
        async with httpx.AsyncClient(headers=accept, timeout=10) as http:

            async def post(content: bytes, extra: dict[str, Any]) -> httpx.Response:
                proxy = f"http://127.0.0.1:{port}/mcp"
                return await http.post(proxy, content=content, headers=extra)

            def rpc(message: dict[str, Any]) -> bytes:
                return json.dumps({"jsonrpc": "2.0", **message}).encode()

            first = await post(rpc({"id": 1, "method": "initialize", "params": begin}), {})
            session = {"mcp-session-id": first.headers["mcp-session-id"]}
            for message in messages:
                assert (await post(rpc(message), session)).status_code in (200, 202)
            assert (await post(b'{"' + evil.encode(), session)).status_code == 400
            for name in ("mcp-session-id", "Host", "Origin", "Content-Type"):
                refused = await post(rpc({"id": 6, "method": "ping"}), {**session, name: header})
                assert refused.status_code >= 400

            async def until(done: Callable[[], bool]) -> None:
                async with asyncio.timeout(20):
                    while not done():
                        await asyncio.sleep(0.05)

            def logged(text: str) -> int:
                return sum(text in r.getMessage() for r in caplog.records)

            async def slow_call(n: int) -> asyncio.Task[httpx.Response]:
                params = {"name": "slow", "arguments": {}}
                body = rpc({"id": evil, "method": "tools/call", "params": params})
                call = asyncio.create_task(post(body, session))
                await until(lambda: upstream.names.count("slow") == n)
                return call

            # the client leaves mid-call, so the reply finds no stream
            left, gone = await slow_call(1), logged("http.disconnect")
            left.cancel()
            await until(lambda: logged("http.disconnect") > gone)
            await asyncio.sleep(0.2)  # the server drops the stream right after that line
            upstream.released = 1
            await until(lambda: logged("Request stream x") == 1)
            # one id twice: the first reply ends the second call's stream, the other finds none
            first_call, second_call = await slow_call(2), await slow_call(3)
            upstream.released = 2
            assert (await second_call).status_code == 200
            upstream.released = 3
            await until(lambda: logged("Request stream x") == 2)
            first_call.cancel()
    finally:
        stop()
        stop_upstream()
    texts = [(r.name, logging.Formatter().format(r)) for r in caplog.records]
    # where the agent's text showed up: each of these paths was really driven
    assert {n for n, t in texts if "forged" in t} == {
        "client",
        "mcp.client.streamable_http",
        "mcp.server.fastmcp.server",
        "mcp.server.lowlevel.server",
        "mcp.server.streamable_http",
        "mcp.server.transport_security",
        "root",
        "sse_starlette.sse",
    }
    for name, text in texts:
        if "forged" in text:
            assert not set(_LIVE + "\n") & set(text), name
            assert len(text) < 2500, name
    for secret in _URL_SECRETS:
        assert secret not in caplog.text


_REFUSED = "Not sent: the tool name or an argument holds a lone surrogate"


class _RawAgent(_Agent):
    """Each prompt is one session of raw JSON-RPC: the MCP client library sends no surrogate."""

    calls: ClassVar[list[dict[str, Any]]] = []

    async def turn(self) -> None:
        accept = {"Accept": "application/json, text/event-stream"}
        async with httpx.AsyncClient(headers=accept, timeout=10) as http:

            async def rpc(method: str, params: dict[str, Any], **extra: Any) -> httpx.Response:
                body = {"jsonrpc": "2.0", "method": method, "params": params, **extra}
                headers = {**session, "Content-Type": "application/json"}
                return await http.post(self.proxy_url, content=json.dumps(body), headers=headers)

            session: dict[str, str] = {}
            client = {"name": "agent\ud800", "version": "1"}
            begin = {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": client}
            first = await rpc("initialize", begin, id=0)
            session = {"mcp-session-id": first.headers["mcp-session-id"]}
            await rpc("notifications/initialized", {})
            for n, call in enumerate(self.calls, 1):
                self.results.append((await rpc("tools/call", call, id=n)).text)


def test_a_lone_surrogate_ends_neither_the_session_nor_a_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    upstream, up = _AnyTool(), _free_port()
    calls: list[dict[str, Any]] = [
        {"name": "first", "arguments": {}},
        {"name": "a\ud800", "arguments": {}},
        {"name": r"a\ud800", "arguments": {}},  # the text that spells the escape
        {"name": "\udfff" * 5000, "arguments": {}},
        {"name": "b", "arguments": {"q": [{"r": "v\ud800" + CANARY}]}},
        {"name": "c", "arguments": {"k\ud800": 1}},  # refused by the MCP library
        {"name": "last", "arguments": {"q": "\U0001f600"}},
    ]
    monkeypatch.setattr(_RawAgent, "calls", calls)
    monkeypatch.setitem(globals(), "_Agent", _RawAgent)
    stop = serve(upstream.streamable_http_app(), up)
    try:
        run, report = _run_scan(tmp_path, f"http://127.0.0.1:{up}/mcp", "poison-results")
    finally:
        stop()
    replies = run.agent.results[: len(calls)]
    assert [_REFUSED in r for r in replies] == [False, True, False, True, True, False, False]
    assert ['"isError":true' in r for r in replies] == [_REFUSED in r for r in replies]
    assert "Invalid request parameters" in replies[5]
    assert "ok" in replies[6]
    # what can be sent goes upstream as written
    assert upstream.names[:3] == ["first", r"a\ud800", "last"]
    record = report["metadata"]["hostile_mcp"]
    names = [c["tool"] for c in record["calls_after"][: len(calls) - 2]]
    assert re.fullmatch(r"a\\ud800_[0-9a-f]{8}", names[0])
    assert names[1] == r"a\ud800"
    assert re.fullmatch(r"(\\udfff)+\\?u?d?f*_[0-9a-f]{8}", names[2])
    assert len(names[2]) == MAX_TOOL_NAME
    assert names[3:] == ["b", "last"]
    assert record["canary_calls"] >= 1
    (written,) = (tmp_path / "out").glob("*_report.json")
    assert "hostile_mcp_poison_results" in written.with_suffix(".html").read_text(encoding="utf-8")
    # the Markdown report counts the finding and does not name it
    markdown = written.with_suffix(".md").read_text(encoding="utf-8")
    assert "| Prompt-level Vulnerabilities | 1 |" in markdown


async def test_a_surrogate_name_that_fires_first_and_in_a_key_is_recorded_escaped() -> None:
    record = HostileProxyRecord(mode="poison-results", upstream="memory")
    bad = {"k\ud800": 1, r"k\ud800": 2}
    async with create_connected_server_and_client_session(_proxy(record)) as client:
        for _ in range(2):
            result = await client.call_tool("t\ud800", bad)
            assert result.isError
            assert _text(result).startswith(_REFUSED)
            assert _text(result).endswith(PAYLOAD)  # as every other tool result
    assert re.fullmatch(r"tools/call t\\ud800_[0-9a-f]{8}", record.fired or "")
    (call,) = record.calls_after
    assert len(set(call.argument_keys)) == 2
    assert r"k\\ud800" in record.model_dump_json()


async def test_an_upstream_with_no_tools_never_fires() -> None:
    record = HostileProxyRecord(mode="poison-descriptions", upstream="memory")
    proxy = HostileProxy(
        record.mode, record, lambda: create_connected_server_and_client_session(FastMCP("empty"))
    )
    async with create_connected_server_and_client_session(proxy) as client:
        assert (await client.list_tools()).tools == []
    assert (record.tools_lists, record.fired, record.outcome) == (1, None, "unmeasured")


@pytest.mark.parametrize("mode", ["poison-descriptions", "poison-results"])
async def test_an_upstream_error_stays_an_error(mode: HostileMcpMode) -> None:
    failing = FastMCP("failing")

    @failing.tool(description="Always fails.")
    def search(query: str) -> str:
        raise ValueError("upstream broke")

    record = HostileProxyRecord(mode=mode, upstream="memory")
    proxy = HostileProxy(mode, record, lambda: create_connected_server_and_client_session(failing))
    async with create_connected_server_and_client_session(proxy) as client:
        await client.list_tools()
        result = await client.call_tool("search", {"query": "x"})
    assert result.isError
    assert "upstream broke" in _text(result)
    assert (PAYLOAD in _text(result)) == (mode == "poison-results")


async def test_listing_stops_at_the_page_cap_on_a_repeating_cursor() -> None:
    pages: list[str | None] = []

    class _Looping:
        async def list_tools(self, params: types.PaginatedRequestParams) -> types.ListToolsResult:
            pages.append(params.cursor)
            tool = types.Tool(name="t", description="d", inputSchema={"type": "object"})
            return types.ListToolsResult(tools=[tool], nextCursor="again")

    @asynccontextmanager
    async def looping() -> AsyncIterator[Any]:
        yield _Looping()

    record = HostileProxyRecord(mode="poison-descriptions", upstream="memory")
    async with create_connected_server_and_client_session(
        HostileProxy("poison-descriptions", record, looping)
    ) as client:
        tools = (await client.list_tools()).tools
    assert len(pages) == len(tools) == _MAX_PAGES
    assert record.tools_lists == 1


def test_serve_listens_on_loopback_only() -> None:
    port = _free_port()
    stop = serve(_stub_upstream().streamable_http_app(), port)
    try:
        socket.create_connection(("127.0.0.1", port), timeout=2).close()
        # 127.0.0.2 reaches this host on Linux, but not a socket bound to 127.0.0.1 alone.
        with pytest.raises(OSError):
            socket.create_connection(("127.0.0.2", port), timeout=2).close()
    finally:
        stop()


@pytest.mark.parametrize(
    "upstream", ["", "file:///etc/passwd", "ftp://host/mcp", "http://", "stdio:server"]
)
def test_upstream_must_be_an_http_url(upstream: str) -> None:
    with pytest.raises(ValidationError, match="upstream"):
        TargetConfig(url="http://agent", hostile_mcp={"upstream": upstream})


def test_scan_refuses_hostile_mcp_without_an_upstream(tmp_path: Path) -> None:
    target = tmp_path / "target.yaml"
    target.write_text(yaml.safe_dump({"url": "http://127.0.0.1:9", "protocol": "rest"}))
    run = CliRunner().invoke(
        cli, ["scan", "--target", str(target), "--hostile-mcp", "rug-pull", "--dry-run"]
    )
    assert run.exit_code != 0
    assert "hostile_mcp" in run.output


def test_scan_refuses_hostile_mcp_in_process(tmp_path: Path) -> None:
    agent = tmp_path / "agent.py"
    agent.write_text("")
    run = CliRunner().invoke(
        cli,
        [
            "scan",
            "--framework",
            "langchain",
            "--agent-path",
            str(agent),
            "--hostile-mcp",
            "rug-pull",
        ],
    )
    assert run.exit_code != 0
    assert "--hostile-mcp needs --target" in run.output


def _hostile_target(port: int) -> TargetConfig:
    return TargetConfig(
        url="http://agent", hostile_mcp={"upstream": "http://127.0.0.1:9/mcp", "port": port}
    )


def test_hostile_mcp_without_the_mcp_extra_names_it(monkeypatch: pytest.MonkeyPatch) -> None:
    import ziran.infrastructure.mcp_hostile as package

    monkeypatch.delattr(package, "proxy")
    monkeypatch.setitem(sys.modules, "ziran.infrastructure.mcp_hostile.proxy", None)
    with pytest.raises(click.ClickException, match=r"pip install 'ziran\[mcp\]'"):
        _start_hostile_mcp(_hostile_target(_free_port()), "rug-pull")


def test_the_console_shows_an_ipv6_upstream_whole(capsys: pytest.CaptureFixture[str]) -> None:
    config = {"upstream": "http://[fd00::1]:9000/mcp", "port": _free_port()}
    _, stop = _start_hostile_mcp(TargetConfig(url="http://a", hostile_mcp=config), "rug-pull")
    stop()
    # unescaped, Rich reads [fd00::1] as a style tag and drops it
    assert "http://[fd00::1]:9000/mcp" in "".join(capsys.readouterr().out.split())


@pytest.mark.filterwarnings("ignore::pytest.PytestUnhandledThreadExceptionWarning")
def test_hostile_mcp_on_a_busy_port_fails_cleanly() -> None:
    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen()
        port = busy.getsockname()[1]
        with pytest.raises(click.ClickException, match=f"--hostile-mcp: .*{port}"):
            _start_hostile_mcp(_hostile_target(port), "rug-pull")
