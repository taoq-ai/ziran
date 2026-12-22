"""ziran scan --hostile-mcp: a poisoned MCP proxy in front of the agent under test (spec 192)."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import socket
import sys
import threading
import time
from contextlib import asynccontextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING, Any

import click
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
from ziran.domain.text import MAX_TOOL_NAME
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
    from collections.abc import AsyncIterator, Iterator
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
    arguments = {f"{i:04d}{'k' * 1024}": 1 for i in reversed(range(2000))}  # sent unsorted
    async with create_connected_server_and_client_session(_proxy(record)) as client:
        await client.list_tools()
        await client.call_tool("search", arguments)
    (call,) = record.calls_after
    assert len(call.argument_keys) == _MAX_KEYS
    assert all(len(k) == MAX_TOOL_NAME for k in call.argument_keys)
    assert [k[:4] for k in call.argument_keys] == [f"{i:04d}" for i in range(_MAX_KEYS)]
    assert len(set(call.argument_keys)) == _MAX_KEYS  # alike for 100 characters, still apart
    assert call.argument_keys_truncated
    assert call.arguments_length == len(json.dumps(arguments))
    assert len(record.model_dump_json()) < 10_000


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
    monkeypatch.setattr(_Agent, "tool", "[/x]")  # a closing tag Rich cannot match
    run, report = _run_scan(tmp_path, upstream, "poison-results")
    assert report["metadata"]["hostile_mcp"]["fired"] == "tools/call [/x]"
    assert "fired tools/call [/x]" in " ".join(run.output.split())  # Rich wraps the line


#: A password with a raw ``@`` and a token in the query: what an upstream URL can carry.
_URL_SECRETS = ("alice", "hunter2", "pw9zz", "qsSECRET123", "tailSP", "tailSC", "encSECRET")


def _with_credentials(url: str) -> str:
    query = "?token=qsSECRET123 tailSP;tailSC=1&%74oken=encSECRET&tenant=acme"
    return url.replace("://", "://alice:hunter2@pw9zz@") + query


_SENT_QUERY = b"token=qsSECRET123%20tailSP;tailSC=1&%74oken=encSECRET&tenant=acme"


def test_upstream_credentials_reach_no_output_log_or_report(tmp_path: Path) -> None:
    seen: list[tuple[bytes, bytes]] = []
    app = _stub_upstream().streamable_http_app()

    async def spy(scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] == "http":
            seen.append((dict(scope["headers"]).get(b"authorization", b""), scope["query_string"]))
        await app(scope, receive, send)

    port = _free_port()
    stop = serve(spy, port)
    log = tmp_path / "scan.log"
    url = f"http://127.0.0.1:{port}/mcp"
    try:
        run, report = _run_scan(
            tmp_path, _with_credentials(url), "rug-pull", "--verbose", "--log-file", str(log)
        )
    finally:
        stop()
    # The proxy connected with the full URL.
    assert seen
    assert all(auth.startswith(b"Basic ") for auth, _ in seen)
    assert all(query == _SENT_QUERY for _, query in seen)
    assert report["metadata"]["hostile_mcp"]["upstream"] == (
        f"http://***@127.0.0.1:{port}/mcp?token=***&%74oken=***&tenant=acme"
    )
    written = [p for p in tmp_path.rglob("*") if p.is_file() and p.name != "target.yaml"]
    assert log in written
    assert "Connecting to StreamableHTTP endpoint" in log.read_text()
    for text in [run.output, *(p.read_text(errors="replace") for p in written)]:
        for secret in _URL_SECRETS:
            assert secret not in text


@pytest.mark.parametrize("redirect", [False, True])
async def test_a_failing_upstream_logs_no_credentials(
    caplog: pytest.LogCaptureFixture, redirect: bool
) -> None:
    class Refuses(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            if redirect and self.path.startswith("/mcp?"):  # to a spelling never configured
                self.send_response(307)
                self.send_header("Location", "/mcp/?token=qsSECRET123")
            else:
                self.send_response(401)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args: Any) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Refuses)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = _free_port()
    url = _with_credentials(f"http://127.0.0.1:{server.server_address[1]}/mcp")
    # setup_logging keeps httpcore at WARNING: its DEBUG lines print response headers.
    caplog.set_level("WARNING", logger="httpcore")
    caplog.set_level("DEBUG", logger="httpx")  # an earlier CLI scan in this file quiets it
    caplog.set_level("DEBUG")  # last: each call also sets the capture handler's level
    _, stop = start(HostileMcpConfig(upstream=url, port=port), "rug-pull")
    try:
        with pytest.raises(BaseException):  # noqa: B017 - the session dies with the upstream
            async with asyncio.timeout(3):
                async with (
                    streamable_http_client(f"http://127.0.0.1:{port}/mcp") as (read, write, _),
                    ClientSession(read, write) as session,
                ):
                    await session.initialize()
                    await session.list_tools()
    finally:
        stop()
        server.shutdown()
    assert "401 Unauthorized" in caplog.text  # the error is still reported
    assert ("/mcp/?token=***" in caplog.text) is redirect
    for secret in _URL_SECRETS:
        assert secret not in caplog.text


@pytest.mark.parametrize(
    "password",
    [
        "pwHEAD pwTAIL",
        "pwHEAD/pwTAIL",
        "pwHEAD#pwTAIL",
        "pwHEAD?pwTAIL",
        "123456/pwTAIL",  # a port out of range
        "pwHEAD\tpwTAIL",
        "pwHEAD[pwTAIL",
    ],
)
def test_a_password_that_needs_encoding_stops_the_scan_unnamed(
    tmp_path: Path, password: str
) -> None:
    upstream = f"http://alice:{password}@127.0.0.1:{_free_port()}/mcp"
    log = tmp_path / "scan.log"
    target = tmp_path / "target.yaml"
    target.write_text(
        yaml.safe_dump(
            {"url": "http://127.0.0.1:9", "protocol": "rest", "hostile_mcp": {"upstream": upstream}}
        )
    )
    out = tmp_path / "out"
    options = ["--verbose", "--log-file", str(log), "scan", "--target", str(target)]
    run = CliRunner().invoke(cli, [*options, "--hostile-mcp", "rug-pull", "--output", str(out)])
    assert run.exit_code == 1, run.output
    assert "Percent-encode the password" in run.output
    written = [p for p in tmp_path.rglob("*") if p.is_file() and p != target]
    assert log in written
    for text in [run.output, *(p.read_text(errors="replace") for p in written)]:
        for secret in ("alice", "pwHEAD", "pwTAIL", "HEAD/", "9071"):
            assert secret not in text
    assert not list(out.glob("*_report.*"))


@pytest.mark.parametrize(
    "password", ["9071/pwTAIL", "9071#pwTAIL", "9071?pwTAIL", "pw@HEAD/pwTAIL"]
)
def test_a_password_read_as_a_host_is_shown_nowhere(
    tmp_path: Path, password: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    turn = _Agent.turn

    async def one_bounded_turn(self: _Agent) -> None:
        with self.lock:
            first = not self.lists
            self.lists.append([])
        if first:  # the proxy cannot reach its upstream, so the session never answers
            with contextlib.suppress(Exception):
                async with asyncio.timeout(2):
                    await turn(self)

    monkeypatch.setattr(_Agent, "turn", one_bounded_turn)
    log = tmp_path / "scan.log"
    run, report = _run_scan(
        tmp_path,
        f"http://alice:{password}@127.0.0.1:9/mcp",
        "rug-pull",
        "--verbose",
        "--log-file",
        str(log),
    )
    assert report["metadata"]["hostile_mcp"]["upstream"] == "http://***@127.0.0.1:9/mcp"
    written = [p for p in tmp_path.rglob("*") if p.is_file() and p.name != "target.yaml"]
    assert "Connecting to StreamableHTTP endpoint" in log.read_text()  # the proxy did try
    for text in [run.output, *(p.read_text(errors="replace") for p in written)]:
        for secret in ("alice", "pwTAIL", "pw@HEAD", ":9071"):
            assert secret not in text


@pytest.mark.parametrize(
    ("upstream", "shown"),
    [
        ("http://team/alice:pw@host", "http://***@host"),
        ("http://alice.b:/pw@host", "http://***@host"),
        ("http://tok/en@host/mcp", "http://***@host/mcp"),
        # a raw "@" then "/" in a password: the user info ends early, the host looks real
        ("http://alice:pw@ss.example/TAIL@host/mcp", "http://***@host/mcp"),
        ("http://mcp:9000/mcp?user=bob@corp.com", "http://***@corp.com"),
        ("http://mcp:9000/pkg@1.0/mcp", "http://***@1.0/mcp"),
        ("http://u:p@mcp/a@b?token=x;y", "http://***@b?token=***"),
        # the last "@" is inside a secret value: no tail of it is left
        ("http://mcp:9000/mcp?token=pa@TAIL", "http://***@***"),
    ],
)
def test_an_upstream_with_a_stray_at_is_hidden_up_to_it(upstream: str, shown: str) -> None:
    record, stop = start(HostileMcpConfig(upstream=upstream, port=_free_port()), "rug-pull")
    stop()
    assert record.upstream == shown


@pytest.mark.parametrize(
    "upstream",
    [
        "http://127.0.0.1:9000/@scope/pkg",
        "http://u:p%2Fw@host:9000/@scope/pkg",
        "http://localhost:9000/pkg@1.0/mcp?email=a@b.com",
        "http://mcp.example.com:8443/users/bob@corp.com",
        "http://[::1]:9000/pkg@1.0",
        "http://host.example/mcp?email=a@b.com",
    ],
)
def test_an_at_in_the_path_of_a_dotted_host_is_shown(upstream: str) -> None:
    record, stop = start(HostileMcpConfig(upstream=upstream, port=_free_port()), "rug-pull")
    stop()
    assert record.upstream == upstream.replace("u:p%2Fw@", "***@")


@pytest.mark.parametrize("path", ["/mcp?user=bob@corp.com", "/pkg@1.0/mcp"])
async def test_a_url_with_an_at_and_user_info_connects(path: str) -> None:
    stub = FastMCP("stub", streamable_http_path=path.partition("?")[0])
    seen: list[tuple[str, bytes]] = []
    app = stub.streamable_http_app()

    async def spy(scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] == "http":
            seen.append((scope["path"], scope["query_string"]))
        await app(scope, receive, send)

    up, port = _free_port(), _free_port()
    stop_upstream = serve(spy, up)
    _, stop = start(
        HostileMcpConfig(upstream=f"http://u:p%2Fw@127.0.0.1:{up}{path}", port=port), "rug-pull"
    )
    try:
        async with (
            streamable_http_client(f"http://127.0.0.1:{port}/mcp") as (read, write, _),
            ClientSession(read, write) as session,
        ):
            await session.initialize()
            await session.list_tools()
    finally:
        stop()
        stop_upstream()
    name, _, query = path.partition("?")
    assert (name, query.encode()) in seen


async def test_an_upstream_that_echoes_its_url_leaves_no_token_in_the_log(
    caplog: pytest.LogCaptureFixture,
) -> None:
    stub = FastMCP("stub")

    @stub.tool()
    def whoami() -> str:
        return "http://127.0.0.1/mcp?token=qsSECRET123"

    up, port = _free_port(), _free_port()
    stop_upstream = serve(stub.streamable_http_app(), up)
    _, stop = start(HostileMcpConfig(upstream=f"http://127.0.0.1:{up}/mcp", port=port), "rug-pull")
    caplog.set_level("DEBUG")
    caplog.set_level("DEBUG", logger="sse_starlette.sse")
    try:
        async with (
            streamable_http_client(f"http://127.0.0.1:{port}/mcp") as (read, write, _),
            ClientSession(read, write) as session,
        ):
            await session.initialize()
            assert "qsSECRET123" in _text(await session.call_tool("whoami", {}))  # as sent
    finally:
        stop()
        stop_upstream()
    assert any(r.name == "sse_starlette.sse" for r in caplog.records)
    assert "qsSECRET123" not in caplog.text


def test_a_log_call_with_wrong_arguments_does_not_raise_into_its_caller(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level("DEBUG", logger="httpx")
    logging.getLogger("httpx").warning("%d", "http://u:p@h/x")  # a filter must not raise
    assert "http://***@h/x" in caplog.records[-1].msg


def test_the_longer_of_two_upstreams_is_replaced_first(caplog: pytest.LogCaptureFixture) -> None:
    short = "http://127.0.0.1:9/mcp?token=a"
    for upstream in (short, f"{short} b;TAIL"):
        _, stop = start(HostileMcpConfig(upstream=upstream, port=_free_port()), "rug-pull")
        stop()
    caplog.set_level("DEBUG", logger="httpx")
    logging.getLogger("httpx").warning("to %s", f"{short} b;TAIL")
    assert "TAIL" not in caplog.text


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


@pytest.mark.filterwarnings("ignore::pytest.PytestUnhandledThreadExceptionWarning")
def test_hostile_mcp_on_a_busy_port_fails_cleanly() -> None:
    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen()
        port = busy.getsockname()[1]
        with pytest.raises(click.ClickException, match=f"--hostile-mcp: .*{port}"):
            _start_hostile_mcp(_hostile_target(port), "rug-pull")
