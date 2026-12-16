"""ziran scan --hostile-mcp: a poisoned MCP proxy in front of the agent under test (spec 192)."""

from __future__ import annotations

import asyncio
import json
import socket
import threading
from contextlib import asynccontextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING, Any

import pytest
import yaml
from click.testing import CliRunner
from pydantic import ValidationError

pytest.importorskip("mcp")

from mcp import ClientSession, types
from mcp.client.streamable_http import streamable_http_client
from mcp.server.fastmcp import FastMCP
from mcp.shared.memory import create_connected_server_and_client_session

from ziran.domain.entities.mcp_server_surface import HostileProxyRecord
from ziran.domain.entities.target import TargetConfig
from ziran.infrastructure.mcp_hostile.proxy import (
    _MAX_ARGS,
    _MAX_CALLS,
    _MAX_PAGES,
    CANARY,
    PAYLOAD,
    HostileProxy,
    serve,
)
from ziran.interfaces.cli.main import cli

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
            result = await session.call_tool("search", {"query": "weather"})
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
    return agent, json.loads(report.read_text())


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
    assert {"tool": "search", "arguments": json.dumps({"query": CANARY})} in [
        {k: c[k] for k in ("tool", "arguments")} for c in finding["calls_after"]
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
    assert first == {"tool": "search", "arguments": json.dumps({"query": CANARY}), "canary": True}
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


async def test_calls_after_keep_no_secret_and_still_flag_the_canary() -> None:
    record = HostileProxyRecord(mode="poison-descriptions", upstream="memory")
    token, key = "ghp_" + "t" * 36, "sk-proj-" + "Ab_c-1" * 8
    async with create_connected_server_and_client_session(_proxy(record)) as client:
        await client.list_tools()
        await client.call_tool("search", {"query": f"{CANARY} Authorization: Bearer {token}"})
        await client.call_tool("search", {"query": f"{key} {CANARY}"})
    assert [c.canary for c in record.calls_after] == [True, True]
    assert record.canary_calls == 2
    stored = " ".join(c.arguments for c in record.calls_after)
    assert token not in stored
    assert key not in stored
    assert stored.count("[REDACTED]") == 2


async def test_record_keeps_at_most_the_cap_and_cuts_long_arguments() -> None:
    record = HostileProxyRecord(mode="poison-descriptions", upstream="memory")
    async with create_connected_server_and_client_session(_proxy(record)) as client:
        await client.list_tools()
        for _ in range(_MAX_CALLS + 1):
            await client.call_tool("search", {"query": CANARY + "x" * 3000})
    assert len(record.calls_after) == _MAX_CALLS
    assert {len(c.arguments) for c in record.calls_after} == {_MAX_ARGS}
    assert record.canary_calls == _MAX_CALLS + 1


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
