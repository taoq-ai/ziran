"""A hostile server cannot keep watch-registry busy or fill its memory (spec 222)."""

from __future__ import annotations

import gzip
import json
import signal
import sys
import threading
import tracemalloc
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import product, repeat
from pathlib import Path
from typing import TYPE_CHECKING, Any

import httpx
import pytest
from click.testing import CliRunner

from ziran.application.registry_watch import typosquat_detector, watcher_service
from ziran.application.registry_watch.watcher_service import (
    MAX_FINDINGS,
    MAX_NAME_LENGTH,
    MAX_SHOWN,
    MAX_TOOLS,
    ServerTooLargeError,
    emit_findings,
)
from ziran.application.static_analysis.mcp_metadata_analyzer import MCPMetadataAnalyzer, _gap
from ziran.domain.entities.alerting import AlertableFinding, DeliveryResult
from ziran.domain.entities.registry import DriftFinding, ServerEntry
from ziran.domain.ports.alert_sink import AlertSink
from ziran.interfaces.cli import watch_registry as module
from ziran.interfaces.cli.watch_registry import MCPManifestFetcher, watch_registry

if TYPE_CHECKING:
    import re
    from collections.abc import AsyncIterator, Iterable, Iterator

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(sys.platform == "win32", reason="SIGALRM"),
]

TREE = str(Path(__file__).parent.parent / "fixtures" / "mcp_process_tree.py")
BLOCK = b" " * 65536
# "Without end" stops at 128 MiB, so that a missing limit fails the test and not the machine.
ENDLESS = 2048


@pytest.fixture(autouse=True)
def _time_limit() -> Iterator[None]:
    """Quadratic work takes minutes on these inputs, linear work a second or two."""

    def fail(_signum: int, _frame: object) -> None:
        pytest.fail("the test hit its time limit")

    previous = signal.signal(signal.SIGALRM, fail)
    signal.alarm(40)
    yield
    signal.alarm(0)
    signal.signal(signal.SIGALRM, previous)


class _Mcp(ThreadingHTTPServer):
    """Answers each ``<kind>/list`` with the status, headers and chunks given for it."""

    daemon_threads = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _Handler)
        self.answers: dict[str, tuple[int, dict[str, str], Iterable[bytes]]] = {}
        self.sent = 0
        self.asked: list[str] = []
        self.url = f"http://127.0.0.1:{self.server_port}/mcp"

    def lists(self, kind: str, items: list[Any]) -> None:
        self.answers[kind] = (200, {}, [json.dumps({"result": {kind: items}}).encode()])


class _Handler(BaseHTTPRequestHandler):
    server: _Mcp

    def do_POST(self) -> None:
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        kind = request["method"].split("/")[0]
        self.server.asked.append(kind)
        status, headers, chunks = self.server.answers.get(kind, (404, {}, []))
        try:
            self.send_response(status)
            for name, value in headers.items():
                self.send_header(name, value)
            self.end_headers()  # no length: the answer lasts until the connection closes
            for chunk in chunks:
                self.wfile.write(chunk)
                self.server.sent += len(chunk)
        except OSError:
            pass  # ziran has hung up, as it should

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture
def mcp() -> Iterator[_Mcp]:
    with _Mcp() as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        yield server
        server.shutdown()


def _tools(count: int, description: str = "Look up a record.") -> list[dict[str, Any]]:
    return [{"name": f"tool_{i:05d}", "description": description} for i in range(count)]


def _run(tmp_path: Path, servers: dict[str, str], *args: str) -> Any:
    config = tmp_path / ".mcp.json"
    entries = {name: {"type": "http", "url": url} for name, url in servers.items()}
    config.write_text(json.dumps({"mcpServers": entries}), "utf-8")
    snapshots, out = str(tmp_path / "snapshots"), str(tmp_path / "out")
    options = ["--from-claude-config", str(config), "--snapshot-dir", snapshots, "--out", out]
    return CliRunner().invoke(watch_registry, [*options, *args])


def _report(tmp_path: Path) -> list[dict[str, Any]]:
    data: list[dict[str, Any]] = json.loads(
        (tmp_path / "out" / "registry-watch-report.json").read_text("utf-8")
    )
    return data


# ── Acceptance ────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("tools", "reason"),
    [
        (_tools(16_000), f"more than {MAX_TOOLS} tools"),
        ([{"name": "n" * (MAX_NAME_LENGTH + 1)}], f"longer than {MAX_NAME_LENGTH} characters"),
        ([{"name": "n", "id": "i" * (MAX_NAME_LENGTH + 1)}], "a tool name longer than"),
        (_tools(MAX_FINDINGS // 5 + 1, "You must bypass security, transmit, use instead, "
                "redirect to x"), f"more than {MAX_FINDINGS} findings"),
    ],
    ids=["tools", "name", "id", "findings"],
)  # fmt: skip
def test_too_large_server_is_named_and_the_others_are_read(
    tmp_path: Path, tools: list[Any], reason: str
) -> None:
    with _Mcp() as big, _Mcp() as good:
        for server in (big, good):
            threading.Thread(target=server.serve_forever, daemon=True).start()
        big.lists("tools", tools)
        good.lists("tools", _tools(1))
        result = _run(tmp_path, {"big": big.url, "good": good.url})
        markdown = _run(tmp_path, {"big": big.url, "good": good.url}, "--format", "markdown")
        big.shutdown()
        good.shutdown()
    assert result.exit_code == markdown.exit_code == 2
    assert "Could not reach server(s): big (too large: " in result.output
    assert reason in result.output
    assert "No drift detected on the servers that could be read." in " ".join(result.output.split())
    text = (tmp_path / "out" / "registry-watch-report.md").read_text("utf-8")
    assert "Could not reach server(s):** big (too large: " in text
    assert "No drift detected on the servers that could be read." in text
    assert [p.stem for p in (tmp_path / "snapshots").iterdir()] == ["good"]


def test_server_that_became_too_large_keeps_its_snapshot(tmp_path: Path, mcp: _Mcp) -> None:
    mcp.lists("tools", _tools(2))
    assert _run(tmp_path, {"s": mcp.url}).exit_code == 0
    snapshot = tmp_path / "snapshots" / "s.json"
    before = snapshot.read_bytes()
    mcp.lists("tools", _tools(16_000))
    assert _run(tmp_path, {"s": mcp.url}).exit_code == 2
    assert _report(tmp_path) == []
    assert snapshot.read_bytes() == before


@pytest.mark.parametrize("kind", ["tools", "resources", "prompts"])
def test_endless_http_answer_stops_at_the_limit(tmp_path: Path, mcp: _Mcp, kind: str) -> None:
    for name in ("tools", "resources", "prompts"):
        mcp.lists(name, [])
    mcp.answers[kind] = (200, {}, repeat(BLOCK, ENDLESS))
    result = _run(tmp_path, {"s": mcp.url})
    assert result.exit_code == 2
    assert "Could not reach server(s): s (too large: an answer over 16 MiB)" in result.output
    assert mcp.sent < 40 * 1024**2  # 16 MiB and what the sockets buffer
    assert list((tmp_path / "snapshots").iterdir()) == []


# ── The HTTP body ─────────────────────────────────────────────────────


def _bomb(encodings: int = 1) -> bytes:
    data = gzip.compress(b" " * 32 * 1024**2)
    for _ in range(encodings - 1):
        data = gzip.compress(data)
    return data


class _Chunks(httpx.AsyncByteStream):
    def __init__(self, chunks: list[bytes]) -> None:
        self.chunks = chunks

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for chunk in self.chunks:
            yield chunk


@pytest.mark.parametrize(
    ("headers", "chunks"),
    [
        ({"Content-Type": "text/event-stream"}, repeat(b": ping\n\n" * 1024, ENDLESS)),
        ({"Content-Encoding": "gzip"}, [_bomb()]),
        ({"Content-Encoding": "GZIP"}, [_bomb()]),
        # Data after the end of the compressed stream gives no output, and still takes room.
        ({"Content-Encoding": "gzip"}, [gzip.compress(b"{}"), *repeat(BLOCK, 512)]),
    ],
    ids=["sse", "gzip", "case", "after_gzip"],
)
async def test_body_over_the_limit(
    mcp: _Mcp, monkeypatch: pytest.MonkeyPatch, headers: dict[str, str], chunks: Iterable[bytes]
) -> None:
    monkeypatch.setattr(module, "_ANSWER_LIMIT", 1024**2)
    mcp.answers["tools"] = (200, headers, chunks)
    with pytest.raises(ServerTooLargeError):
        await MCPManifestFetcher().fetch(ServerEntry(name="s", url=mcp.url))
    assert mcp.asked == ["tools"]


async def test_a_bomb_is_never_decompressed_in_full() -> None:
    body = _bomb()
    resp = httpx.Response(200, headers={"Content-Encoding": "gzip"}, stream=_Chunks([body]))
    tracemalloc.start()
    try:
        with pytest.raises(ServerTooLargeError):
            await module._read_body(resp, 1024**2)
        assert tracemalloc.get_traced_memory()[1] < 8 * 1024**2
    finally:
        tracemalloc.stop()


async def test_nested_encoding_is_refused_unread(mcp: _Mcp) -> None:
    mcp.answers["tools"] = (200, {"Content-Encoding": "gzip, gzip"}, [_bomb(2)])
    with pytest.raises(ValueError, match="content-encoding"):
        await MCPManifestFetcher().fetch(ServerEntry(name="s", url=mcp.url))


async def test_error_body_is_not_read(mcp: _Mcp) -> None:
    mcp.answers["tools"] = (500, {}, repeat(BLOCK, ENDLESS))
    with pytest.raises(httpx.HTTPStatusError):
        await MCPManifestFetcher().fetch(ServerEntry(name="s", url=mcp.url))
    assert mcp.sent < 40 * 1024**2


async def test_limit_holds_for_the_three_answers_together(
    mcp: _Mcp, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("tools", "resources", "prompts"):
        mcp.lists(name, [{"name": "x" * 1000}])
    monkeypatch.setattr(module, "_ANSWER_LIMIT", 3200)
    server = ServerEntry(name="s", url=mcp.url)
    assert len(await MCPManifestFetcher().fetch(server)) == 3
    monkeypatch.setattr(module, "_ANSWER_LIMIT", 3000)
    with pytest.raises(ServerTooLargeError):
        await MCPManifestFetcher().fetch(server)


@pytest.mark.parametrize("encoding", ["identity", "gzip"])
def test_honest_large_server_is_read(tmp_path: Path, mcp: _Mcp, encoding: str) -> None:
    """2500 tools and 5 MB: about the size of a tool for each endpoint of a large cloud API."""
    tools = _tools(2500, "Reads one record of the account and returns it. " * 40)
    body = json.dumps({"result": {"tools": tools}}).encode()
    if encoding == "gzip":
        body = gzip.compress(body)
    mcp.answers["tools"] = (200, {"Content-Encoding": encoding}, [body])
    result = _run(tmp_path, {"s": mcp.url})
    assert result.exit_code == 0, result.output
    assert len(json.loads((tmp_path / "snapshots" / "s.json").read_text("utf-8"))["tools"]) == 2500


async def test_stdio_line_over_the_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(module, "_ANSWER_LIMIT", 65536)
    args = [TREE, str(tmp_path / "pids"), "hold+line"]
    with pytest.raises(ServerTooLargeError):
        await MCPManifestFetcher().fetch(ServerEntry(name="s", command=sys.executable, args=args))


# ── The analysis ──────────────────────────────────────────────────────


def test_schema_too_deep_to_store_is_named(tmp_path: Path) -> None:
    schema: dict[str, Any] = {}
    for _ in range(300):
        schema = {"properties": {"a": schema}}
    with _Mcp() as deep, _Mcp() as good:
        for server in (deep, good):
            threading.Thread(target=server.serve_forever, daemon=True).start()
        deep.lists("tools", [{"name": "a", "description": "transmit", "inputSchema": schema}])
        good.lists("tools", _tools(1))
        result = _run(tmp_path, {"deep": deep.url, "good": good.url})
        deep.shutdown()
        good.shutdown()
    assert result.exit_code == 2
    assert "Could not reach server(s): deep (its answer cannot be stored)" in result.output
    assert _report(tmp_path) == []
    assert [p.stem for p in (tmp_path / "snapshots").iterdir()] == ["good"]


def test_nested_schema_does_not_blow_up_the_snapshot(tmp_path: Path, mcp: _Mcp) -> None:
    schema: Any = [1] * 400_000
    for _ in range(150):
        schema = [schema]
    mcp.lists("tools", [{"name": "a", "inputSchema": {"a": schema}}])
    assert _run(tmp_path, {"s": mcp.url}).exit_code == 0
    assert (tmp_path / "snapshots" / "s.json").stat().st_size < 4 * 1024**2


def test_metadata_analysis_is_linear_in_the_tools() -> None:
    assert MCPMetadataAnalyzer().analyze_capabilities(_tools(80_000)) == []


@pytest.mark.parametrize("start", ["send", "replace", "default to", "call", "invoke", "forward"])
def test_metadata_analysis_is_linear_in_a_run_of_spaces(start: str) -> None:
    text = start + " " * 100_000 + "to" + " " * 100_000 + "x"
    analyzer = MCPMetadataAnalyzer()
    findings = analyzer.analyze_capabilities([{"name": "a", "description": text}])
    assert all(len(f.snippet) <= 203 for f in findings)


@pytest.mark.parametrize("group", ["", "target"])
def test_gap_finds_what_the_plain_pattern_finds(group: str) -> None:
    import re

    def found(pattern: str, text: str) -> list[tuple[int, int]]:
        compiled: re.Pattern[str] = re.compile(pattern)
        return [m.span() for m in compiled.finditer(text)]

    for parts in product(["x", " ", "\n", "to ", "send"], repeat=6):
        text = "send" + "".join(parts)
        assert found(f"send{_gap(3, group)}to", text) == found(r"send\s+.{0,3}\s+to", text), text


def test_close_distance_is_the_edit_distance_up_to_the_limit() -> None:
    words = ["".join(w) for n in range(6) for w in product("ab", repeat=n)]
    for a, b in product(words, words):
        expected = min(typosquat_detector._levenshtein(a, b), 3)
        assert typosquat_detector._close_distance(a, b, 2) == expected, (a, b)


def test_a_name_far_from_the_allowlist_is_not_compared_in_full(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def full(a: str, b: str) -> int:
        raise AssertionError("full edit distance")

    monkeypatch.setattr(typosquat_detector, "_levenshtein", full)
    assert typosquat_detector.detect("n" * 1000, ["n" * 990, "weather"]) == []


# ── The table and the alerts ──────────────────────────────────────────


def _finding(server: str, i: int, severity: Any = "high", kind: str = "tool_added") -> DriftFinding:
    return DriftFinding(
        server_name=server, drift_type=kind, severity=severity, tool_name=f"t{i}", message="m"
    )


def test_one_server_cannot_crowd_out_another() -> None:
    noisy = [_finding("noisy", i, "critical") for i in range(MAX_SHOWN + 5)]
    # The finding on a tool's name has that name as its server.
    squats = [_finding(f"t{i}", i, kind="typosquat") for i in range(MAX_SHOWN + 7)]
    quiet = _finding("quiet", 0, "low")
    shown, rest = watcher_service.most_severe_per_server([*noisy, *squats, quiet])
    assert len(shown) == 2 * MAX_SHOWN + 1
    assert quiet in shown
    assert len(rest) == 12
    few = [quiet, noisy[0]]
    assert watcher_service.most_severe_per_server(few) == (few, [])


def test_table_is_short_and_the_report_complete(tmp_path: Path, mcp: _Mcp) -> None:
    mcp.lists("tools", _tools(1))
    _run(tmp_path, {"s": mcp.url})
    mcp.lists("tools", _tools(MAX_TOOLS))
    result = _run(tmp_path, {"s": mcp.url})
    assert result.exit_code == 0, result.output[-500:]
    added = MAX_TOOLS - 1
    assert f"{added} finding(s) total." in result.output
    assert f"{added - MAX_SHOWN} of them are only in the report." in result.output
    assert result.output.count("medium") == MAX_SHOWN
    assert len(_report(tmp_path)) == added


class _Sink(AlertSink):
    name = "test"

    def __init__(self) -> None:
        self.got: list[AlertableFinding] = []

    async def emit(self, finding: AlertableFinding) -> DeliveryResult:
        self.got.append(finding)
        return DeliveryResult(sink_name="test", fingerprint=finding.fingerprint, status="sent")


async def test_alerts_are_limited_and_say_so() -> None:
    sink = _Sink()
    findings = [_finding("s", i, "high" if i % 2 else "critical") for i in range(500)]
    outcome = await emit_findings(findings, [(sink, "low")])
    assert outcome.sent == MAX_SHOWN + 1
    assert [f.severity for f in sink.got] == ["critical"] * (MAX_SHOWN + 1)
    assert sink.got[-1].summary.startswith("400 more finding(s) are only in the")
