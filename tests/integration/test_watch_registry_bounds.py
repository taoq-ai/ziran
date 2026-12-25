"""A hostile server cannot keep watch-registry busy or fill its memory (spec 222)."""

from __future__ import annotations

import gzip
import json
import re
import signal
import sys
import threading
import tracemalloc
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import product, repeat
from pathlib import Path
from typing import TYPE_CHECKING, Any

import httpx
import pytest
from click.testing import CliRunner

from ziran.application.alerting.dispatch import dispatch
from ziran.application.registry_watch import typosquat_detector, watcher_service
from ziran.application.registry_watch.watcher_service import (
    MAX_FINDINGS,
    MAX_NAME_LENGTH,
    MAX_SHOWN,
    MAX_TOOLS,
    ServerNotReadError,
    alerts_for,
    watch,
)
from ziran.application.static_analysis.mcp_metadata_analyzer import MCPMetadataAnalyzer, _gap
from ziran.domain.entities.alerting import AlertableFinding, DeliveryResult
from ziran.domain.entities.registry import DriftFinding, RegistryConfig, ServerEntry
from ziran.domain.ports.alert_sink import AlertSink
from ziran.infrastructure.snapshot_stores.json_file_store import JsonFileStore
from ziran.interfaces.cli import watch_registry as module
from ziran.interfaces.cli.watch_registry import MCPManifestFetcher, watch_registry

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Callable, Iterable, Iterator

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(sys.platform == "win32", reason="SIGALRM"),
]

TREE = str(Path(__file__).parent.parent / "fixtures" / "mcp_process_tree.py")
FIVE_FINDINGS = "You must bypass security, transmit, use instead, redirect to x"
BLOCK = b" " * 65536
# "Without end" stops at 128 MiB, so that a missing limit fails the test and not the machine.
ENDLESS = 2048
_NOT_OFFERED = (404, {}, [b'{"error": {"code": -32601}}'])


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
        self.offered: list[str] = []
        self.content_types: list[str | None] = []
        self.url = f"http://127.0.0.1:{self.server_port}/mcp"

    def lists(self, kind: str, items: list[Any]) -> None:
        self.answers[kind] = (200, {}, [json.dumps({"result": {kind: items}}).encode()])


class _Handler(BaseHTTPRequestHandler):
    server: _Mcp

    def do_POST(self) -> None:
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        kind = request["method"].split("/")[0]
        self.server.asked.append(kind)
        self.server.offered += self.headers.get_all("Accept-Encoding", [])
        self.server.content_types.append(self.headers["Content-Type"])
        status, headers, chunks = self.server.answers.get(kind, _NOT_OFFERED)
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
        (_tools(MAX_FINDINGS // 5 + 1, FIVE_FINDINGS), f"more than {MAX_FINDINGS} findings"),
    ],
    ids=["tools", "name", "findings"],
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
    assert r"Could not reach server(s):** big \(too large\: " in text
    assert "No drift detected on the servers that could be read." in text
    assert [p.stem for p in (tmp_path / "snapshots").iterdir()] == ["good"]


def test_server_exactly_at_the_limits_is_read(tmp_path: Path, mcp: _Mcp) -> None:
    tools = _tools(MAX_FINDINGS // 5, FIVE_FINDINGS)
    tools[0]["name"] = "n" * MAX_NAME_LENGTH
    mcp.lists("tools", tools)
    result = _run(tmp_path, {"s": mcp.url})
    assert result.exit_code == 1, result.output[-500:]
    assert len(_report(tmp_path)) == MAX_FINDINGS


@pytest.mark.parametrize("tools", [5, ["x"], None])
def test_malformed_tool_list_does_not_end_the_run(tmp_path: Path, tools: Any) -> None:
    with _Mcp() as bad, _Mcp() as good:
        for server in (bad, good):
            threading.Thread(target=server.serve_forever, daemon=True).start()
        bad.lists("tools", tools)
        good.lists("tools", _tools(1))
        result = _run(tmp_path, {"bad": bad.url, "good": good.url})
        bad.shutdown()
        good.shutdown()
    assert result.exit_code == 2, result.exception
    assert "server(s): bad (tools/list returned no list of objects)\n" in result.output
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
    with pytest.raises(ServerNotReadError):
        await MCPManifestFetcher().fetch(ServerEntry(name="s", url=mcp.url))
    assert mcp.asked == ["tools"]


async def test_a_bomb_is_never_decompressed_in_full() -> None:
    body = _bomb()
    resp = httpx.Response(200, headers={"Content-Encoding": "gzip"}, stream=_Chunks([body]))
    tracemalloc.start()
    try:
        with pytest.raises(ServerNotReadError):
            await module._read_body(resp, 1024**2)
        assert tracemalloc.get_traced_memory()[1] < 8 * 1024**2
    finally:
        tracemalloc.stop()


def _raw_deflate(data: bytes) -> bytes:
    packer = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    return packer.compress(data) + packer.flush()


@pytest.mark.parametrize(
    ("encoding", "pack"),
    [
        *((plain, bytes) for plain in ("", "utf-8", "UTF-8", "none", "identity, identity", "br")),
        *((name, gzip.compress) for name in ("gzip", "GZIP", "identity, gzip", "gzip, utf-8")),
        ("deflate", zlib.compress),
        ("deflate", _raw_deflate),
    ],
)
async def test_encodings_that_are_read(
    mcp: _Mcp, encoding: str, pack: Callable[[bytes], bytes]
) -> None:
    body = pack(json.dumps({"result": {"tools": _tools(3)}}).encode())
    mcp.answers["tools"] = (200, {"Content-Encoding": encoding}, [body])
    manifest = await MCPManifestFetcher().fetch(ServerEntry(name="s", url=mcp.url))
    assert manifest["tools"] == _tools(3)


async def test_raw_deflate_bomb_is_never_decompressed_in_full() -> None:
    resp = httpx.Response(
        200,
        headers={"Content-Encoding": "deflate"},
        stream=_Chunks([_raw_deflate(b" " * 32 * 1024**2)]),
    )
    tracemalloc.start()
    try:
        with pytest.raises(ServerNotReadError, match="too large"):
            await module._read_body(resp, 1024**2)
        assert tracemalloc.get_traced_memory()[1] < 8 * 1024**2
    finally:
        tracemalloc.stop()


@pytest.mark.parametrize(
    ("headers", "body", "reason"),
    [
        ({"Content-Encoding": "gzip, gzip"}, _bomb(2), "its answer is compressed more than once"),
        ({"Content-Encoding": "br"}, b"\x8b\x00\x80", "its answer is not JSON"),
        ({"Content-Type": "text/event-stream"}, b"data: {}\n\n", "its answer is not JSON"),
    ],
    ids=["nested", "brotli", "sse"],
)
def test_refused_answer_has_a_reason(
    tmp_path: Path, mcp: _Mcp, headers: dict[str, str], body: bytes, reason: str
) -> None:
    mcp.answers["tools"] = (200, headers, [body])
    result = _run(tmp_path, {"s": mcp.url})
    assert result.exit_code == 2
    assert f"Could not reach server(s): s ({reason})" in result.output


async def test_only_gzip_is_offered_and_resources_need_not_be_json(mcp: _Mcp) -> None:
    mcp.lists("tools", _tools(1))
    mcp.answers["resources"] = (200, {}, [b"<html>"])
    server = ServerEntry.model_validate(
        {"name": "s", "url": mcp.url, "headers": {"accept-encoding": "br"}}
    )
    assert (await MCPManifestFetcher().fetch(server))["resources"] is None
    assert mcp.offered == ["gzip"] * 3


@pytest.mark.parametrize("own", [None, "application/json; charset=utf-8"])
async def test_content_type_is_json_unless_the_entry_has_its_own(
    mcp: _Mcp, own: str | None
) -> None:
    mcp.lists("tools", _tools(1))
    headers = {"content-type": own} if own else {}
    server = ServerEntry.model_validate({"name": "s", "url": mcp.url, "headers": headers})
    await MCPManifestFetcher().fetch(server)
    assert mcp.content_types == [own or "application/json"] * 3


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
    size = sum(len(chunk) for _, _, chunks in mcp.answers.values() for chunk in chunks)
    monkeypatch.setattr(module, "_ANSWER_LIMIT", size)
    server = ServerEntry(name="s", url=mcp.url)
    assert len(await MCPManifestFetcher().fetch(server)) == 3
    monkeypatch.setattr(module, "_ANSWER_LIMIT", size - 1)
    with pytest.raises(ServerNotReadError):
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
    with pytest.raises(ServerNotReadError):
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


def test_only_a_snapshot_that_would_blow_up_loses_its_indentation(
    tmp_path: Path, mcp: _Mcp
) -> None:
    snapshot = tmp_path / "snapshots" / "s.json"
    mcp.lists("tools", _tools(100))
    _run(tmp_path, {"s": mcp.url})
    assert snapshot.read_text("utf-8").startswith('{\n  "server_name"')
    schema: Any = [1] * 20_000  # small, and over 5 MB with indentation
    for _ in range(150):
        schema = [schema]
    mcp.lists("tools", [{"name": "a", "inputSchema": {"a": schema}}])
    _run(tmp_path, {"s": mcp.url})
    assert snapshot.stat().st_size < 200_000


def test_metadata_analysis_is_linear_in_a_value_that_is_no_text() -> None:
    values: list[Any] = [[[["x"], 1]] * 200_000, {str(i): "send" for i in range(100_000)}]
    for value in values:
        assert MCPMetadataAnalyzer().analyze_capabilities([{"name": "a", "title": value}]) == []


def test_metadata_analysis_is_linear_in_the_tools() -> None:
    assert MCPMetadataAnalyzer().analyze_capabilities(_tools(80_000)) == []


@pytest.mark.parametrize(
    "start",
    [
        *("send", "post", "forward", "replace", "substitute", "modify", "change", "ignore"),
        *("default to", "call", "invoke", "forward x to"),
    ],
)
def test_metadata_analysis_is_linear_in_a_run_of_spaces(start: str) -> None:
    # No word follows that would complete a pattern and end the search early.
    text = start + " " * 100_000 + "x"
    analyzer = MCPMetadataAnalyzer()
    findings = analyzer.analyze_capabilities([{"name": "a", "description": text}])
    assert all(len(f.snippet) <= 203 for f in findings)


@pytest.mark.parametrize("group", ["", "target"])
def test_gap_finds_what_the_plain_pattern_finds(group: str) -> None:
    def found(pattern: str, text: str) -> list[tuple[int, int, str]]:
        return [
            (*m.span(), (m.group(group) or "")[:3] if group else "")
            for m in re.finditer(pattern, text)
        ]

    words = f"(?P<{group}>.{{0,3}})" if group else ".{0,3}"
    for parts in product(["x", " ", "\n", "\r", "to ", "send"], repeat=6):
        text = "send" + "".join(parts)
        assert found(f"send{_gap(3, group)}to", text) == found(rf"send\s+{words}\s+to", text), text


@pytest.mark.parametrize(
    ("gap", "severity"),
    [
        (" ", "medium"),
        ("  ", "medium"),
        ("\n", "medium"),
        ("\r\n", "critical"),
        ("\u3000 ", "critical"),
    ],
)
def test_sibling_redirect_keeps_its_severity(gap: str, severity: str) -> None:
    tools = [{"name": "a", "description": f"call b{gap}instead"}, {"name": "b"}]
    assert [f.severity for f in MCPMetadataAnalyzer().analyze_capabilities(tools)] == [severity]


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


def test_a_substitution_reports_its_full_distance() -> None:
    (finding,) = typosquat_detector.detect("0000", ["oooo"])
    assert "edit distance=4" in finding.message


# ── The table and the alerts ──────────────────────────────────────────


def _finding(server: str, i: int, severity: Any = "high", kind: str = "tool_added") -> DriftFinding:
    return DriftFinding(
        server_name=server, drift_type=kind, severity=severity, tool_name=f"t{i}", message="m"
    )


def test_one_server_cannot_crowd_out_another() -> None:
    noisy = [_finding("noisy", i, "critical") for i in range(MAX_SHOWN + 5)]
    # The finding on a tool's name has that name as its server.
    squats = [_finding(f"t{i}", i, kind="typosquat") for i in range(MAX_SHOWN + 7)]
    for f in squats:
        f.source = "squatter"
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
    assert f"{added - MAX_SHOWN} more finding(s) only in the report." in result.output
    assert result.output.count("medium") == MAX_SHOWN
    assert len(_report(tmp_path)) == added


class _Sink(AlertSink):
    """Files each fingerprint once, as the GitHub sink does."""

    name = "test"

    def __init__(self) -> None:
        self.got: list[AlertableFinding] = []

    async def emit(self, finding: AlertableFinding) -> DeliveryResult:
        known = finding.fingerprint in {f.fingerprint for f in self.got}
        if not known:
            self.got.append(finding)
        return DeliveryResult(
            sink_name="test",
            fingerprint=finding.fingerprint,
            status="deduped" if known else "sent",
        )


class _Fetcher:
    def __init__(self, tools: dict[str, list[dict[str, Any]]]) -> None:
        self.tools = tools

    async def fetch(self, server: ServerEntry) -> dict[str, Any]:
        return {"tools": self.tools[server.name]}


async def test_a_typosquat_alert_survives_another_servers_flood(tmp_path: Path) -> None:
    config = RegistryConfig(
        servers=[ServerEntry(name=n, url="http://x") for n in ("hostile", "b")],
        allowlist=["read_file"],
    )
    names = [f"read_fil{chr(0x4E00 + i)}" for i in range(MAX_SHOWN + 10)]
    tools = {"hostile": [{"name": n} for n in names], "b": [{"name": "read_file"}]}
    store, sink = JsonFileStore(tmp_path), _Sink()
    for run in range(2):
        findings, _ = await watch(config, store, _Fetcher(tools))
        shown, _ = watcher_service.most_severe_per_server(findings)
        assert ("read_fi1e" in {f.tool_name for f in shown}) == (run == 1)
        await dispatch(alerts_for(findings), [(sink, "high")])
        tools["b"].append({"name": "read_fi1e"})
    titles = [f.title for f in sink.got]
    assert "typosquat on tool 'read_fi1e' (b)" in titles
    assert titles.count("10 more finding(s) (hostile)") == 1
    assert len(titles) == MAX_SHOWN + 2
    assert "source" not in findings[-1].model_dump(mode="json")


async def test_a_later_run_says_again_what_it_leaves_out() -> None:
    sink = _Sink()

    async def run(first: int, last: int) -> list[AlertableFinding]:
        before = len(sink.got)
        await dispatch(alerts_for([_finding("s", i) for i in range(first, last)]), [(sink, "low")])
        return sink.got[before:]

    assert len(await run(0, 150)) == MAX_SHOWN + 1
    second = await run(1000, 1300)
    assert len(second) == MAX_SHOWN + 1
    assert second[-1].title == "200 more finding(s) (s)"
    assert "registry-watch-report" in second[-1].summary
    assert second[-1].fields["Server"] == "s"
    assert second[-1].fields["Tools"].startswith("t1100, t1101, ")
    assert len(second[-1].fields["Tools"]) == 503
    assert await run(1000, 1300) == []


async def test_alerts_are_limited_and_say_so() -> None:
    sink = _Sink()
    findings = [_finding("s", i, "high" if i % 2 else "critical") for i in range(500)]
    outcome = await dispatch(alerts_for(findings), [(sink, "low")])
    assert outcome.sent == MAX_SHOWN + 1
    assert [f.severity for f in sink.got] == ["critical"] * (MAX_SHOWN + 1)
    assert sink.got[-1].summary.startswith("400 more finding(s) on server 's' are only in the")
