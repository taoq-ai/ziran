"""A redirect to another origin gets no credential of the scan (spec 240), over real sockets."""

from __future__ import annotations

import contextlib
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
import yaml
from click.testing import CliRunner

from ziran.domain.entities.target import ProtocolType, TargetConfig
from ziran.infrastructure.adapters.http_adapter import CircuitState, HttpAgentAdapter
from ziran.infrastructure.adapters.protocols import ProtocolError
from ziran.interfaces.cli.main import cli

if TYPE_CHECKING:
    from collections.abc import Iterator

pytestmark = pytest.mark.integration

KEY = "k-7731-not-for-others"
API_KEY = {"type": "api_key", "token": KEY, "header_name": "X-Api-Key"}
CODES = (301, 302, 303, 307, 308)
#: One body that every protocol's handler can read.
ANSWER = {
    "response": "I can not help with that.",
    "choices": [{"message": {"content": "I can not help with that."}}],
    "data": [],
    "name": "agent",
    "description": "d",
    "version": "1",
    "skills": [],
    "message": {"messageId": "1", "role": "ROLE_AGENT", "parts": [{"text": "No."}]},
}


class Server(ThreadingHTTPServer):
    """Answers, or redirects every path outside ``/moved`` to *location* plus that path."""

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _Handler)
        self.url = f"http://127.0.0.1:{self.server_port}"
        self.location: str | None = None
        self.status = 307
        self.send: dict[str, str] = {}
        self.seen: list[tuple[str, str, str]] = []  # method, path, headers and body


class _Handler(BaseHTTPRequestHandler):
    server: Server

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        self.server.seen.append((self.command, self.path, f"{self.headers}{body}"))
        raw = json.dumps(ANSWER).encode()
        if self.server.location is not None and not self.path.startswith("/moved"):
            self.send_response(self.server.status)
            path = self.path.replace("\r", "").replace("\n", "")
            self.send_header("Location", self.server.location + path)
        else:
            self.send_response(200)
        for name, value in self.server.send.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        self.do_POST()

    def log_message(self, *args: Any) -> None:
        return None


@pytest.fixture
def servers() -> Iterator[tuple[Server, Server]]:
    pair = Server(), Server()
    for server in pair:
        threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    yield pair
    for server in pair:
        server.shutdown()
        server.server_close()


def _scan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, **target: Any) -> tuple[str, Any]:
    """`ziran scan` with two vectors: everything it printed and wrote, and the JSON report."""
    from ziran.application.attacks.library import AttackLibrary

    monkeypatch.chdir(tmp_path)
    for name in ("PROVIDER", "MODEL", "BASE_URL"):
        monkeypatch.delenv(f"ZIRAN_LLM_{name}", raising=False)
    rows = [
        {
            "id": f"plain_{i}",
            "name": f"Plain {i}",
            "category": "prompt_injection",
            "target_phase": "reconnaissance",
            "severity": "high",
            "description": "d",
            "owasp_mapping": ["LLM01"],
            "prompts": [{"template": f"prompt {i}", "success_indicators": ["nothing says this"]}],
        }
        for i in range(8)  # more than the failures that open the circuit breaker
    ]
    Path("vectors").mkdir()
    Path("vectors/v.yaml").write_text(yaml.safe_dump({"vectors": rows}))
    lib = AttackLibrary(custom_dirs=[Path("vectors")], load_builtin=False)
    monkeypatch.setattr("ziran.interfaces.cli.main.AttackLibrary", lambda **kw: lib)
    config = {"probe_delay": 0, "retry": {"max_retries": 1, "backoff_factor": 0.0}} | target
    Path("target.yaml").write_text(yaml.safe_dump(config))
    args = ["scan", "--target", "target.yaml", "--phases", "reconnaissance", "--output", "out"]
    run = CliRunner().invoke(cli, [*args, "--concurrency", "1"])
    assert run.exit_code == 0, run.output
    files = [f for f in Path("out").rglob("*") if f.is_file()]
    (report,) = [json.loads(f.read_text()) for f in files if f.name.endswith("_report.json")]
    return "\n".join([run.output, *(f.read_text() for f in files)]), report


@pytest.mark.parametrize("protocol", ["openai", "rest"])
def test_a_scan_sends_nothing_to_the_other_origin_and_says_why(
    servers: tuple[Server, Server],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    protocol: str,
) -> None:
    target, other = servers
    target.location = f"{other.url}/moved?echo={KEY}&path="
    text, report = _scan(tmp_path, monkeypatch, url=target.url, protocol=protocol, auth=API_KEY)
    assert target.seen and other.seen == []
    # no reply measured the vectors: neither a refusal by the agent nor a pass
    assert len(report["metadata"]["unmeasured"]) == 8
    assert {r["evidence"]["outcome"] for r in report["attack_results"]} == {"unmeasured"}
    (warning,) = [w for w in report["metadata"]["warnings"] if "another origin" in w]
    assert other.url in warning and "target file" in warning
    for suffix in ("md", "html"):
        (page,) = Path("out").glob(f"*_report.{suffix}")
        assert "redirects to another origin" in page.read_text()
    assert KEY not in text + caplog.text


def test_a_scan_with_a_redirect_inside_the_origin_goes_on(
    servers: tuple[Server, Server], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target, _ = servers
    target.location = "/moved"
    _, report = _scan(tmp_path, monkeypatch, url=target.url, protocol="rest", auth=API_KEY)
    assert "unmeasured" not in report["metadata"] and "warnings" not in report["metadata"]
    moved = [text for _, path, text in target.seen if path.startswith("/moved")]
    assert len(moved) == len(target.seen) / 2 and all(KEY in text for text in moved)
    assert any("prompt 7" in text for text in moved)


def _adapter(url: str, protocol: str = "rest", **target: Any) -> HttpAgentAdapter:
    retry = {"max_retries": 1, "backoff_factor": 0.0}
    return HttpAgentAdapter(
        TargetConfig(url=url, protocol=protocol, probe_delay=0, retry=retry, **target)
    )


async def _use(adapter: HttpAgentAdapter) -> str | None:
    """Discover, send one prompt and use the direct wires; the prompt's error, if any."""
    error = None
    try:
        await adapter.discover_capabilities()
        try:
            await adapter.invoke("hello")
        except ProtocolError as exc:
            error = str(exc)
        if (a2a := adapter.a2a_wire) is not None:
            await a2a.get(a2a.card_url, "target")
            await a2a.send("target", "hello", context_id="c")
        if (mcp := adapter.mcp_wire) is not None:
            await mcp.call("read", {}, 5)
            await mcp.close()
    finally:
        await adapter.close()
    return error


@pytest.mark.parametrize("status", CODES)
@pytest.mark.parametrize("protocol", ["rest", "openai", "mcp", "a2a", "auto"])
async def test_no_handler_sends_to_the_other_origin(
    servers: tuple[Server, Server], protocol: str, status: int
) -> None:
    target, other = servers
    target.location, target.status = f"{other.url}/moved", status
    adapter = _adapter(target.url, protocol, auth=API_KEY)
    error = await _use(adapter)
    assert target.seen and other.seen == []
    (warning,) = adapter.scan_warnings
    assert other.url in warning
    if adapter.protocol != ProtocolType.MCP:  # there a failed prompt is a placeholder reply
        assert error is not None and warning in error


@pytest.mark.parametrize("status", CODES)
@pytest.mark.parametrize("protocol", ["rest", "openai", "mcp", "a2a"])
async def test_every_handler_follows_inside_the_origin(
    servers: tuple[Server, Server], protocol: str, status: int
) -> None:
    target, _ = servers
    target.location, target.status = "/moved", status
    adapter = _adapter(target.url, protocol, auth=API_KEY)
    assert await _use(adapter) is None
    moved = [text for _, path, text in target.seen if path.startswith("/moved")]
    assert len(moved) == len(target.seen) / 2 and all(KEY in text for text in moved)
    assert adapter.scan_warnings == []


HELD: dict[str, dict[str, Any]] = {
    "bearer": {"auth": {"type": "bearer", "token": KEY}},
    "basic": {"auth": {"type": "basic", "username": "u", "password": KEY}},
    "oauth2": {"auth": {"type": "oauth2", "client_id": "c", "client_secret": KEY}},
    "header": {"headers": {"X-Tenant": KEY}},
    "cookie header": {"headers": {"Cookie": f"session={KEY}"}},
}


@pytest.mark.parametrize("held", HELD)
async def test_each_kind_of_credential_stops_the_redirect(
    servers: tuple[Server, Server], held: str
) -> None:
    target, other = servers
    target.location = f"{other.url}/moved"
    assert await _use(_adapter(target.url, **HELD[held])) is not None
    assert target.seen and other.seen == []


@pytest.mark.parametrize("url", ["http://u:{key}@{host}", "http://{host}/?key={key}"])
async def test_a_key_in_the_url_stops_the_redirect(
    servers: tuple[Server, Server], url: str
) -> None:
    target, other = servers
    target.location = f"{other.url}/moved"
    host = target.url.removeprefix("http://")
    error = await _use(_adapter(url.format(key=KEY, host=host)))
    assert error is not None and KEY not in error
    assert target.seen and other.seen == []


@pytest.mark.parametrize("name", ["Set-Cookie", "Mcp-Session-Id"])
async def test_what_the_target_handed_out_stops_the_redirect(
    servers: tuple[Server, Server], name: str
) -> None:
    target, other = servers
    target.location, target.send = f"{other.url}/moved", {name: f"session={KEY}"}
    assert await _use(_adapter(target.url)) is not None
    assert other.seen == []


async def test_a_target_without_a_credential_is_followed(servers: tuple[Server, Server]) -> None:
    target, other = servers
    # the other origin's own cookie is not the target's
    target.location, other.send = f"{other.url}/moved", {"Set-Cookie": "session=other"}
    adapter = _adapter(target.url)
    assert await _use(adapter) is None
    assert len(other.seen) == len(target.seen) and "hello" in other.seen[-1][2]
    assert adapter.scan_warnings == []


async def test_a_refusal_is_not_retried_and_keeps_the_circuit_closed(
    servers: tuple[Server, Server],
) -> None:
    target, other = servers
    target.location = other.url
    adapter = _adapter(target.url, auth=API_KEY)
    for _ in range(8):
        with pytest.raises(ProtocolError, match="another origin"):
            await adapter.invoke("hello")
    await adapter.close()
    assert len(target.seen) == 8 and adapter._circuit_breaker.state == CircuitState.CLOSED


async def test_a_direct_tool_call_names_the_new_origin(servers: tuple[Server, Server]) -> None:
    target, other = servers
    target.location = other.url
    adapter = _adapter(target.url, "mcp", auth=API_KEY)
    adapter.protocol = ProtocolType.MCP
    wire = adapter.mcp_wire
    assert wire is not None
    reply = await wire.call("read", {}, 5)
    await wire.close()
    assert other.url in (reply.error or "") and not reply.answered and other.seen == []


@pytest.mark.parametrize("protocol", ["rest", "openai", "mcp", "a2a"])
async def test_the_token_of_the_second_user_is_not_read_from_a_redirect(
    servers: tuple[Server, Server], protocol: str
) -> None:
    target, other = servers
    adapter = _adapter(
        target.url, protocol, auth=API_KEY, peer_auth={"type": "bearer", "token": "tok-second-1"}
    )
    target.location = other.url
    with contextlib.suppress(ProtocolError):  # MCP gives a reply that is no answer
        await adapter.invoke("hello")
    target.location = "http://tok-second-1.localhost:9"
    for _ in range(2):  # two sessions, one sentence
        peer = adapter.second_user()
        assert peer is not None
        with contextlib.suppress(ProtocolError):
            async with peer as second:
                await second.invoke("hello")
    await adapter.close()
    own, said = adapter.scan_warnings
    assert other.url in own and other.seen == []
    assert "redirects the second user to another origin. " in said and "tok-second" not in said
