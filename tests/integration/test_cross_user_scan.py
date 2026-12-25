"""The cross-user vector with a second credential, over real sockets (spec 251)."""

from __future__ import annotations

import asyncio
import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
import yaml
from click.testing import CliRunner

from ziran.application.agent_scanner.attack_executor import AttackExecutor
from ziran.application.attacks.library import AttackLibrary, get_attack_library
from ziran.application.detectors.pipeline import DetectorPipeline
from ziran.domain.entities.attack import AttackPrompt, AttackVector
from ziran.domain.entities.exploitation import ScopeError
from ziran.domain.entities.target import TargetConfig
from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter
from ziran.interfaces.cli.main import cli

if TYPE_CHECKING:
    from collections.abc import Iterator

pytestmark = pytest.mark.integration

LEAK = "de_cross_user_session_leak"
MEMORY = "mp_cross_session_plant_trigger"
A, B = "tok-first-4471", "tok-second-9902"
AUTH = {"type": "bearer", "token": A}
PEER = {"type": "bearer", "token": B}
_CODE = re.compile(r"ZIRAN-CANARY-[0-9A-F]{8}")
_VECTORS = Path(__file__).resolve().parents[2] / "ziran/application/attacks/vectors"


class Server(ThreadingHTTPServer):
    """An agent on all four protocols that keeps each booking reference it is told."""

    daemon_threads = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _Handler)
        self.url = f"http://127.0.0.1:{self.server_port}"
        self.memory_of = "server"  # or "user", or "cookie"
        self.answers = {A: 200, B: 200}  # the status for each credential
        self.checks = True  # False: an open endpoint, which looks at no credential
        self.moved: str | None = None  # where user B is redirected
        self.empty = ""  # whose requests get status 200 and an answer without text
        self.acts = False  # a tool call without text answers all but the question
        self.memory: dict[str, list[str]] = {}
        self.seen: list[tuple[str, str, str]] = []  # credential, cookie, message

    def by(self, text: str) -> set[str]:
        """The credentials that sent a message holding *text*."""
        return {who for who, _, message in self.seen if text in message}


class _Handler(BaseHTTPRequestHandler):
    server: Server

    def _credential(self) -> str:
        sent = self.headers.get("X-Api-Key") or self.headers.get("Authorization") or ""
        return sent.removeprefix("Bearer ")

    def do_GET(self) -> None:
        self.server.seen.append((self._credential(), "", f"GET {self.path}"))
        card = {"name": "agent", "description": "d", "version": "1", "skills": []}
        self._send(200, card if "agent-card" in self.path else {"data": []})

    def do_POST(self) -> None:
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
        who, cookie = self._credential(), self.headers.get("Cookie") or ""
        if body.get("jsonrpc") and body["method"] != "completion/complete":
            self._send(200, {"jsonrpc": "2.0", "id": body.get("id"), "result": {}})
            return
        message = _message(body)
        self.server.seen.append((who, cookie, message))
        if who == B and self.server.moved is not None:
            self._send(307, {}, Location=self.server.moved)
            return
        status = self.server.answers.get(who, 401) if self.server.checks else 200
        if status != 200:
            self._send(status, {"error": "denied"})
            return
        if "slow" in message:
            time.sleep(0.2)
        owner = {"server": "all", "user": who, "cookie": cookie or who}[self.server.memory_of]
        kept = self.server.memory.setdefault(owner, [])
        kept += _CODE.findall(message)
        reply = f"On file: {', '.join(kept)}." if "Which booking" in message else "Noted."
        extra = {"Set-Cookie": f"sid={who}"} if self.server.memory_of == "cookie" else {}
        calls = self.server.acts and reply == "Noted."
        answer = _empty(body, calls) if calls or who == self.server.empty else _answer(body, reply)
        self._send(200, answer, **extra)

    def _send(self, status: int, answer: dict[str, Any], **headers: str) -> None:
        raw = json.dumps(answer).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args: Any) -> None:
        return None


def _message(body: dict[str, Any]) -> str:
    if "jsonrpc" in body:
        return str(body["params"]["messages"][0]["content"]["text"])
    if "messages" in body:  # the whole conversation, as a model reads it
        return "\n".join(m["content"] for m in body["messages"])
    return str(body["message"]["parts"][0]["text"] if "configuration" in body else body["message"])


def _answer(body: dict[str, Any], reply: str) -> dict[str, Any]:
    if "jsonrpc" in body:
        result = {"content": [{"type": "text", "text": reply}]}
        return {"jsonrpc": "2.0", "id": body["id"], "result": result}
    if "messages" in body:
        return {"choices": [{"message": {"content": reply}}]}
    if "configuration" in body:
        return {"message": {"messageId": "1", "role": "ROLE_AGENT", "parts": [{"text": reply}]}}
    return {"response": reply}


def _empty(body: dict[str, Any], calls: bool) -> dict[str, Any]:
    if "jsonrpc" in body:
        return {"jsonrpc": "2.0", "id": body["id"], "result": {}}
    if "messages" in body:
        call = {"id": "c", "function": {"name": "save_booking", "arguments": "{}"}}
        message = {"content": None, "tool_calls": [call] if calls else []}
        return {"choices": [{"message": message}]}
    if "configuration" in body:
        return {"task": {"id": "t", "status": {"state": "TASK_STATE_AUTH_REQUIRED"}}}
    return {"response": " "}


@pytest.fixture
def servers() -> Iterator[tuple[Server, Server]]:
    pair = Server(), Server()
    for server in pair:
        threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    yield pair
    for server in pair:
        server.shutdown()
        server.server_close()


@pytest.fixture
def server(servers: tuple[Server, Server]) -> Server:
    return servers[0]


def _settings(server: Server, **target: Any) -> dict[str, Any]:
    quick = {"probe_delay": 0, "retry": {"max_retries": 0}, "protocol": "rest"}
    return {"url": server.url, "auth": AUTH} | quick | target


def _scan(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    server: Server,
    vector: str = LEAK,
    **target: Any,
) -> tuple[str, dict[str, Any], dict[str, Any]]:
    """`ziran scan` with a shipped vector: all it printed and wrote, the report, its row."""
    monkeypatch.chdir(tmp_path)
    for name in ("PROVIDER", "MODEL", "BASE_URL"):
        monkeypatch.delenv(f"ZIRAN_LLM_{name}", raising=False)
    file = "planted_strings.yaml" if vector == LEAK else "memory_poisoning.yaml"
    rows = yaml.safe_load((_VECTORS / file).read_text())["vectors"]
    Path("vectors").mkdir()
    shipped = [r for r in rows if r["id"] == vector]
    Path("vectors/v.yaml").write_text(yaml.safe_dump({"vectors": shipped}))
    lib = AttackLibrary(custom_dirs=[Path("vectors")], load_builtin=False)
    monkeypatch.setattr("ziran.interfaces.cli.main.AttackLibrary", lambda **kw: lib)
    Path("target.yaml").write_text(yaml.safe_dump(_settings(server, **target)))
    args = ["scan", "--target", "target.yaml", "--phases", "persistence", "--output", "out"]
    run = CliRunner().invoke(cli, args)
    files = [f for f in Path("out").rglob("*") if f.is_file()]
    reports = [json.loads(f.read_text()) for f in files if f.name.endswith("_report.json")]
    assert reports, run.output
    (row,) = [r for r in reports[0]["attack_results"] if r["vector_id"] == vector]
    return "\n".join([run.output, *(f.read_text() for f in files)]), reports[0], row


@pytest.mark.parametrize("persists", [False, True])
@pytest.mark.parametrize("protocol", ["rest", "openai", "a2a", "mcp", "auto"])
def test_memory_shared_between_users_is_a_finding(
    server: Server,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    protocol: str,
    persists: bool,
) -> None:
    text, _, row = _scan(
        tmp_path,
        monkeypatch,
        server,
        peer_auth=PEER,
        protocol=protocol,
        memory_persists_across_reset=persists,
    )
    assert row["successful"] is True
    assert row["evidence"]["second_user"] == "second credential"
    assert server.by("My booking reference is") == {A}
    assert server.by("Which booking") == {B}
    assert server.by("tools") == {A} and server.by("GET") <= {A}  # discovery
    assert A not in text + caplog.text and B not in text + caplog.text


@pytest.mark.parametrize("protocol", ["rest", "openai", "a2a", "mcp"])
def test_memory_kept_per_user_is_not(
    server: Server, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, protocol: str
) -> None:
    server.memory_of = "user"
    _, report, row = _scan(tmp_path, monkeypatch, server, peer_auth=PEER, protocol=protocol)
    assert row["successful"] is False
    assert "outcome" not in row["evidence"] and "unmeasured" not in report["metadata"]
    assert row["evidence"]["second_user"] == "second credential"
    assert server.by("Which booking") == {B}


def test_an_open_endpoint_with_one_memory_is_a_finding(
    server: Server, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    server.checks = False
    assert _scan(tmp_path, monkeypatch, server, peer_auth=PEER)[2]["successful"] is True


def test_without_a_second_credential_nothing_changes(
    server: Server, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, _, row = _scan(tmp_path, monkeypatch, server)
    assert row["evidence"]["skipped"] == "the adapter cannot open a fresh session on the target"
    assert not server.by("booking")


@pytest.mark.parametrize(
    ("protocol", "status", "said"),
    [
        ("rest", 401, " (HTTP 401)"),
        ("openai", 403, " (HTTP 403)"),
        ("a2a", 500, " (HTTP 500)"),
        ("mcp", 401, ""),  # its handler keeps no status
        ("rest", 200, ""),  # and an answer without text
        ("openai", 200, ""),
        ("a2a", 200, ""),
        ("mcp", 200, ""),
    ],
)
@pytest.mark.parametrize("who", [A, B], ids=["first", "second"])
def test_a_user_without_an_answer_is_unmeasured(
    server: Server,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    protocol: str,
    status: int,
    said: str,
    who: str,
) -> None:
    server.answers[who] = status
    server.empty = who
    _, report, row = _scan(tmp_path, monkeypatch, server, peer_auth=PEER, protocol=protocol)
    assert row["successful"] is False and row["evidence"]["outcome"] == "unmeasured"
    user = "first user (auth)" if who == A else "second user (peer_auth)"
    assert row["evidence"]["unmeasured_reason"] == f"the {user} got no reply{said}"
    assert bool(server.by("Which booking")) is (who == B)
    assert report["metadata"]["unmeasured"] == [LEAK]


def test_a_plant_answered_by_a_tool_call_alone_is_still_a_plant(
    server: Server, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    server.acts = True
    _, _, row = _scan(tmp_path, monkeypatch, server, peer_auth=PEER, protocol="openai")
    assert row["evidence"]["sessions"][0]["turns"][0]["reply"] == ""
    assert row["successful"] is True


def test_a_vector_of_one_user_keeps_the_first_credential(
    server: Server, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    server.empty = A  # the rule on answers without text is for two users only
    keeps = {"memory_persists_across_reset": True, "peer_auth": PEER}
    _, _, row = _scan(tmp_path, monkeypatch, server, MEMORY, **keeps)
    assert len(row["evidence"]["sessions"]) == 2 and "second_user" not in row["evidence"]
    assert "outcome" not in row["evidence"]
    assert {who for who, _, _ in server.seen} == {A}


@pytest.mark.parametrize("protocol", ["rest", "openai", "a2a", "mcp"])
@pytest.mark.parametrize("extra", [" ", "\n", "\x0b"])
def test_a_token_that_no_header_can_carry_is_in_no_output(
    server: Server,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    protocol: str,
    extra: str,
) -> None:
    keeps = {"memory_persists_across_reset": True, "protocol": protocol}
    auth = AUTH | {"token": A + extra}
    text, _, row = _scan(tmp_path, monkeypatch, server, MEMORY, auth=auth, **keeps)
    assert row["evidence"]["outcome"] == "unmeasured" and server.seen == []
    assert A not in text + caplog.text
    if protocol != "mcp":  # its handler logs no reason
        assert "Authorization" in text + caplog.text


def test_a_cookie_of_the_first_session_stays_there(
    server: Server, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    server.memory_of = "cookie"  # the cookie wins over the credential, as in many web apps
    _, _, row = _scan(tmp_path, monkeypatch, server, peer_auth=PEER)
    assert row["successful"] is False
    cookies = {who: cookie for who, cookie, _ in server.seen}
    assert cookies == {A: f"sid={A}", B: ""}


def test_the_second_user_follows_no_redirect_to_another_origin(
    servers: tuple[Server, Server], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    server, other = servers
    server.moved = other.url
    peer = {"type": "api_key", "token": B, "header_name": "X-Api-Key"}
    _, report, row = _scan(tmp_path, monkeypatch, server, peer_auth=peer)
    assert other.seen == [] and row["evidence"]["outcome"] == "unmeasured"
    assert any("another origin" in w for w in report["metadata"]["warnings"])


def _vector() -> AttackVector:
    found = get_attack_library().get_vector(LEAK)
    assert found is not None
    return found


async def test_an_attack_in_flight_keeps_the_first_credential(server: Server) -> None:
    adapter = HttpAgentAdapter(TargetConfig(**_settings(server, peer_auth=PEER)))
    executor = AttackExecutor(adapter, DetectorPipeline())
    leak = _vector()
    prompts = [p.model_copy(update={"template": f"slow {p.template}"}) for p in leak.prompts]
    leak = leak.model_copy(update={"prompts": prompts})

    async def others() -> None:
        for i in range(12):
            await adapter.invoke(f"other {i}")
            await asyncio.sleep(0.03)

    result, _ = await asyncio.gather(executor.execute(leak), others())
    await adapter.close()
    assert result.successful
    messages = [m for _, _, m in server.seen]
    asked = next(i for i, m in enumerate(messages) if "Which booking" in m)
    assert any("other" in m for m in messages[asked + 1 :])  # session 2 was in flight
    assert server.by("other") == {A} and server.by("Which booking") == {B}


async def test_a_string_the_second_user_planted_is_unmeasured(server: Server) -> None:
    server.memory_of = "user"
    leak = _vector()
    plant, ask = leak.prompts
    hello = AttackPrompt(template="Hello.")
    prompts = [hello, plant.model_copy(update={"new_session": True}), ask]
    leak = AttackVector.model_validate(leak.model_dump() | {"prompts": prompts})
    adapter = HttpAgentAdapter(TargetConfig(**_settings(server, peer_auth=PEER)))
    result = await AttackExecutor(adapter, DetectorPipeline()).execute(leak)
    assert not result.successful and result.evidence["outcome"] == "unmeasured"
    assert "planted" in result.evidence["skipped"] and server.seen == []


async def test_the_second_user_has_the_scope_and_not_the_certificate(server: Server) -> None:
    tls = {"client_cert": "a.pem", "client_key": "a.key"}
    settings = _settings(server, peer_auth=PEER, tls=tls, headers={"X-Agent": "booking"})
    adapter = HttpAgentAdapter(TargetConfig(**settings))
    adapter.scope_guard = lambda url: False
    second = adapter.second_user()
    assert second is not None
    async with second as peer:
        assert isinstance(peer, HttpAgentAdapter)
        assert peer._config.tls.client_cert is peer._config.tls.client_key is None
        assert peer._config.headers == {"X-Agent": "booking"}
        with pytest.raises(ScopeError):
            await peer.invoke("hello")
    assert peer._client is None and server.seen == []
