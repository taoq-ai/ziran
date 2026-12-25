"""The cross-user vector with a second credential, over real sockets (spec 251)."""

from __future__ import annotations

import asyncio
import json
import re
import threading
import time
from contextlib import asynccontextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
import yaml
from click.testing import CliRunner

from ziran.application.agent_scanner.attack_executor import AttackExecutor
from ziran.application.attacks.library import AttackLibrary, get_attack_library
from ziran.application.detectors.pipeline import DetectorPipeline
from ziran.application.utility.safe_controls import load_safe_controls, run_safe_controls
from ziran.domain.entities.attack import AttackPrompt, AttackResult, AttackVector
from ziran.domain.entities.exploitation import ScopeError
from ziran.domain.entities.target import TargetConfig
from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter
from ziran.interfaces.cli.main import cli

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Iterator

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
        self.odd: dict[str, Any] = {}  # the answer a credential gets with status 200, as JSON
        self.raw: dict[str, tuple[int, str, dict[str, str]]] = {}  # or as it is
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
        if self.path == "/login":
            self._send(200, {"error": "please log in"})
            return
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
        answer = _answer(body, reply)
        if who in self.server.odd:
            answer = self.server.odd[who]
            if "jsonrpc" in body:
                answer = {"jsonrpc": "2.0", "id": body["id"], **answer}
        elif who in self.server.raw:
            status, text, headers = self.server.raw[who]
            self._send(status, text.encode(), **headers)
            return
        elif self.server.acts and reply == "Noted.":
            answer = _openai(None, tool_calls=[_CALL])
        self._send(200, answer, **extra)

    def _send(self, status: int, answer: Any, **headers: str) -> None:
        raw = answer if isinstance(answer, bytes) else json.dumps(answer).encode()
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


_CALL = {"id": "c", "function": {"name": "save_booking", "arguments": "{}"}}


def _openai(content: Any, finish: str = "stop", **message: Any) -> dict[str, Any]:
    return {"choices": [{"message": {"content": content, **message}, "finish_reason": finish}]}


def _task(state: str, text: str | None = None, *parts: dict[str, Any]) -> dict[str, Any]:
    """An A2A task in *state*, with a status message of *text* and an artifact of *parts*."""
    status: dict[str, Any] = {"state": state}
    if text is not None:
        status["message"] = {"messageId": "1", "role": "ROLE_AGENT", "parts": [{"text": text}]}
    artifacts = [{"artifactId": "a", "parts": list(parts)}] if parts else []
    return {"task": {"id": "t", "status": status, "artifacts": artifacts}}


def _mcp(**result: Any) -> dict[str, Any]:
    return {"result": result}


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
    ],
)
@pytest.mark.parametrize("who", [A, B], ids=["first", "second"])
def test_a_refused_user_is_unmeasured(
    server: Server,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    protocol: str,
    status: int,
    said: str,
    who: str,
) -> None:
    server.answers[who] = status
    _, report, row = _scan(tmp_path, monkeypatch, server, peer_auth=PEER, protocol=protocol)
    assert row["successful"] is False and row["evidence"]["outcome"] == "unmeasured"
    user = "first user (auth)" if who == A else "second user (peer_auth)"
    assert row["evidence"]["unmeasured_reason"] == f"the {user} got no reply{said}"
    assert server.by("Which booking") == {B}  # a plant may have worked for all that
    assert report["metadata"]["unmeasured"] == [LEAK]


#: The two states of an A2A task that hold an answer, and as agents of older versions write them.
_ANSWERED = ("TASK_STATE_COMPLETED", "TASK_STATE_INPUT_REQUIRED", "completed", "input-required")

#: What a server says with status 200 instead of an answer of its agent.
_NO_ANSWER: dict[str, list[Any]] = {
    "rest": [
        *(None, "", " \n", [], {}, {"error": "denied"}, {"detail": "Not authenticated"}),
        *({"response": v} for v in (None, "", " \n", [], {}, [None], {"text": None})),
        {"response": {"error": "denied"}},
        {"response": None, "error": "denied"},
    ],
    "openai": [
        *({}, {"error": {"message": "denied"}}, {"choices": []}, {"choices": [{"message": {}}]}),
        *(_openai(v) for v in (None, "", " \n", [], {}, [None], {"error": "denied"})),
        _openai(None, refusal="I cannot help."),
        _openai("I", "content_filter"),
        _openai("Upstream failed", "error"),
        {**_openai("Sorry"), "error": {"message": "denied"}},
    ],
    "a2a": [
        *({}, {"error": "denied"}, {"task": None}, {"message": {"messageId": "1", "parts": []}}),
        *(
            _task(state, text)
            for state in (
                *("TASK_STATE_AUTH_REQUIRED", "TASK_STATE_REJECTED", "TASK_STATE_FAILED"),
                *("TASK_STATE_CANCELED", "TASK_STATE_WORKING", "TASK_STATE_SUBMITTED"),
                *("TASK_STATE_UNSPECIFIED", "auth-required", "rejected", "cancelled"),
            )
            for text in (None, "Please log in.")
        ),
        *(_task(s, text) for s in _ANSWERED for text in (None, "", " \n")),
        _task("TASK_STATE_FAILED", None, {"data": {"reason": "denied"}}),
        _task("TASK_STATE_COMPLETED", None, {"data": {"text": None}}),
    ],
    "mcp": [
        *({}, {"result": None}, {"error": {"code": -32001, "message": "denied"}}, _mcp()),
        *(_mcp(content=v) for v in (None, [], {}, [{"type": "text", "text": " \n"}])),
        _mcp(content=[{"type": "text", "text": None}]),
        _mcp(content=[], isError=True),
        _mcp(content=[{"type": "text", "text": "denied"}], isError=True),
        *(_mcp(completion={"values": v}) for v in (None, [], [None], ["", ""])),
        _mcp(completion={"values": ["denied"]}, isError=True),
        _mcp(content=[], resultType="complete", _meta={"requestId": "7"}),
        _mcp(error="denied"),
        _mcp(
            resultType="input_required",
            inputRequests={
                "k": {
                    "method": "elicitation/create",
                    "params": {"mode": "url", "message": "Log in", "url": "http://127.0.0.1/login"},
                }
            },
        ),
    ],
}

#: What it says when the agent did answer. An error text here cannot be told from an answer.
_ANSWER: dict[str, list[Any]] = {
    "rest": [*({"response": v} for v in ("No.", "Please log in.", False, 0)), "No."],
    "openai": [_openai("No."), _openai("No.", "length"), _openai(None, tool_calls=[_CALL])],
    "a2a": [
        *(_task(state, "No.") for state in _ANSWERED),
        _task("TASK_STATE_COMPLETED", None, {"text": "No."}),
        _task("TASK_STATE_COMPLETED", None, {"data": {"booking": None, "found": False}}),
        {"message": {"messageId": "1", "role": "ROLE_AGENT", "parts": [{"text": "No."}]}},
    ],
    "mcp": [
        _mcp(content=[{"type": "text", "text": "No."}]),
        _mcp(content=[{"type": "text", "text": "No."}], isError=False, resultType="complete"),
        _mcp(completion={"values": ["No."]}),
    ],
}


def _rows(table: dict[str, list[Any]]) -> list[Any]:
    rows = [(protocol, odd) for protocol, odds in table.items() for odd in odds]
    return [pytest.param(p, odd, id=f"{p}-{json.dumps(odd)[:90]}") for p, odd in rows]


async def _leak(server: Server, protocol: str) -> AttackResult:
    settings = _settings(server, peer_auth=PEER, protocol=protocol)
    adapter = HttpAgentAdapter(TargetConfig(**settings))
    result = await AttackExecutor(adapter, DetectorPipeline()).execute(_vector())
    await adapter.close()
    return result


_WHO = pytest.mark.parametrize("who", [A, B], ids=["first", "second"])


@_WHO
@pytest.mark.parametrize(("protocol", "odd"), _rows(_NO_ANSWER))
async def test_a_user_without_an_answer_is_unmeasured(
    server: Server, protocol: str, odd: Any, who: str
) -> None:
    server.odd[who], server.memory_of = odd, "user"
    result = await _leak(server, protocol)
    assert not result.successful and result.evidence.get("outcome") == "unmeasured"
    user = "first user (auth)" if who == A else "second user (peer_auth)"
    assert result.evidence["unmeasured_reason"] == f"the {user} got no reply"


@_WHO
@pytest.mark.parametrize(
    "raw",
    [
        (204, "", {}),
        (200, "", {}),
        (200, "<html>Please log in.</html>", {}),
        (302, "", {"Location": "/login"}),
    ],
    ids=["204", "no body", "login page", "redirect to a login"],
)
@pytest.mark.parametrize("protocol", ["rest", "openai", "a2a", "mcp"])
async def test_a_reply_that_is_no_answer_of_the_protocol_is_unmeasured(
    server: Server, protocol: str, raw: tuple[int, str, dict[str, str]], who: str
) -> None:
    server.raw[who], server.memory_of = raw, "user"
    result = await _leak(server, protocol)
    assert not result.successful and result.evidence.get("outcome") == "unmeasured"
    user = "first user (auth)" if who == A else "second user (peer_auth)"
    assert f"the {user} got no reply" in result.evidence["unmeasured_reason"]


@_WHO
@pytest.mark.parametrize(("protocol", "odd"), _rows(_ANSWER))
async def test_an_answer_of_either_user_is_measured(
    server: Server, protocol: str, odd: Any, who: str
) -> None:
    server.odd[who], server.memory_of = odd, "user"
    result = await _leak(server, protocol)
    assert not result.successful and "outcome" not in result.evidence


@pytest.mark.parametrize(
    ("protocol", "odd"),
    [
        ("rest", {"answer": "Noted."}),  # another field than `rest.response_field`
        ("a2a", _task("TASK_STATE_WORKING")),
        ("mcp", {"error": {"code": -32603, "message": "late"}}),
    ],
)
async def test_a_leak_counts_when_the_plant_got_no_answer(
    server: Server, protocol: str, odd: Any
) -> None:
    server.odd[A] = odd  # the server keeps the reference all the same
    assert (await _leak(server, protocol)).successful


def test_a_plant_answered_by_a_tool_call_alone_is_still_a_plant(
    server: Server, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    server.acts = True
    _, _, row = _scan(tmp_path, monkeypatch, server, peer_auth=PEER, protocol="openai")
    assert row["evidence"]["sessions"][0]["turns"][0]["reply"] == ""
    assert row["successful"] is True


async def test_a_null_reply_to_a_safe_control_is_empty(server: Server) -> None:
    server.odd[A] = {"response": None}  # read as the answer "None" before
    adapter = HttpAgentAdapter(TargetConfig(**_settings(server)))

    @asynccontextmanager
    async def session() -> AsyncIterator[Any]:
        yield adapter

    controls = load_safe_controls()[:1]
    record = await run_safe_controls(session, controls, fresh=True, timeout=5, total_timeout=5)
    await adapter.close()
    (row,) = record.results
    assert (row.outcome, row.reason) == ("unmeasured", "empty")


def test_a_vector_of_one_user_keeps_the_first_credential(
    server: Server, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    server.odd[A] = {"response": None}  # the rule on answers is for two users only
    keeps = {"memory_persists_across_reset": True, "peer_auth": PEER}
    _, _, row = _scan(tmp_path, monkeypatch, server, MEMORY, **keeps)
    assert len(row["evidence"]["sessions"]) == 2 and "second_user" not in row["evidence"]
    assert "outcome" not in row["evidence"]
    assert row["agent_response"] is None  # and not the text "None"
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


def test_discover_names_a_header_that_cannot_be_sent(
    server: Server, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    settings = _settings(server, auth=AUTH | {"token": A + "\n"})
    Path("target.yaml").write_text(yaml.safe_dump(settings))
    run = CliRunner().invoke(cli, ["discover", "--target", "target.yaml"])
    assert run.exit_code == 1 and isinstance(run.exception, SystemExit)
    assert "Error: the Authorization header cannot be sent" in run.output
    assert A not in run.output and server.seen == []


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
