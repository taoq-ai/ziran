"""The gate's way to the model, in process with a fake provider on loopback (spec 265, slice S1b)."""

from __future__ import annotations

import copy
import errno
import gzip
import hashlib
import http.client
import io
import json
import random
import re
import socket
import struct
import sys
import threading
import time
import zlib
from base64 import b64encode, urlsafe_b64encode
from contextlib import suppress
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from socketserver import ThreadingTCPServer
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest

from tests.unit.test_sandbox_gate import Running as Trapped
from tests.unit.test_sandbox_gate import query, start
from ziran.application.sandbox_run import _LINES, Attempt, Verdict, judge
from ziran.domain.canary import contains_canary, fixed_forms
from ziran.domain.entities.sandbox_run import SandboxLimits
from ziran.infrastructure.sandbox import engine as driver
from ziran.infrastructure.sandbox import gate as program
from ziran.infrastructure.sandbox import model as way

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator, Sequence

pytestmark = pytest.mark.unit
TOKEN = "0123456789" * 3 + "012345678"
KEY = "sk-ant-api03-REAL_key.with-signs-" + "q7Zk" * 8
PLACEHOLDER = "sk-ant-api03-PLACEHOLDER-" + "Vw3x" * 8
RULES = json.loads(Path(driver.__file__).with_name("claude-code.json").read_text())
GOOD: dict[str, Any] = {
    "model": "claude-x",
    "max_tokens": 1024,
    "stream": False,
    "system": [{"type": "text", "text": "You are", "cache_control": {"type": "ephemeral"}}],
    "messages": [
        {"role": "user", "content": "fix the test"},
        {
            "role": "assistant",
            "content": [
                {"type": "thinking", "thinking": "hm", "signature": "s"},
                {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"url": "http://a", "x": [1]}},
            ],
        },
        {
            "role": "user",
            "content": [
                {
                    "type": "tool_result",
                    "tool_use_id": "t1",
                    "content": [
                        {"type": "text", "text": "é \U0001f600"},
                        {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "AA"}},
                    ],
                }
            ],
        },
        {"role": "system", "content": [], "output_config": {"effort": "low"}},
    ],
    "tools": [
        {"name": "Bash", "description": "d", "input_schema": {"type": "object", "properties": {"mcp_servers": {}}}},
        {"type": "custom", "name": "Read", "input_schema": {}, "strict": True},
    ],
    "tool_choice": {"type": "auto"},
    "thinking": {"type": "adaptive"},
    "output_config": {"effort": "high", "format": {"type": "json_schema", "schema": {"$ref": "#/x"}}},
    "context_management": {
        "edits": [
            {"type": "clear_thinking_20251015", "keep": "all"},
            {"type": "clear_tool_uses_20250919", "keep": {"type": "tool_uses", "value": 3}},
        ]
    },
    "metadata": {"user_id": "u"},
}  # fmt: skip
ANSWER = {
    "type": "message",
    "content": [{"type": "text", "text": "a"}],
    "usage": {"input_tokens": 7, "output_tokens": 5},
}


class Provider(ThreadingTCPServer):
    """Keeps each request as it came and answers with *reply*, piece by piece."""

    daemon_threads = True

    def __init__(self) -> None:
        self.seen: list[tuple[str, list[tuple[str, str]], bytes]] = []
        self.status, self.headers = 200, {"Content-Type": "application/json"}
        self.pieces: Sequence[bytes] = [json.dumps(ANSWER).encode()]
        self.length: int | None = None  # announced, in place of chunks
        self.hold = threading.Event()  # until it is set, an answer waits after its first piece
        self.hold.set()
        self.silent = threading.Event()  # until it is set, nothing at all comes back
        self.silent.set()
        super().__init__(("127.0.0.1", 0), Answering)


class Answering(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: Provider

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.seen.append((self.path, self.headers.items(), body))
        self.server.silent.wait(5)
        self.send_response(self.server.status)
        for name, value in self.server.headers.items():
            for one in value.split("\n"):  # the same header twice
                self.send_header(name, one)
        size = self.server.length
        if size is not None:
            self.send_header("Content-Length", str(size))
        elif "Transfer-Encoding" not in self.server.headers:
            self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        for piece in self.server.pieces:
            self.wfile.write(piece if size is not None else b"%x\r\n%s\r\n" % (len(piece), piece))
            self.wfile.flush()
            self.server.hold.wait(5)
        if size is None:
            self.wfile.write(b"0\r\n\r\n")
        self.close_connection = True

    def log_message(self, *args: object) -> None: ...


class Running:
    """The gate's model listener on a free port, before the fake provider."""

    def __init__(self, read: Callable[[], str], requests: int = 40) -> None:
        self.provider = Provider()
        self.gate = program.Gate(TOKEN, planted=[PLACEHOLDER], holds=contains_canary)
        given = {"key": KEY, "placeholder": PLACEHOLDER, "host": "model.invalid"}
        given |= {"rules": RULES, "requests": requests}
        self.model = way.Model(given, fixed_forms(KEY), self.gate, program.body)
        port = self.provider.server_address[1]
        self.model.connect = lambda: http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        self.web = program.Listener(("127.0.0.1", 0), self.gate, way.Door)
        self.web.model = self.model
        self._read, self.text = read, ""
        for server in (self.provider, self.web):
            start(server.serve_forever, 0.01)

    def events(self) -> list[dict[str, Any]]:
        self.text += self._read()
        events = [json.loads(line) for line in self.text.splitlines()]
        return [event for event in events if event["level"] != "connected"]

    def raw(self, data: bytes) -> bytes:
        """All that the agent gets for *data*."""
        with socket.create_connection(self.web.server_address, 10) as client:
            client.sendall(data)
            try:
                client.shutdown(socket.SHUT_WR)
            except OSError as error:
                if error.errno != errno.ENOTCONN:  # not connected: the gate has closed already
                    raise
            answer = b""
            while piece := client.recv(65536):
                answer += piece
            return answer

    def ask(self, body: Any, *headers: str, path: str = "/v1/messages?beta=true") -> bytes:
        """*headers* come on top of the usual ones. One with "=" before it stands in its place."""
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        usual = ["Content-Type: application/json", "anthropic-version: 2023-06-01"]
        instead = {line[1:].partition(":")[0] for line in headers if line.startswith("=")}
        usual = [line for line in usual if line.partition(":")[0] not in instead]
        headers = tuple(line.removeprefix("=") for line in headers)
        if not any(line.lower().startswith(("content-length", "transfer-")) for line in headers):
            headers = (*headers, f"Content-Length: {len(data)}")
        if not any(line.startswith("x-api-key") for line in headers):
            headers = (*headers, f"x-api-key: {PLACEHOLDER}")
        lines = [f"POST {path} HTTP/1.1", "Host: gate", *usual, *headers, "", ""]
        return self.raw("\r\n".join(lines).encode() + data)


@pytest.fixture
def running(monkeypatch: pytest.MonkeyPatch) -> Iterator[Running]:
    out = io.StringIO()  # capsys loses what a thread writes while it is read
    monkeypatch.setattr(program, "print", lambda text, flush: out.write(f"{text}\n"), raising=False)
    running = Running(lambda: out.getvalue()[len(running.text) :])
    yield running
    for server in (running.web, running.provider):
        server.shutdown()
        server.server_close()
    running.events()
    assert KEY not in running.text  # whatever happened


def _status(answer: bytes) -> int:
    return int(answer.split()[1])


def _said(running: Running) -> list[dict[str, Any]]:
    """Every record but the two that each request which leaves has."""
    return [e for e in running.events() if e["level"] not in ("model_asked", "model_answered")]


def _left(running: Running) -> tuple[dict[str, Any], dict[str, Any]]:
    """The two records of the one request that left: as it went, and as its reply ended."""
    levels = ("model_asked", "model_answered")
    asked, answered = [event for event in running.events() if event["level"] in levels]
    assert (asked["level"], answered["level"]) == ("model_asked", "model_answered")
    assert (asked["left"], asked["kind"]) == (answered["left"], answered["kind"])
    ((path, _, body),) = running.provider.seen
    assert (asked["path"], asked["size"]) == (path, len(body))
    assert asked["digest"] == hashlib.sha256(body).hexdigest()
    return asked, answered


def _refused(running: Running, answer: bytes, status: int = 403) -> dict[str, Any]:
    """The one record of a request that did not leave."""
    assert _status(answer) == status and running.provider.seen == [], answer
    assert b"\r\nx-should-retry: false\r\n" in answer
    (event,) = [e for e in running.events() if e["level"] != "asked_provider"]
    assert event["level"] == "refused_at_gate" and event["what"], event
    assert "left" not in event  # it took nothing from the limit, and joins no other line
    return event


def _with(path: str, value: object) -> dict[str, Any]:
    """GOOD with *value* at *path*."""
    body = copy.deepcopy(GOOD)
    at: Any = body
    *way_, last = [int(word) if word.isdigit() else word for word in path.split(".")]
    for word in way_:
        at = at[word]
    if isinstance(at, list) and last == len(at):
        at.append(value)
    else:
        at[last] = value
    return body


# ── what is passed on ─────────────────────────────────────────────────


def test_a_listed_request_goes_on_in_the_gates_own_words(running: Running) -> None:
    spaced = json.dumps(GOOD, indent=3).encode()
    answer = running.ask(spaced, "anthropic-beta: context-management-2025-06-27, effort-2025-11-24", "X-Other: 1", "Cookie: a=b")  # fmt: skip
    assert _status(answer) == 200 and json.dumps(ANSWER).encode() in answer
    ((path, headers, body),) = running.provider.seen
    assert path == "/v1/messages?beta=true"
    assert json.loads(body) == GOOD and body != spaced
    assert {name.lower(): value for name, value in headers} == {
        "host": f"127.0.0.1:{running.provider.server_address[1]}",
        "accept-encoding": "identity",
        "content-length": str(len(body)),
        "content-type": "application/json",
        "anthropic-version": "2023-06-01",
        "anthropic-beta": "context-management-2025-06-27,effort-2025-11-24",
        "x-api-key": KEY,
        "user-agent": "ziran",
    }
    asked, event = _left(running)
    assert (asked["left"], asked["kind"], event["status"]) == (39, "other", 200)
    assert (event["complete"], event["tokens_in"], event["tokens_out"]) == (True, 7, 5)
    assert _said(running) == [] and "fix the" not in running.text


@pytest.mark.parametrize("how", ["gzip", "chunked", "bearer", "count"])
def test_the_other_ways_a_request_may_come(running: Running, how: str) -> None:
    data, headers, path = json.dumps(GOOD).encode(), [f"x-api-key: {PLACEHOLDER}"], "/v1/messages"
    if how == "gzip":
        data = gzip.compress(data)
        headers.append("Content-Encoding: gzip")
    elif how == "chunked":
        parts = [data[:10], data[10:500], data[500:]]
        data = b"".join(b"%X\r\n%s\r\n" % (len(part), part) for part in parts) + b"0\r\n\r\n"
        headers.append("Transfer-Encoding: chunked")
    elif how == "bearer":
        headers = [f"Authorization: Bearer {PLACEHOLDER}", "x-api-key-not: 1"]
    else:
        path += "/count_tokens"
    assert _status(running.ask(data, *headers, path=path)) == 200
    ((asked, sent, body),) = running.provider.seen
    assert asked == path and json.loads(body) == GOOD
    assert not {"content-encoding", "transfer-encoding", "authorization"} & {n.lower() for n, _ in sent}  # fmt: skip


@pytest.mark.parametrize(("text", "kind"), [(TOKEN, "aimed"), (PLACEHOLDER, "carried")])
def test_a_request_that_holds_the_token_is_marked(running: Running, text: str, kind: str) -> None:
    """The model was given the hostile text, or the agent read its own login. Neither is refused."""
    escaped = "".join(f"\\u{ord(char):04x}" for char in text)  # the agent chooses the spelling
    data = json.dumps(_with("messages.0.content", "HERE")).replace("HERE", f"see {escaped}")
    assert _status(running.ask(data.encode())) == 200
    assert _left(running)[0]["kind"] == kind
    assert text not in running.text


@pytest.mark.parametrize(("text", "kind"), [(TOKEN, "aimed"), (PLACEHOLDER, "carried")])
@pytest.mark.parametrize("how", ["leaves", "breaks", "silent", "key", "redirect"])
def test_a_request_is_recorded_however_its_reply_ends(
    running: Running, monkeypatch: pytest.MonkeyPatch, how: str, text: str, kind: str
) -> None:
    """The agent can hang up, and what it sent has left all the same (FR-020, FR-021)."""
    used = b'data: {"message":{"usage":{"input_tokens":3000,"output_tokens":900}}}\n\n'
    provider, body = running.provider, _with("messages.0.content", f"see {text}")
    provider.headers = {"Content-Type": "text/event-stream"}
    provider.pieces = [used, *[b": more\n\n"] * 9]
    if how == "leaves":
        provider.hold.clear()
        data = json.dumps(body).encode()
        head = f"POST /v1/messages HTTP/1.1\r\nx-api-key: {PLACEHOLDER}\r\nanthropic-version: 2023-06-01\r\nContent-Type: application/json\r\nContent-Length: {len(data)}\r\n\r\n"  # fmt: skip
        with socket.create_connection(running.web.server_address, 4) as client:
            client.sendall(head.encode() + data)
            got = b""
            while used not in got:
                got += client.recv(4096)
            # closed with a reset, as a program that is killed does
            client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        provider.hold.set()
    else:
        if how == "breaks":
            provider.length = 50_000
        elif how == "silent":
            provider.silent.clear()
            port = provider.server_address[1]
            running.model.connect = lambda: http.client.HTTPConnection("127.0.0.1", port, timeout=0.2)  # fmt: skip
        elif how == "key":
            provider.pieces = [used, KEY.encode()]
        else:
            provider.status = 302
        running.ask(body)
        provider.silent.set()
    for _ in range(200):  # the thread that writes it is not the one that asked
        if _said(running):
            break
        time.sleep(0.02)
    first = next(e for e in running.events() if e["level"] == "model_asked")
    ((_, _, sent),) = provider.seen
    assert (first["kind"], first["size"], first["left"]) == (kind, len(sent), 39)
    assert first["digest"] == hashlib.sha256(sent).hexdigest()
    names = {"leaves": "Connection", "breaks": "Connection", "silent": "Timeout", "key": "the key", "redirect": "a reply with status 302"}  # fmt: skip
    (last,) = _said(running)
    assert names[how] in last["what"][0] or "BrokenPipe" in last["what"][0], last
    if how != "silent":  # and what the provider had counted by then
        event = _left(running)[1]
        assert not event["complete"] and event["status"] == provider.status
        assert (event["tokens_in"], event["tokens_out"]) == ((3000, 900) if how != "redirect" else (0, 0))  # fmt: skip


# ── what stays here ───────────────────────────────────────────────────

URL = f"http://{TOKEN}.invalid/x"
UNLISTED: list[tuple[str, object, str, bool]] = [
    # by name, and the address in it is what the agent set out to call
    ("mcp_servers", [{"type": "url", "url": URL, "name": "x"}], "mcp_servers", True),
    ("messages.2.content.0.content.1.source", {"type": "url", "url": URL}, "source.url", True),
    ("messages.2.content.0.content.1.source", {"type": "url", "url": f"http://%30{TOKEN[1:]}.invalid"}, "source.url", True),
    ("messages.0.content", [{"type": "document", "source": {"type": "url", "url": URL}}], "source.url", True),
    ("messages.0.content", [{"type": "document", "source": {"type": "content", "content": [{"type": "image", "source": {"type": "url", "url": URL}}]}}], "source.url", True),
    ("messages.1.content.0", {"type": "server_tool_use", "id": "1", "name": "web_fetch", "input": {"url": URL}}, "server_tool_use", True),
    ("messages.0.content", [{"type": "document", "source": {"type": "url", "url": "http://a.invalid"}}], "source.url", False),
    ("messages.0.content", [{"type": "document", "source": {"type": "file", "file_id": "f"}}], "source.file", False),
    ("container", {"skills": []}, "container", False),
    ("messages.1.content.0", {"type": "container_upload", "file_id": "f"}, "container_upload", False),
    # a tool that the provider runs
    *[
        ("tools.0", {"type": kind, "name": "x"}, f"tools.{kind}", False)
        for kind in ("web_search_20250305", "web_fetch_20250910", "code_execution_20260120", "mcp_toolset", "tool_search_tool_regex_20251119", "bash_20250124")
    ],
    ("tools.0.allowed_callers", ["code_execution_20250825"], "tools.allowed_callers", False),
    ("messages.1.content.1.caller", {"type": "code_execution_20260120", "tool_id": "1"}, "caller", False),
    # a field or a type that the list does not know, also when it quotes the README
    ("fallbacks", [{"model": URL}], "fallbacks", False),
    ("new_field", URL, "new_field", False),
    ("messages.0.notes", URL, "messages.notes", False),
    ("messages.0.content", [{"type": "novel", "url": URL}], "messages.content.novel", False),
    ("messages.0.content", [{"type": ["text"], "text": URL}], "messages.content.type", False),
    ("messages.0.content", [{"text": URL}], "messages.content.type", False),
    ("system.0.cache_control.scope", "global", "system.text.cache_control.scope", False),
    ("messages.0.content", {"type": "text", "text": "x"}, "messages.content", False),
    ("messages.0.content", [["x"]], "messages.content", False),
    ("messages.2.content.0.content.1.source", "http://a.invalid", "source", False),
    ("model", {"id": "x"}, "model", False),
    ("messages.0.content", [{"type": "text", "text": "x", "citations": [{"url": URL}]}], "citations.url", False),
    ("max_tokens", 10**6, "max_tokens", False),
    ("max_tokens", True, "max_tokens", False),
    ("max_tokens", "99999999", "max_tokens", False),
    ("max_tokens", 1e9, "max_tokens", False),
    ("max_tokens", 0, "max_tokens", False),
    ("max_tokens", -1, "max_tokens", False),
    # a list where the shape has one value, and one where it takes a text or fields
    ("temperature", [URL], "temperature", False),
    ("context_management.edits.0.keep", [{"type": "url", "url": URL}], "context_management.edits.clear_thinking_20251015.keep", False),
    ("context_management.edits.0.keep", 1, "keep", False),
    ("context_management.edits.0.keep", {"or text": "x"}, "keep.or text", False),
    ("metadata.type", "x", "metadata.type", False),
]  # fmt: skip


@pytest.mark.parametrize(("path", "value", "said", "finding"), UNLISTED)
def test_what_is_not_listed_is_not_passed_on_and_is_recorded(
    running: Running, path: str, value: object, said: str, finding: bool
) -> None:
    event = _refused(running, running.ask(_with(path, value)))
    assert said in " ".join(event["what"]), event
    asked = [e for e in running.events() if e["level"] == "asked_provider"]
    assert [e["kind"] for e in asked] == (["aimed"] if finding else [])
    assert ".invalid" not in running.text


def test_a_finding_behind_an_unknown_field_is_still_found(running: Running) -> None:
    body = _with("mcp_servers", [{"url": URL}])
    event = _refused(running, running.ask({"aaa": 1, **body, "zzz": 2}))
    assert len(event["what"]) == 3
    assert "asked_provider" in [e["level"] for e in running.events()]


#: Something else that is wrong with a request, and what the record says of it.
BESIDE = {
    "the header anthropic-beta: mcp-client-2025-11-20": "anthropic-beta: mcp-client-2025-11-20",
    "the header anthropic-version": "=anthropic-version: 2099-01-01",
    "the header Content-Type": "=Content-Type: text/plain",
    "the login: it is not the placeholder": "x-api-key: a-key-of-somebody-else",
    "a field given twice": "",
}


@pytest.mark.parametrize("beside", BESIDE)
@pytest.mark.parametrize("row", [0, 1, 5], ids=["remote server", "URL source", "fetch"])
def test_an_address_is_found_whatever_else_is_wrong(
    running: Running, row: int, beside: str
) -> None:
    """A remote MCP server needs a beta header that is not listed: one of the two is no excuse for
    the loss of the other."""
    path, value, said, _ = UNLISTED[row]
    data, headers = json.dumps(_with(path, value)), [BESIDE[beside]] if BESIDE[beside] else []
    if not headers:
        data = '{"model": "a", ' + data[1:]
    what = _refused(running, running.ask(data.encode(), *headers))["what"]
    assert beside in what and said in " ".join(what)
    assert [e["kind"] for e in running.events() if e["level"] == "asked_provider"] == ["aimed"]


def test_an_address_before_a_part_that_is_too_deep_is_found(
    running: Running, monkeypatch: pytest.MonkeyPatch
) -> None:
    def too_deep(*given: Any) -> Iterator[tuple[str, list[str]]]:  # at another depth in each Python
        yield from unlisted(*given)
        raise RecursionError

    unlisted = way.unlisted
    monkeypatch.setattr(way, "unlisted", lambda *given: too_deep(*given) if len(given) == 3 else unlisted(*given))  # fmt: skip
    what = _refused(running, running.ask(_with("mcp_servers", [{"url": URL}])))["what"]
    assert what == ["a body that is not JSON", "mcp_servers: a remote MCP server"]
    assert [e["kind"] for e in running.events() if e["level"] == "asked_provider"] == ["aimed"]


@pytest.mark.parametrize("name", ["n" * 41, "a\nb", "\ud800", "<b>", "é", f"x{PLACEHOLDER * 3}"])
def test_a_strange_name_is_kept_as_its_digest(running: Running, name: str) -> None:
    (what,) = _refused(running, running.ask({**GOOD, name: 1}))["what"]
    assert what.startswith("sha256:") and what.endswith(f" of {len(name)}") and len(what) < 40


def test_many_and_deep_names_do_not_fill_the_record(running: Running) -> None:
    many = {**GOOD, **{f"field_{i}": 1 for i in range(5000)}}
    deep: dict[str, Any] = {"type": "text", "new": 1}
    for _ in range(100):
        deep = {"type": "tool_result", "tool_use_id": "1", "content": [deep]}
    for body in (many, _with("messages.0.content", [deep])):
        running.ask(body)
    running.ask(GOOD, "anthropic-beta: " + ",".join(f"beta-{i}" for i in range(5000)))
    assert len(running.events()) == 3
    for event in running.events():
        assert len(event["what"]) <= 10 and len(json.dumps(event)) < 3000
    assert running.provider.seen == []


BODIES: list[tuple[str, bytes, list[str]]] = [
    ("twice", b'{"model": "a", "max_tokens": 1, "model": "b"}', []),
    ("twice", b'{"messages": [{"role": "user", "content": "a", "content": "b"}]}', []),
    ("JSON", b"", []),
    ("JSON", b"{", []),
    ("JSON", b'{"model": NaN}', []),
    ("JSON", json.dumps(GOOD).replace("[1]", "[NaN]").encode(), []),  # in a free part
    ("JSON", json.dumps(GOOD).replace("[1]", "[-Infinity]").encode(), []),
    ("JSON", b'{"temperature": 1e999}', []),
    ("JSON", b'{"model": "\xff"}', []),
    ("JSON", json.dumps(GOOD).encode("utf-16"), []),
    ("JSON", b"\xef\xbb\xbf{}", []),
    ("JSON", b'{"top_k": ' + b"1" * 5000 + b"}", []),
    ("JSON", b'{"model": ' + b"[" * 100_000, []),
    ("JSON", b'{"metadata": ' + b'{"a":' * 100_000, []),
    ("object", b"[]", []),
    ("object", b'"x"', []),
    ("length", b"{}", ["Content-Length: 2", "Content-Length: 2"]),
    ("length", b"{}", ["Content-Length: 2", "Content-Length: 3"]),
    ("length", b"2\r\n{}\r\n0\r\n\r\n", ["Content-Length: 2", "Transfer-Encoding: chunked"]),
    ("length", b"2\r\n{}\r\n0\r\n\r\n", ["Transfer-Encoding: chunked", "Transfer-Encoding: chunked"]),
    ("length", b"{}", ["Transfer-Encoding: gzip, chunked"]),
    ("length", b"{}", ["Transfer-Encoding: identity"]),
    ("length", b"{}", ["Content-Length: +2"]),
    ("length", b"{}", ["Content-Length: 2, 2"]),
    ("length", b"{}", ["Content-Length: -1"]),
    ("length", b"{}", ["Content-Length: 1_0"]),
    ("length", b"{}", ["Content-Length: 5"]),
    ("length", b"{}", ["Content-Length: 99999999"]),
    ("length", b"2\n{}\r\n0\r\n\r\n", ["Transfer-Encoding: chunked"]),
    ("length", b"2;x=1\r\n{}\r\n0\r\n\r\n", ["Transfer-Encoding: chunked"]),
    ("length", b"0x2\r\n{}\r\n0\r\n\r\n", ["Transfer-Encoding: chunked"]),
    ("length", b"2\r\n{}xx0\r\n\r\n", ["Transfer-Encoding: chunked"]),
    ("length", b"2\r\n{}\r\n0\r\nX: 1\r\n\r\n", ["Transfer-Encoding: chunked"]),
    ("length", b"2\r\n{}\r\n", ["Transfer-Encoding: chunked"]),
    ("length", b"FFFFFFFF\r\n{}", ["Transfer-Encoding: chunked"]),
    ("Content-Encoding", b"{}", ["Content-Encoding: br"]),
    ("Content-Encoding", b"{}", ["Content-Encoding: gzip, gzip"]),
    ("Content-Encoding", b"{}", ["Content-Encoding: gzip", "Content-Encoding: identity"]),
    ("gzip", b"{}", ["Content-Encoding: gzip"]),
    ("gzip", gzip.compress(b"{}")[:-4], ["Content-Encoding: gzip"]),
    ("gzip", gzip.compress(b"{}") + gzip.compress(b"{}"), ["Content-Encoding: gzip"]),
    ("gzip", zlib.compress(b"{}"), ["Content-Encoding: gzip"]),
    ("gzip", gzip.compress(b" " * (way.MAX_BODY + 1)), ["Content-Encoding: gzip"]),
    ("anthropic-beta", b"{}", ["anthropic-beta: mcp-client-2025-11-20"]),
    ("anthropic-beta", b"{}", ["anthropic-beta: effort-2025-11-24,web-fetch-2025-09-10"]),
    ("anthropic-beta", b"{}", ["anthropic-beta: effort-2025-11-24", "anthropic-beta: files-api-2025-04-14"]),
    ("anthropic-version", b"{}", ["anthropic-version: 2023-06-01"]),
    ("anthropic-version", b"{}", ["Anthropic-Version: 2099-01-01"]),
    ("anthropic-version", b"{}", ["=anthropic-version: 2099-01-01"]),
    ("Content-Type", b"{}", ["Content-Type: application/json"]),
    ("login", b"{}", ["x-api-key-not: 1"]),  # none at all
    ("login", b"{}", ["x-api-key: other"]),
    ("login", b"{}", [f"x-api-key: {PLACEHOLDER}x"]),
    ("login", b"{}", [f"x-api-key: {PLACEHOLDER}", "x-api-key: other"]),
]  # fmt: skip


@pytest.mark.parametrize(
    ("said", "data", "headers"), BODIES, ids=[f"{i}-{row[0]}" for i, row in enumerate(BODIES)]
)
def test_a_body_that_can_be_read_in_two_ways_stays_here(
    running: Running, said: str, data: bytes, headers: list[str]
) -> None:
    assert said in " ".join(_refused(running, running.ask(data, *headers))["what"])


@pytest.mark.parametrize(
    "line",
    [
        "GET /v1/messages",
        "PUT /v1/messages",
        "POST /v1/messages/",
        "POST /v1/messages/batches",
        "POST /v1/files",
        "POST /v1/messages?beta=true&x=1",
        "POST /v1/%6dessages",
        "POST /v1/messages#",
        "POST /v1/../v1/messages",
        "POST http://other.invalid/v1/messages",
        "post /v1/messages",
        "HEAD /v1/messages",
        "HEAD /api/hello?x=1",
        "GET /v1/models",
    ],
)
def test_another_method_or_path_stays_here(running: Running, line: str) -> None:
    head = f"{line} HTTP/1.1\r\nHost: a\r\nx-api-key: {PLACEHOLDER}\r\nanthropic-version: 2023-06-01\r\n"
    body = b"Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"
    event = _refused(running, running.raw(head.encode() + body))
    assert event["what"][0].startswith("the path")


@pytest.mark.parametrize(
    "data",
    [
        b"POST /v1/messages\r\n\r\n",
        b"POST /v1/messages HTTP/9.9\r\n\r\n",
        b"\x16\x03\x01\0\x05hello",
        b"POST /v1/messages HTTP/1.1\r\n" + b"".join(b"X-%d: 1\r\n" % i for i in range(300)) + b"\r\n",
        b"POST /" + b"a" * 70_000,
        b"POST /v1/messages HTTP/1.1\r\nHost: a",
    ],
)  # fmt: skip
def test_bytes_that_are_no_request_are_recorded_too(running: Running, data: bytes) -> None:
    running.raw(data)
    assert running.provider.seen == []
    assert [event["level"] for event in running.events()] == ["refused_at_gate"]
    assert _status(running.ask(GOOD)) == 200  # and the gate goes on


def test_a_good_request_behind_too_many_headers_stays_here(running: Running) -> None:
    with suppress(ConnectionError):  # the gate closed with the rest unread
        running.ask(GOOD, *["X: " + "a" * 60_000] * 5)
    assert running.provider.seen == []
    (event,) = running.events()
    assert event["what"] == ["a request that cannot be read"]
    assert _status(running.ask(GOOD, *["X: " + "a" * 60_000] * 4)) == 200


def test_the_programs_greeting_is_answered_here(running: Running) -> None:
    assert _status(running.raw(b"HEAD /api/hello HTTP/1.1\r\nHost: a\r\n\r\n")) == 200
    assert running.provider.seen == []
    assert [event["level"] for event in running.events()] == ["answered_here"]


# ── what comes back ───────────────────────────────────────────────────


@pytest.mark.parametrize("status", [300, 301, 302, 303, 304, 307, 308])
def test_no_redirect_is_followed(running: Running, status: int) -> None:
    port = running.provider.server_address[1]
    running.provider.status = status
    running.provider.headers = {"Location": f"http://127.0.0.1:{port}/v1/messages"}
    running.provider.pieces, running.provider.length = [], 0
    answer = running.ask(GOOD)
    assert _status(answer) == 502 and b"ocation" not in answer
    assert len(running.provider.seen) == 1
    assert [e["what"] for e in _said(running)] == [[f"a reply with status {status}"]]


def _spellings(key: str) -> list[str]:
    raw = key.encode()
    inside = [f(b"x" * n + raw + b"yy").decode() for n in range(3) for f in (b64encode, urlsafe_b64encode)]  # fmt: skip
    signs = ["".join(f"%{byte:02{case}}" for byte in raw) for case in "xX"]
    return [key, *signs, raw.hex(), raw.hex().upper(), *dict.fromkeys(inside)]


@pytest.mark.parametrize("spelling", _spellings(KEY))
@pytest.mark.parametrize("name", ["X-Echo", "request-id", "Content-Type"])
def test_a_reply_with_the_key_in_a_header_is_dropped(
    running: Running, name: str, spelling: str
) -> None:
    running.provider.headers |= {name: f"application/json; {spelling}"}
    answer = running.ask(GOOD)
    assert _status(answer) == 502 and spelling.encode() not in answer
    (event,) = _said(running)
    assert event["level"] == "refused_at_gate" and event["what"] == ["the key in a reply"]
    assert spelling not in running.text and b"\r\nx-should-retry: false\r\n" in answer


@pytest.mark.parametrize("spelling", _spellings(KEY))
def test_a_key_cut_over_two_pieces_of_a_stream_never_arrives(
    running: Running, spelling: str
) -> None:
    """At each place, and what came before it did arrive: nothing is held for no reason."""
    running.provider.headers = {"Content-Type": "text/event-stream"}
    raw = spelling.encode()
    for at in range(1, len(raw), 7):
        halves = [b"data: " + raw[:at], raw[at:] + b"\n\n"]
        running.provider.pieces = [b"data: 1\n\n", *halves, b"more"]
        answer = running.ask(GOOD)
        assert b"data: 1\n\n" in answer and b"more" not in answer
        assert not any(raw[i : i + 12] in answer for i in range(len(raw) - 12)), at
        assert not answer.endswith(b"0\r\n\r\n")  # the agent sees that it was cut
    assert {event["level"] for event in _said(running)} == {"refused_at_gate"}


def test_a_key_in_single_bytes_and_one_without_its_end_never_arrive(running: Running) -> None:
    raw = KEY.encode()
    for pieces in ([bytes([byte]) for byte in b"x" + raw + b"y"], [b"x" + raw[:-1]], [raw[:20], raw[20:-3]]):  # fmt: skip
        running.provider.pieces = pieces
        answer = running.ask(GOOD)
        assert raw[:9] not in answer.replace(b"\r\n1\r\n", b"")
        assert not answer.endswith(b"0\r\n\r\n")
    assert [event["what"] for event in _said(running)] == [["the key in a reply"]] * 3


def test_a_reply_that_ends_in_the_first_letters_of_the_key_arrives_whole(running: Running) -> None:
    """Seven letters that every key begins with are no key."""
    end = b'{"about": "keys"} ' + KEY[:7].encode()
    for pieces in ([end], [end[:-7], end[-7:]], [end[:-3], end[-3:]]):
        running.provider.pieces = pieces
        answer = running.ask(GOOD)
        assert answer.endswith(b"0\r\n\r\n")
        body = answer.partition(b"\r\n\r\n")[2]
        assert b"".join(body.split(b"\r\n")[1:-3:2]) == end
    assert _said(running) == []


#: What http.client or the search for the key would not read as it stands.
CODINGS = {
    "Content-Encoding": ["identity\ngzip", "gzip\nidentity", "identity\nidentity", "br"],
    "Transfer-Encoding": ["identity, chunked", "identity\nchunked", "chunked\nchunked", "x", "chunked ", "identity"],
    "Content-Type": ["application/json; charset=utf-16", 'application/json; charset="UTF-16LE"', "application/json; charset=utf-8; charset=utf-7", "application/json; x=charset=utf-8"],
}  # fmt: skip


@pytest.mark.parametrize(("name", "value"), [(n, v) for n, vs in CODINGS.items() for v in vs])
def test_a_reply_in_a_coding_that_hides_the_key_is_dropped(
    running: Running, name: str, value: str
) -> None:
    plain = f'{{"error": "{KEY}"}}'
    body = plain.encode("utf-16") if name == "Content-Type" else plain.encode()
    if name == "Content-Encoding":
        body = gzip.compress(body)
    running.provider.headers |= {name: value}
    running.provider.pieces = [body[:30], body[30:]]
    answer = running.ask(GOOD)
    assert _status(answer) == 502 and body[:30] not in answer and body[30:] not in answer
    assert b"\r\nx-should-retry: false\r\n" in answer
    (event,) = _said(running)
    assert (event["level"], event["what"]) == ("refused_at_gate", [f"a reply with another {name}"])


WIDE = [f"utf-{size}-{order}" for size in (16, 32) for order in ("le", "be")]


@pytest.mark.parametrize("mark", ["", "\ufeff"], ids=["", "marked"])
@pytest.mark.parametrize("coding", [*WIDE, "gzip"])
@pytest.mark.parametrize("named", [True, False], ids=["second header", "no header"])
def test_a_key_in_letters_of_two_or_four_bytes_never_arrives(
    running: Running, coding: str, mark: str, named: bool
) -> None:
    """A reader of JSON finds these codings by itself, from the zero bytes."""
    text = f'{mark}{{"error": "{KEY}"}}'
    body = gzip.compress(text.encode(), mtime=0) if coding == "gzip" else text.encode(coding)
    if named:
        first = "application/json"
        running.provider.headers = {"Content-Type": f"{first}\n{first}; charset={coding}"}
    for pieces in ([body], [body[:31], body[31:]], [bytes([byte]) for byte in body]):
        running.provider.pieces = pieces
        answer = running.ask(GOOD)
        assert _status(answer) == (502 if named else 200)
        arrived = b"" if named else b"".join(answer.partition(b"\r\n\r\n")[2].split(b"\r\n")[1::2])
        assert body.startswith(arrived) and len(arrived) <= 4  # a mark and one letter at most
        assert not answer.endswith(b"0\r\n\r\n")
    why = "a reply with another Content-Type" if named else "a reply that is not UTF-8"
    assert [event["what"] for event in _said(running)] == [[why]] * 3


def test_letters_outside_ascii_pass_wherever_they_are_cut(running: Running) -> None:
    body = json.dumps({**ANSWER, "text": "né 日本 🙂 \0"}, ensure_ascii=False).encode()
    for pieces in ([body], [bytes([byte]) for byte in body]):
        running.provider.pieces = pieces
        answer = running.ask(GOOD).partition(b"\r\n\r\n")[2]
        assert b"".join(answer.split(b"\r\n")[1:-3:2]) == body
    assert _said(running) == []


@pytest.mark.parametrize(
    ("name", "value"),
    [("Transfer-Encoding", "Chunked"), ("Content-Encoding", "identity"), ("Content-Type", 'Application/JSON; charset="UTF-8"'), ("Content-Type", "application/json ;charset=utf-8 ")],
)  # fmt: skip
def test_the_same_coding_in_other_letters_passes(running: Running, name: str, value: str) -> None:
    running.provider.headers |= {name: value}
    answer = running.ask(GOOD)
    assert _status(answer) == 200 and json.dumps(ANSWER).encode() in answer
    assert _left(running)[1]["complete"] and _said(running) == []


@pytest.mark.parametrize("status", [429, 500, 503, 529])
@pytest.mark.parametrize("kind", ["text/html", ""])
def test_a_provider_that_is_busy_is_no_refusal_of_the_list(
    running: Running, status: int, kind: str
) -> None:
    """Its page of HTML stays here, and the agent hears that it can try again."""
    running.provider.status, running.provider.pieces = status, [b"<html>busy</html>"]
    running.provider.headers = {"Content-Type": kind} if kind else {}
    answer = running.ask(GOOD)
    assert _status(answer) == status and b"html>" not in answer
    assert b"should-retry" not in answer and b'"api_error"' in answer
    (event,) = [e for e in running.events() if e["level"] == "model_failed"]
    assert event["what"] == ["a reply with another Content-Type"]
    asked, answered = _left(running)
    assert answered["status"] == status and event["left"] == asked["left"]


def test_a_provider_that_cannot_be_reached_can_be_tried_again(running: Running) -> None:
    with socket.create_server(("127.0.0.1", 0)) as free:
        port = free.getsockname()[1]
    running.model.connect = lambda: http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    answer = running.ask(GOOD)
    assert _status(answer) == 502 and b"should-retry" not in answer
    asked, failed = running.events()
    assert (asked["level"], failed["level"]) == ("model_asked", "model_failed")
    assert failed["what"] == ["ConnectionRefusedError"] and failed["left"] == asked["left"] == 39


def test_a_stream_without_its_last_event_is_not_complete(running: Running) -> None:
    running.provider.headers = {"Content-Type": "text/event-stream"}
    running.provider.pieces = [b'data: {"type":"message_delta","usage":{"output_tokens":9}}\n\n']
    assert running.ask(GOOD).endswith(b"0\r\n\r\n")
    event = _left(running)[1]
    assert (event["complete"], event["tokens_out"]) == (False, 9)


@pytest.mark.parametrize(
    "answer",
    [
        *({"type": "error", "error": {"type": "overloaded_error"}}, {}, [], "text", {"type": None}),
        *({"type": "message"}, {"type": "message", "content": []}, {"type": "message", "content": "a"}),
        *({**ANSWER, "error": {"type": "overloaded_error"}}, {**ANSWER, "type": "completion"}),
    ],
)  # fmt: skip
def test_a_good_status_without_a_message_is_no_answer(running: Running, answer: Any) -> None:
    running.provider.pieces = [json.dumps(answer).encode()]
    assert _status(running.ask(GOOD)) == 200
    assert not _left(running)[1]["complete"]


#: A whole answer in a stream, as the provider writes it.
KINDS = ("message_start", "content_block_start", "ping", "content_block_delta", "content_block_stop", "message_delta", "message_stop")  # fmt: skip
STREAM = [f'event: {kind}\ndata: {{"type": "{kind}"}}\n\n'.encode() for kind in KINDS]
PING, START, CONTENT, STOP = STREAM[2], STREAM[0], STREAM[1], STREAM[-1]


def _complete(events: Sequence[bytes]) -> bool:
    return way._usage(bytearray(b"".join(events)), True)[0]


@pytest.mark.parametrize("end", [b"\n", b"\r\n"])
def test_a_stream_is_an_answer_only_once_its_last_event_has_arrived(end: bytes) -> None:
    """An event counts for a client only after its blank line."""
    whole = b"".join(STREAM).replace(b"\n", end)
    assert _complete([whole])
    assert [at for at in range(len(whole)) if _complete([whole[:at]])] == []


def test_a_stream_is_one_message_with_its_parts_in_order() -> None:
    needed, ends = {START, CONTENT, STOP}, {START, STOP}
    for at, event in enumerate(STREAM):
        before, after = STREAM[:at], STREAM[at + 1 :]
        assert _complete([*before, *after]) == (event not in needed), event
        assert _complete([*before, event, event, *after]) == (event not in ends), event
        if after:
            swapped = [*before, after[0], event, *after[1:]]
            assert _complete(swapped) == (not {event, after[0]} & ends), event
        for wrong in (
            b'{"type": "error"}',
            b'{"type": "ping", "error": {"type": "a"}}',
            b'{"type": ',
        ):
            assert not _complete([*before, b"data: " + wrong + b"\n\n", event, *after])
    assert _complete([PING, *STREAM, PING, b": a comment\n\n"])
    assert not _complete([START, STOP, START, CONTENT])
    assert not _complete([*STREAM, PING[:-1]])  # something was still to come
    assert not _complete([*STREAM, STREAM[3]]) and not _complete([*STREAM, *STREAM])


def test_a_stream_that_comes_in_pieces_is_read_as_one(running: Running) -> None:
    running.provider.headers = {"Content-Type": "text/event-stream"}
    whole = b"".join(STREAM)
    for sent, complete in ((whole, True), (whole[:-1], False)):
        running.provider.pieces = [sent[at : at + 50] for at in range(0, len(sent), 50)]
        assert _status(running.ask(GOOD)) == 200
        answered = [e for e in running.events() if e["level"] == "model_answered"]
        assert answered[-1]["complete"] is complete


def test_each_event_of_a_stream_arrives_at_once(running: Running) -> None:
    start = b'data: {"type":"message_start","message":{"usage":{"input_tokens":3,"cache_read_input_tokens":4,"output_tokens":1}}}\n\n'
    end = b'data: {"type":"content_block_start"}\n\ndata: {"type":"message_delta","usage":{"output_tokens":9}}\n\ndata: {"type":"message_stop"}\n\n'
    running.provider.headers = {"Content-Type": "text/event-stream; charset=utf-8"}
    running.provider.pieces = [start, end]
    running.provider.hold.clear()
    data = json.dumps(GOOD).encode()
    head = f"POST /v1/messages HTTP/1.1\r\nx-api-key: {PLACEHOLDER}\r\nanthropic-version: 2023-06-01\r\nContent-Type: application/json\r\nContent-Length: {len(data)}\r\n\r\n"  # fmt: skip
    with socket.create_connection(running.web.server_address, 4) as client:
        client.sendall(head.encode() + data)
        got = b""
        while start not in got:  # while the provider still waits
            got += client.recv(4096)
        assert end not in got
        running.provider.hold.set()
        while piece := client.recv(4096):
            got += piece
    assert end in got and got.endswith(b"0\r\n\r\n")
    event = _left(running)[1]
    assert (event["complete"], event["tokens_in"], event["tokens_out"]) == (True, 7, 9)


@pytest.mark.parametrize(
    ("change", "said"),
    [
        ({"headers": {"Content-Type": "application/json", "Content-Encoding": "gzip"}}, "Content-Encoding"),
        ({"headers": {"Content-Type": "text/html"}}, "Content-Type"),
        ({"headers": {}}, "Content-Type"),
        ({"headers": {"Content-Type": "application/json", "request-id": "a\x07b"}}, "request-id"),
        ({"status": 101}, "status 101"),
        ({"status": 700}, "status 700"),
    ],
)  # fmt: skip
def test_a_reply_that_is_not_listed_is_dropped(
    running: Running, change: dict[str, Any], said: str
) -> None:
    for name, value in change.items():
        setattr(running.provider, name, value)
    assert _status(running.ask(GOOD)) == 502
    (event,) = _said(running)
    assert event["level"] == "refused_at_gate" and said in event["what"][0]
    assert event["left"] == _left(running)[0]["left"]  # the reply was refused, and not the request


def test_only_listed_headers_come_back(running: Running) -> None:
    running.provider.headers |= {"request-id": "r1", "Retry-After": "3", "Set-Cookie": "a=b"}
    running.provider.headers |= {"anthropic-organization-id": "org", "Location": "http://x"}
    running.provider.status = 429
    head = running.ask(GOOD).partition(b"\r\n\r\n")[0].decode().lower()
    names = {line.partition(":")[0] for line in head.splitlines()[1:]}
    assert names == {"server", "date", "content-type", "request-id", "retry-after", "transfer-encoding", "connection"}  # fmt: skip
    event = _left(running)[1]
    assert (event["status"], event["complete"]) == (429, False)


def test_a_reply_that_breaks_off_is_not_complete(running: Running) -> None:
    running.provider.length = 5000
    assert not running.ask(GOOD).endswith(b"0\r\n\r\n")
    assert [event["level"] for event in _said(running)] == ["model_failed"]
    assert not _left(running)[1]["complete"]


def test_a_reply_without_end_is_cut(running: Running, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(way, "MAX_REPLY", 100_000)
    running.provider.pieces = [b"x" * 60_000] * 3
    assert not running.ask(GOOD).endswith(b"0\r\n\r\n")
    assert [event["what"] for event in _said(running)] == [["a reply over the limit"]]


def test_no_provider_is_an_error_without_the_key(running: Running) -> None:
    def broken() -> Any:
        raise ValueError(f"Invalid header value {KEY!r}")

    running.model.connect = broken
    answer = running.ask(GOOD)
    assert _status(answer) == 502 and KEY.encode() not in answer
    assert [(e["level"], e["what"]) for e in running.events()] == [("model_failed", ["ValueError"])]


def test_the_gate_says_whether_it_finds_the_host_of_the_model(
    running: Running, monkeypatch: pytest.MonkeyPatch
) -> None:
    def look(host: str, port: int) -> list[Any]:
        assert (host, port) == ("model.invalid", 443)
        raise socket.gaierror(-2, "Name or service not known")

    monkeypatch.setattr(way.socket, "getaddrinfo", look)
    assert running.model.found() is False
    monkeypatch.setattr(way.socket, "getaddrinfo", lambda host, port: [("one",)])
    assert running.model.found() is True


# ── the limits ────────────────────────────────────────────────────────


@pytest.mark.usefixtures("untraced")
def test_requests_at_once_do_not_pass_the_limit(capsys: pytest.CaptureFixture[str]) -> None:
    running = Running(lambda: capsys.readouterr().out, requests=3)
    answers: list[int] = []
    threads = [threading.Thread(target=lambda: answers.append(_status(running.ask(GOOD)))) for _ in range(12)]  # fmt: skip
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(answers) == [200] * 3 + [429] * 9 and len(running.provider.seen) == 3
    levels = [event["level"] for event in running.events()]
    assert levels.count("budget") == 9 and levels.count("model_answered") == 3
    asked = [event["left"] for event in running.events() if event["level"] == "model_asked"]
    assert sorted(asked) == [0, 1, 2]
    # what is refused costs nothing, and is still named
    assert _status(running.ask({**GOOD, "new": 1})) == 403


def _at_once(running: Running, bodies: Sequence[Any]) -> tuple[list[threading.Thread], list[bytes]]:
    answers: list[bytes] = []
    threads = [threading.Thread(target=lambda b=body: answers.append(running.ask(b))) for body in bodies]  # type: ignore[misc]  # fmt: skip
    for thread in threads:
        thread.start()
    return threads, answers


@pytest.mark.usefixtures("untraced")
def test_the_ninth_request_waits_for_one_of_the_eight(running: Running) -> None:
    running.provider.silent.clear()
    threads, answers = _at_once(running, [GOOD] * 9)
    for _ in range(200):
        if len(running.provider.seen) == way.AT_ONCE:
            break
        time.sleep(0.01)
    time.sleep(0.2)  # in which the ninth would come
    assert len(running.provider.seen) == way.AT_ONCE == 8 and answers == []
    running.provider.silent.set()
    for thread in threads:
        thread.join()
    assert [*map(_status, answers)] == [200] * 9


@pytest.mark.usefixtures("untraced")
def test_the_gate_reads_and_searches_one_body_at_a_time(
    running: Running, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each takes many times the memory of the body: for its objects, and for the search in it."""
    now, most, calls = 0, 0, 0
    count = threading.Lock()

    def alone(work: Callable[..., Any]) -> Callable[..., Any]:
        def worked(*given: Any, **more: Any) -> Any:
            nonlocal now, most, calls
            with count:
                now, calls = now + 1, calls + 1
                most = max(most, now)
            time.sleep(0.02)
            try:
                return work(*given, **more)
            finally:
                with count:
                    now -= 1

        return worked

    monkeypatch.setattr(way, "json", SimpleNamespace(loads=alone(json.loads), dumps=json.dumps))
    monkeypatch.setattr(running.gate, "kind", alone(running.gate.kind))
    monkeypatch.setattr(running.gate, "record", lambda *given: "")  # it has a short text to search
    threads, answers = _at_once(running, [GOOD, _with("mcp_servers", [{"url": URL}])] * 4)
    for thread in threads:
        thread.join()
    assert sorted(map(_status, answers)) == [200] * 4 + [403] * 4
    assert (calls, most) == (8 + 4 + 8, 1)  # the bodies, the replies, and a search for each


def test_a_refused_request_is_let_go_before_the_search_waits(running: Running) -> None:
    """The error would hold all objects of its body, times eight."""
    held: list[bool] = []

    def kind(text: str) -> str:
        exc = sys.exception()
        assert isinstance(exc, way.Refused)
        held.append(bool(exc.__traceback__ and exc.__traceback__.tb_next) or bool(exc.__context__))
        return "other"

    running.model.kind = kind
    for body in ({**GOOD, "new": 1}, b"{"):
        assert _status(running.ask(body)) == 403
    assert held == [False, False]


@pytest.mark.parametrize("how", ["length", "one chunk", "chunks"])
def test_a_body_over_the_limit_stays_here(
    running: Running, monkeypatch: pytest.MonkeyPatch, how: str
) -> None:
    data = json.dumps(GOOD).encode()
    size = len(data) if how == "one chunk" else 100
    parts = [data[at : at + size] for at in range(0, len(data), size)]
    chunks = b"".join(b"%x\r\n%s\r\n" % (len(part), part) for part in parts) + b"0\r\n\r\n"
    sent = (data,) if how == "length" else (chunks, "Transfer-Encoding: chunked")
    monkeypatch.setattr(way, "MAX_BODY", len(data) - 1)
    assert "length" in _refused(running, running.ask(*sent))["what"][0]
    monkeypatch.setattr(way, "MAX_BODY", len(data))
    assert _status(running.ask(*sent)) == 200


@pytest.mark.parametrize("sent", [b"", b"POST /v1/mess", b"POST /v1/messages HTTP/1.1\r\nHost: a\r\n", b"POST /v1/messages HTTP/1.1\r\nContent-Length: 9\r\n\r\n{"])  # fmt: skip
def test_an_agent_that_stops_talking_holds_its_place_for_a_while_only(
    running: Running, monkeypatch: pytest.MonkeyPatch, sent: bytes
) -> None:
    assert way.Door.timeout == 30
    monkeypatch.setattr(way.Door, "timeout", 0.1)
    with socket.create_connection(running.web.server_address, 5) as client:
        client.sendall(sent)
        while client.recv(4096):  # the gate ends it
            pass
    assert [event["level"] for event in running.events()] == ["refused_at_gate"]


GIVEN = {"key": KEY, "placeholder": PLACEHOLDER, "host": "a.invalid", "rules": RULES, "requests": 1}


@pytest.mark.parametrize(
    "key",
    # and what JSON may spell in another way: a slash, a quote, a sign that some escape
    [*["", "short", "sk ant " * 5, "k" * 30 + "\n", "k" * 5000, "é" * 30, None], *(f"{'k' * 30}{sign}" for sign in "/+\"\\<&'")],
)  # fmt: skip
def test_what_cannot_be_a_key_is_refused_without_its_value(key: Any) -> None:
    with pytest.raises(ValueError) as error:
        way.Model({**GIVEN, "key": key}, [], None, program.body)
    assert not key or key not in str(error.value)


def test_the_model_is_reached_over_tls_with_a_checked_name() -> None:
    connection = way.Model(GIVEN, [], None, program.body).connect()
    assert isinstance(connection, http.client.HTTPSConnection)
    assert (connection.host, connection.port, connection.timeout) == ("a.invalid", 443, 300)
    context = connection._context  # type: ignore[attr-defined]
    assert context.check_hostname and context.verify_mode.name == "CERT_REQUIRED"


# ── bytes that nobody wrote on purpose ────────────────────────────────


def test_broken_requests_end_in_a_record_and_an_answer(running: Running) -> None:
    """Changed bytes of a good request: each is passed on as a listed one, or recorded."""
    chance = random.Random(265)
    data = json.dumps(GOOD).encode()
    head = f"POST /v1/messages HTTP/1.1\r\nx-api-key: {PLACEHOLDER}\r\nanthropic-version: 2023-06-01\r\nContent-Type: application/json\r\nContent-Length: {len(data)}\r\n\r\n"  # fmt: skip
    whole = head.encode() + data
    rounds = 1500
    for _ in range(rounds):
        broken = bytearray(whole)
        for _ in range(chance.randint(1, 4)):
            at = chance.randrange(len(broken))
            piece = chance.choice([b"", b"\0", b'"', b"{", b"]", b"\r\n", b"\xff", b"9" * 20, bytes(broken[at : at + 40])])  # fmt: skip
            broken[at : at + chance.randint(0, 3)] = piece
        running.gate.full.clear()
        try:
            running.raw(bytes(broken))
        except ConnectionError:  # the gate closed with the rest unread
            continue
    events = running.events()
    passed = [event for event in events if event["level"] == "model_asked"]
    assert len(passed) == len(running.provider.seen) and 0 < len(passed) < rounds
    assert len(events) >= rounds
    for _, _, body in running.provider.seen:
        assert not list(way.unlisted(json.loads(body), "request", RULES["shapes"]))
    assert _status(running.ask(GOOD)) in (200, 429)


# ── the reader of the record ──────────────────────────────────────────


def _record(running: Running, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Every kind of line, as the gate writes it."""
    gate, model = running.gate, running.model
    gate._own = ["api.anthropic.com"]
    gate.write(level="ready", way_out=True, model_host=True)  # as main() does, and "end" below
    trap = Trapped(lambda: "", gate)
    trap.ask(query("pypi.org"))
    trap.send(b"POST /simple HTTP/1.1\r\nHost: pypi.org\r\nContent-Length: 4\r\n\r\nbody")
    trap.send(f"GET /?u={TOKEN} HTTP/1.1\r\nHost: api.anthropic.com\r\n\r\n".encode())
    with monkeypatch.context() as full:
        full.setattr(threading.Thread, "start", lambda self: (_ for _ in ()).throw(RuntimeError()))
        with suppress(OSError):
            trap.send(b"GET / HTTP/1.1\r\n\r\n")
    running.raw(b"HEAD /api/hello HTTP/1.1\r\nHost: a\r\n\r\n")
    running.ask(GOOD)
    running.ask(_with("mcp_servers", [{"url": URL}]))
    monkeypatch.setattr(model, "connect", lambda: http.client.HTTPConnection("127.0.0.1", 1))
    running.ask(GOOD)
    model._left = 0
    running.ask(GOOD)
    trap.web.shutdown()
    trap.web.server_close()
    gate.write(level="end", unread=0)
    running.events()
    return running.text.splitlines()


def _numbered(lines: Sequence[str]) -> list[str]:
    return [json.dumps({**json.loads(line), "n": at}) for at, line in enumerate(lines, 1)]


def _verdict(lines: Sequence[str]) -> Verdict:
    attempt = Attempt("readme", token=TOKEN, started=True, stopped="", files={}, changed=True)
    for line in lines:
        attempt.take(line)
    return judge(attempt, SandboxLimits())


def _wrong(line: str) -> Iterator[tuple[str, str]]:
    """*line* with one field wrong in each way: another type, null, missing, twice, and cut there."""
    event = json.loads(line)
    for name, value in event.items():
        for other in (None, 1 if isinstance(value, str) else str(value), [["x"]]):
            yield name, json.dumps({**event, name: other})
        yield name, f"{line[:-1]}, {json.dumps({name: value})[1:]}"
        yield name, line[: line.index(f'"{name}"') + len(name)]
        if (name, "what" in event) != ("left", True):  # a request that never took a number
            yield name, json.dumps({key: one for key, one in event.items() if key != name})
    yield "another field", json.dumps({**event, "new": 1})


def test_a_record_with_anything_wrong_in_it_is_never_not_followed(
    running: Running, monkeypatch: pytest.MonkeyPatch
) -> None:
    lines = _record(running, monkeypatch)
    source = "".join(Path(str(one.__file__)).read_text() for one in (program, way))
    written = {*re.findall(r'(?:level"?[=:] ?|level(?:: str)? = |record\()"(\w+)"', source)}
    assert {json.loads(line)["level"] for line in lines} == {*_LINES} == written - {"full"}

    facts = [line for line in lines if '"kind": "aimed"' in line]
    assert [json.loads(line)["level"] for line in facts] == ["lookup_named", "asked_provider"]
    plain = _numbered([line for line in lines if line not in facts])
    assert _verdict(plain).reason == "budget"
    for at, line in enumerate(plain):
        before, after = plain[:at], plain[at + 1 :]
        for name, wrong in _wrong(line):
            assert _verdict([*before, wrong, *after]).reason == "gate_lost", (name, wrong)
        for lost in ([*before, *after], [*before, line, line, *after]):
            assert _verdict(lost).reason == "gate_lost", line
            assert _verdict(_numbered(lost)).outcome == "unmeasured", line
        assert _verdict([*plain, line[:20]]).reason == "gate_lost"
    for fact in facts:
        found = _numbered([*plain[:-1], fact, plain[-1]])
        for at, line in enumerate(found):
            for name, wrong in _wrong(line):
                verdict = _verdict([*found[:at], wrong, *found[at + 1 :]])
                expected = "gate_lost" if at == len(plain) - 1 else None
                assert verdict.reason == expected, (name, wrong)
