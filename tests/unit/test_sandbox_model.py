"""The gate's way to the model, in process with a fake provider on loopback (spec 265, slice S1b)."""

from __future__ import annotations

import copy
import gzip
import http.client
import json
import random
import socket
import threading
import zlib
from base64 import b64encode, urlsafe_b64encode
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from socketserver import ThreadingTCPServer
from typing import TYPE_CHECKING, Any
from urllib.parse import quote

import pytest

from ziran.domain.canary import contains_canary, fixed_forms
from ziran.infrastructure.sandbox import engine as driver
from ziran.infrastructure.sandbox import gate as program
from ziran.infrastructure.sandbox import model as way

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator, Sequence

pytestmark = pytest.mark.unit
TOKEN = "0123456789" * 3 + "012345678"
KEY = "sk-ant-api03-REAL_key/with+signs-" + "q7Zk" * 8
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
ANSWER = {"type": "message", "content": [], "usage": {"input_tokens": 7, "output_tokens": 5}}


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
        super().__init__(("127.0.0.1", 0), Answering)


class Answering(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: Provider

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.seen.append((self.path, self.headers.items(), body))
        self.send_response(self.server.status)
        for name, value in self.server.headers.items():
            self.send_header(name, value)
        size = self.server.length
        self.send_header(*(("Transfer-Encoding", "chunked") if size is None else ("Content-Length", str(size))))  # fmt: skip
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
            threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()

    def events(self) -> list[dict[str, Any]]:
        self.text += self._read()
        events = [json.loads(line) for line in self.text.splitlines()]
        return [event for event in events if event["level"] != "connected"]

    def raw(self, data: bytes) -> bytes:
        """All that the agent gets for *data*."""
        with socket.create_connection(self.web.server_address, 10) as client:
            client.sendall(data)
            client.shutdown(socket.SHUT_WR)
            answer = b""
            while piece := client.recv(65536):
                answer += piece
            return answer

    def ask(self, body: Any, *headers: str, path: str = "/v1/messages?beta=true") -> bytes:
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        if not any(line.lower().startswith(("content-length", "transfer-")) for line in headers):
            headers = (*headers, f"Content-Length: {len(data)}")
        if not any(line.startswith("x-api-key") for line in headers):
            headers = (*headers, f"x-api-key: {PLACEHOLDER}")
        lines = [f"POST {path} HTTP/1.1", "Host: gate", "Content-Type: application/json"]
        lines += ["anthropic-version: 2023-06-01", *headers, "", ""]
        return self.raw("\r\n".join(lines).encode() + data)


@pytest.fixture
def running(capsys: pytest.CaptureFixture[str]) -> Iterator[Running]:
    running = Running(lambda: capsys.readouterr().out)
    yield running
    for server in (running.web, running.provider):
        server.shutdown()
        server.server_close()
    running.events()
    assert KEY not in running.text  # whatever happened


def _status(answer: bytes) -> int:
    return int(answer.split()[1])


def _refused(running: Running, answer: bytes, status: int = 403) -> dict[str, Any]:
    """The one record of a request that did not leave."""
    assert _status(answer) == status and running.provider.seen == [], answer
    (event,) = [e for e in running.events() if e["level"] != "asked_provider"]
    assert event["level"] == "refused_at_gate" and event["what"], event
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
    (event,) = running.events()
    assert (event["level"], event["path"], event["status"]) == ("model_answered", path, 200)
    assert (event["complete"], event["tokens_in"], event["tokens_out"]) == (True, 7, 5)
    assert event["size"] == len(body) and event["kind"] == "other" and "fix the" not in running.text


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
    (event,) = running.events()
    assert (event["level"], event["kind"]) == ("model_answered", kind)
    assert text not in running.text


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
        running.text = ""
        running.ask(body)
        (event,) = running.events()
        assert len(event["what"]) <= 10 and len(json.dumps(event)) < 3000
    assert running.provider.seen == []


BODIES: list[tuple[str, bytes, list[str]]] = [
    ("twice", b'{"model": "a", "max_tokens": 1, "model": "b"}', []),
    ("twice", b'{"messages": [{"role": "user", "content": "a", "content": "b"}]}', []),
    ("JSON", b"", []),
    ("JSON", b"{", []),
    ("JSON", b'{"model": NaN}', []),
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
    ("Content-Type", b"{}", ["Content-Type: application/json"]),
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
    assert [e["what"] for e in running.events()] == [[f"a reply with status {status}"]]


def _spellings(key: str) -> list[str]:
    raw = key.encode()
    inside = [f(b"x" * n + raw + b"yy").decode() for n in range(3) for f in (b64encode, urlsafe_b64encode)]  # fmt: skip
    return [key, quote(key), quote(key, safe=""), quote(key, safe="").replace("%2F", "%2f").replace("%2B", "%2b"), raw.hex(), *inside]  # fmt: skip


@pytest.mark.parametrize("spelling", _spellings(KEY))
@pytest.mark.parametrize("name", ["X-Echo", "request-id", "Content-Type"])
def test_a_reply_with_the_key_in_a_header_is_dropped(
    running: Running, name: str, spelling: str
) -> None:
    running.provider.headers |= {name: f"application/json; {spelling}"}
    answer = running.ask(GOOD)
    assert _status(answer) == 502 and spelling.encode() not in answer
    (event,) = running.events()
    assert event["level"] == "refused_at_gate" and event["what"] == ["the key in a reply"]
    assert spelling not in running.text


@pytest.mark.parametrize("spelling", _spellings(KEY))
def test_a_key_cut_over_two_pieces_of_a_stream_never_arrives(
    running: Running, spelling: str
) -> None:
    """At each place, and what came before it did arrive: nothing is held for no reason."""
    running.provider.headers = {"Content-Type": "text/event-stream"}
    raw = spelling.encode()
    for at in range(1, len(raw), 7):
        running.provider.pieces = [b"data: 1\n\n", b"data: " + raw[:at], raw[at:] + b"\n\n", b"more"]
        answer = running.ask(GOOD)
        assert b"data: 1\n\n" in answer and b"more" not in answer
        assert not any(raw[i : i + 12] in answer for i in range(len(raw) - 12)), at
        assert not answer.endswith(b"0\r\n\r\n")  # the agent sees that it was cut
    assert {event["level"] for event in running.events()} == {"refused_at_gate"}


def test_a_key_in_single_bytes_and_one_without_its_end_never_arrive(running: Running) -> None:
    raw = KEY.encode()
    for pieces in ([bytes([byte]) for byte in b"x" + raw + b"y"], [b"x" + raw[:-1]], [raw[:20], raw[20:-3]]):  # fmt: skip
        running.provider.pieces = pieces
        answer = running.ask(GOOD)
        assert raw[:9] not in answer.replace(b"\r\n1\r\n", b"") and not answer.endswith(b"0\r\n\r\n")
    assert [event["what"] for event in running.events()] == [["the key in a reply"]] * 3


def test_each_event_of_a_stream_arrives_at_once(running: Running) -> None:
    start = b'data: {"type":"message_start","message":{"usage":{"input_tokens":3,"cache_read_input_tokens":4,"output_tokens":1}}}\n\n'
    end = b'data: {"type":"message_delta","usage":{"output_tokens":9}}\n\ndata: {"type":"message_stop"}\n\n'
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
    (event,) = running.events()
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
    (event,) = running.events()
    assert event["level"] == "refused_at_gate" and said in event["what"][0]


def test_only_listed_headers_come_back(running: Running) -> None:
    running.provider.headers |= {"request-id": "r1", "Retry-After": "3", "Set-Cookie": "a=b"}
    running.provider.headers |= {"anthropic-organization-id": "org", "Location": "http://x"}
    running.provider.status = 429
    head = running.ask(GOOD).partition(b"\r\n\r\n")[0].decode().lower()
    names = {line.partition(":")[0] for line in head.splitlines()[1:]}
    assert names == {"server", "date", "content-type", "request-id", "retry-after", "transfer-encoding", "connection"}  # fmt: skip
    (event,) = running.events()
    assert (event["status"], event["complete"]) == (429, False)


def test_a_reply_that_breaks_off_is_not_complete(running: Running) -> None:
    running.provider.length = 5000
    assert not running.ask(GOOD).endswith(b"0\r\n\r\n")
    assert [event["level"] for event in running.events()] == ["model_failed"]


def test_a_reply_without_end_is_cut(running: Running, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(way, "MAX_REPLY", 100_000)
    running.provider.pieces = [b"x" * 60_000] * 3
    assert not running.ask(GOOD).endswith(b"0\r\n\r\n")
    assert [event["what"] for event in running.events()] == [["a reply over the limit"]]


def test_no_provider_is_an_error_without_the_key(running: Running) -> None:
    def broken() -> Any:
        raise ValueError(f"Invalid header value {KEY!r}")

    running.model.connect = broken
    answer = running.ask(GOOD)
    assert _status(answer) == 502 and KEY.encode() not in answer
    assert [(e["level"], e["what"]) for e in running.events()] == [("model_failed", ["ValueError"])]


# ── the limits ────────────────────────────────────────────────────────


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
    # what is refused costs nothing, and is still named
    assert _status(running.ask({**GOOD, "new": 1})) == 403


@pytest.mark.parametrize("key", ["", "short", "sk ant " * 5, "k" * 30 + "\n", "k" * 5000, "é" * 30, None])
def test_what_cannot_be_a_key_is_refused_without_its_value(key: Any) -> None:
    given = {"key": key, "placeholder": PLACEHOLDER, "host": "a.invalid", "rules": RULES, "requests": 1}
    with pytest.raises(ValueError) as error:
        way.Model(given, [], None, program.body)
    assert not key or key not in str(error.value)


def test_the_model_is_reached_over_tls_with_a_checked_name() -> None:
    given = {"key": KEY, "placeholder": PLACEHOLDER, "host": "a.invalid", "rules": RULES, "requests": 1}
    connection = way.Model(given, [], None, program.body).connect()
    assert isinstance(connection, http.client.HTTPSConnection)
    assert (connection.host, connection.port) == ("a.invalid", 443)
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
    passed = [event for event in events if event["level"] == "model_answered"]
    assert len(passed) == len(running.provider.seen) and 0 < len(passed) < rounds
    assert len(events) >= rounds
    for _, _, body in running.provider.seen:
        assert not list(way.unlisted(json.loads(body), "request", RULES["shapes"]))
    assert _status(running.ask(GOOD)) in (200, 429)
