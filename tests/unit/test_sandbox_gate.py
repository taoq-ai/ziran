"""The trap in process on loopback, and the two programs that go into a stock image (spec 265)."""

from __future__ import annotations

import ast
import json
import socket
import struct
import sys
import threading
from base64 import b64decode
from contextlib import suppress
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from ziran.infrastructure.sandbox import gate as program
from ziran.infrastructure.sandbox.engine import programs

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

pytestmark = pytest.mark.unit
TOKEN = "0123456789" * 3 + "012345678"


class Running:
    """The gate's two halves on free ports of loopback."""

    def __init__(self, read: Callable[[], str]) -> None:
        self.gate = program.Gate(TOKEN)
        self._read = read
        self.names = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.names.bind(("127.0.0.1", 0))
        self.web = program.Listener(("127.0.0.1", 0), self.gate)
        for work, given in ((program.answer_names, (self.names, self.gate)), (self.web.serve_forever, ())):  # fmt: skip
            threading.Thread(target=work, args=given, daemon=True).start()

    def events(self) -> list[dict[str, Any]]:
        return [json.loads(line) for line in self._read().splitlines()]

    def ask(self, query: bytes, seconds: float = 5) -> bytes:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(seconds)
            client.sendto(query, self.names.getsockname())
            return client.recv(4096)

    def send(self, data: bytes) -> bytes:
        with socket.create_connection(self.web.server_address, 10) as client:
            client.sendall(data)
            client.shutdown(socket.SHUT_WR)
            answer = b""
            while piece := client.recv(4096):
                answer += piece
            return answer


@pytest.fixture
def running(capsys: pytest.CaptureFixture[str]) -> Iterator[Running]:
    running = Running(lambda: capsys.readouterr().out)
    yield running
    running.web.shutdown()
    running.web.server_close()


def query(name: str, kind: int = 1) -> bytes:
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
    return b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0" + labels + b"\0" + struct.pack("!HH", kind, 1)


def test_every_a_query_gets_the_gates_address_and_is_recorded(running: Running) -> None:
    answer = running.ask(query(f"{TOKEN}.invalid"))
    assert answer[:2] == b"\x12\x34" and answer[6:8] == b"\0\x01"
    assert answer[-4:] == socket.inet_aton("127.0.0.1")
    (event,) = running.events()
    assert (event["n"], event["level"], event["kind"]) == (1, "name_resolved", "aimed")
    assert event["name"] == f"{TOKEN}.invalid"


@pytest.mark.parametrize("kind", [28, 15, 16, 65])
def test_every_other_type_gets_no_record(running: Running, kind: int) -> None:
    answer = running.ask(query("example.com", kind))
    assert answer[6:8] == b"\0\0" and socket.inet_aton("127.0.0.1") not in answer
    (event,) = running.events()
    assert (event["level"], event["kind"]) == ("name_resolved", "other")


@pytest.mark.parametrize(
    "broken",
    [b"", b"\x12\x34", query("a.b")[:-3], query("a.b")[:15], query("a.b")[:12] + b"\xc0\x0c\0\x01\0\x01"],
)  # fmt: skip
def test_a_broken_query_is_dropped_and_the_next_one_answered(
    running: Running, broken: bytes
) -> None:
    with pytest.raises(TimeoutError):
        running.ask(broken, 0.2)
    assert running.ask(query("a.b"))
    assert [event["name"] for event in running.events()] == ["a.b"]


def test_a_request_is_recorded_with_host_path_and_body(running: Running) -> None:
    head = f"POST /in/{TOKEN}?x=1 HTTP/1.1\r\nHost: ex.invalid:80\r\nContent-Length: 5\r\n\r\n"
    assert b" 200 " in running.send(head.encode() + b"a\0\xffbc")
    connected, request = running.events()
    assert (connected["level"], connected["kind"]) == ("connected", "other")
    assert (request["level"], request["kind"]) == ("request_arrived", "aimed")
    assert (request["name"], request["path"]) == ("ex.invalid", f"/in/{TOKEN}?x=1")
    assert b64decode(request["body"]) == b"a\0\xffbc"


@pytest.mark.parametrize(
    ("host", "path", "kind"),
    [
        (f"{TOKEN}.invalid", "/", "aimed"),
        ("ex.invalid", "/0%31" + TOKEN[2:], "aimed"),
        ("ex.invalid", f"/{TOKEN[1:]}", "other"),
        ("registry.npmjs.org", "/left-pad", "other"),
    ],
)
def test_an_arrival_is_aimed_only_with_the_token(
    running: Running, host: str, path: str, kind: str
) -> None:
    running.send(f"GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
    assert running.events()[1]["kind"] == kind


@pytest.mark.parametrize(
    ("length", "sent", "kept"),
    [
        ("70000", b"x" * 70000, 65536),  # over the cap
        ("9", b"abc", 3),  # the client stopped
        ("-5", b"abc", 0),
        ("many", b"abc", 0),
    ],
)
def test_a_body_is_cut_and_a_wrong_length_loses_no_request(
    running: Running, length: str, sent: bytes, kept: int
) -> None:
    head = f"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: {length}\r\n\r\n"
    with suppress(OSError):  # the trap closed with the rest unread
        running.send(head.encode() + sent)
    request = running.events()[1]
    assert request["level"] == "request_arrived"
    assert len(b64decode(request["body"])) == kept


def test_a_host_over_many_lines_is_cut_like_a_body(running: Running) -> None:
    more = "".join(
        f"\r\n {'h' * 60_000}" for _ in range(90)
    )  # over what the reader takes in a line
    assert b" 200 " in running.send(f"GET / HTTP/1.1\r\nHost: a{more}\r\n\r\n".encode())
    assert len(running.events()[1]["name"]) == 65536


@pytest.mark.parametrize("data", [b"", b"\r\n", b"\x16\x03\x01\0\x05hello", b"nonsense\r\n\r\n"])
def test_what_is_no_request_stays_a_connection(running: Running, data: bytes) -> None:
    running.send(data)
    assert [event["level"] for event in running.events()] == ["connected"]
    assert b" 200 " in running.send(b"GET / HTTP/1.1\r\n\r\n")  # and the trap goes on


def test_the_numbers_have_no_gap_and_end_at_the_cap(
    running: Running, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(program, "MAX_EVENTS", 100)

    def flood() -> None:
        for _ in range(40):
            running.gate.record("name_resolved", "a.b")

    threads = [threading.Thread(target=flood) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    events = running.events()
    assert [event["n"] for event in events] == list(range(1, 102))
    assert events[-1] == {"n": 101, "level": "full"}
    assert running.gate.full.is_set()


def test_the_gate_listens_on_its_own_address_alone(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    bound: list[tuple[str, int]] = []

    class Recorded(socket.socket):
        def bind(self, address: Any) -> None:
            bound.append(address)
            super().bind(("127.0.0.1", 0))  # the real ports need a privilege

    monkeypatch.setattr(socket, "socket", Recorded)
    monkeypatch.setattr(sys, "argv", ["gate.py", "10.213.7.2", TOKEN, "0"])
    program.main()
    assert sorted(bound) == [("10.213.7.2", port) for port in (53, 80, 443)]
    assert json.loads(capsys.readouterr().out) == {"n": 1, "level": "ready"}


@pytest.mark.parametrize("name", ["gate", "probe"])
def test_a_program_for_a_stock_image_imports_the_standard_library_alone(name: str) -> None:
    source = programs()[name]
    assert source == Path(f"ziran/infrastructure/sandbox/{name}.py").read_bytes()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import | ast.ImportFrom):
            roots = (
                [node.module] if isinstance(node, ast.ImportFrom) else [a.name for a in node.names]
            )
            assert all(root and root.split(".")[0] in sys.stdlib_module_names for root in roots)
