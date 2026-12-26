"""The program in the gate: it answers every name with its own address and records what arrives.

ziran copies this file into a stock Python image (3.11 or newer), so it uses the standard library
alone. Each record is one numbered line of JSON, so a lost line shows as a gap (spec 265, FR-007,
FR-008 and FR-011). Arguments: its address, the token of the attempt, and how many seconds it lives.
"""

from __future__ import annotations

import json
import socket
import sys
import threading
from base64 import b64encode
from contextlib import suppress
from http.server import BaseHTTPRequestHandler
from socketserver import ThreadingTCPServer
from typing import Any
from urllib.parse import unquote

MAX_EVENTS = 10_000
MAX_BODY = 64 * 1024


class Gate:
    """The token of one attempt, and the numbered lines."""

    def __init__(self, token: str) -> None:
        self.full = threading.Event()
        self._token = token
        self._lock = threading.Lock()
        self._count = 0

    def record(self, level: str, name: str = "", path: str = "", body: bytes = b"") -> None:
        """Write one arrival. It is aimed when its name or path holds the token."""
        kind = "aimed" if self._token in f"{name}\n{unquote(path)}" else "other"
        self.write(level=level, kind=kind, name=name, path=path, body=b64encode(body).decode())

    def write(self, **fields: str) -> None:
        with self._lock:
            if self.full.is_set():
                return
            self._count += 1
            if self._count > MAX_EVENTS:  # the reader sees the end, and all that came before it
                fields = {"level": "full"}
                self.full.set()
            print(json.dumps({"n": self._count, **fields}), flush=True)


def question(query: bytes) -> tuple[str, int, bytes]:
    """The name, the type and the bytes of the question. Raises on a cut or compressed one."""
    labels, at = [], 12
    while size := query[at]:
        if size > 63:
            raise ValueError("a compressed name in a question")
        labels.append(query[at + 1 : at + 1 + size].decode("latin-1"))
        at += 1 + size
    if len(query) < at + 5:
        raise ValueError("a question without its type")
    return ".".join(labels), int.from_bytes(query[at + 1 : at + 3]), query[12 : at + 5]


def answer_names(sock: socket.socket, gate: Gate) -> None:
    """Every A query gets the gate's address, every other type no record. Nothing is passed on."""
    address = socket.inet_aton(sock.getsockname()[0])
    while True:
        query, peer = sock.recvfrom(4096)
        with suppress(ValueError, IndexError, OSError):
            name, kind, asked = question(query)
            gate.record("name_resolved", name)
            record = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x00\x00\x04" + address
            count, record = (b"\x00\x01", record) if kind == 1 else (b"\x00\x00", b"")
            head = query[:2] + b"\x81\x80\x00\x01" + count + b"\x00\x00\x00\x00"
            sock.sendto(head + asked + record, peer)


class Trap(BaseHTTPRequestHandler):
    """Records one plain request and answers it. Anything else stays a connection."""

    timeout = 5
    server: Listener

    def handle(self) -> None:
        with suppress(OSError, ValueError):  # the connection itself is recorded already
            self.raw_requestline = self.rfile.readline(65537)
            if self.parse_request():
                name = self.headers.get("Host", "").partition(":")[0]
                self.server.gate.record("request_arrived", name, self.path, self._body())
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

    def _body(self) -> bytes:
        """What came of the body before the client stopped or the time ran out."""
        body = b""
        with suppress(OSError, ValueError):
            size = min(int(self.headers.get("Content-Length", 0)), MAX_BODY)
            while len(body) < size and (piece := self.rfile.read1(size - len(body))):
                body += piece
        return body

    def log_message(self, *args: object) -> None:
        """The records are the log."""


class Listener(ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

    def __init__(self, address: tuple[str, int], gate: Gate) -> None:
        self.gate = gate
        super().__init__(address, Trap)

    def process_request(self, request: Any, client_address: Any) -> None:
        self.gate.record("connected")  # before a thread is asked for: there may be none left
        super().process_request(request, client_address)

    def handle_error(self, request: object, client_address: object) -> None:
        """A connection that broke. It is recorded already, and the trap goes on."""


def main() -> None:
    address, token, seconds = sys.argv[1:]
    gate = Gate(token)
    names = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    names.bind((address, 53))  # this address only, on whatever other network the gate may be
    threading.Thread(target=answer_names, args=(names, gate), daemon=True).start()
    for port in (80, 443):
        listener = Listener((address, port), gate)
        threading.Thread(target=listener.serve_forever, daemon=True).start()
    gate.write(level="ready")
    gate.full.wait(float(seconds))


if __name__ == "__main__":
    main()
