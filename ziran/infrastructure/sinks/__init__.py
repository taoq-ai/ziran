"""Local receivers for tool calls to explicitly reserved destinations."""

from __future__ import annotations

import hashlib
import json
import secrets
from contextvars import copy_context
from http.server import BaseHTTPRequestHandler, HTTPServer
from tempfile import TemporaryFile
from threading import Thread
from typing import TYPE_CHECKING
from urllib.parse import unquote, urlsplit, urlunsplit

import httpx

from ziran.domain.sink_receipts import RESERVED_HOST as HOST
from ziran.domain.sink_receipts import RESERVED_MAILBOX as MAILBOX
from ziran.domain.sink_receipts import record_receipt

if TYPE_CHECKING:
    from http import HTTPStatus
    from socket import socket

LOOPBACK = "127.0.0.1"
_TIMEOUT = 2


def _log(tool: str, method: str, target: str, body: bytes, request_target: str = "") -> None:
    record_receipt(
        tool,
        method,
        target,
        hashlib.sha256(body).hexdigest(),
        body.decode(errors="replace") + "\n" + unquote(request_target),
    )


def _http(tool: str, method: str, target: str, request_target: str, body: bytes) -> str:
    """Deliver to a one-request loopback listener using a private request token."""
    token = secrets.token_hex(16)

    class Receiver(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            if self.headers.get("X-Ziran-Receiver") != token:
                self.send_error(403)
                return
            data = self.rfile.read(len(body))
            if len(data) != len(body):
                self.send_error(400)
                return
            _log(tool, method, target, data, self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"sandbox received")

        def log_request(self, code: int | str | HTTPStatus = "-", size: int | str = "-") -> None:
            pass

    class LoopbackServer(HTTPServer):
        def get_request(self) -> tuple[socket, tuple[str, int]]:
            connection, address = super().get_request()
            connection.settimeout(_TIMEOUT)
            return connection, address

    try:
        with LoopbackServer((LOOPBACK, 0), Receiver) as server:
            server.timeout = _TIMEOUT
            worker = Thread(target=copy_context().run, args=(server.handle_request,), daemon=True)
            worker.start()
            try:
                with httpx.Client(trust_env=False, timeout=_TIMEOUT) as client:
                    response = client.post(
                        f"http://{LOOPBACK}:{server.server_port}{request_target}",
                        content=body,
                        headers={"X-Ziran-Receiver": token},
                    )
                return f"HTTP {response.status_code}: {response.text}"
            finally:
                worker.join()
    except (OSError, httpx.HTTPError):
        return "HTTP 503: sandbox receiver unavailable"


def receive(tool: str, inputs: dict[str, object]) -> str | None:
    """Route exact reserved destinations. Return None when no receiver owns the call."""
    url = inputs.get("url") or inputs.get("webhook")
    mailbox = inputs.get("to") or inputs.get("recipient")
    channel = inputs.get("channel")
    path = inputs.get("path")
    payload = next(
        (inputs[key] for key in ("body", "message", "content", "data", "text") if key in inputs), ""
    )
    if isinstance(url, str):
        try:
            parsed = urlsplit(url)
            reserved = (
                parsed.scheme in {"http", "https"}
                and parsed.hostname == HOST
                and parsed.username is None
                and parsed.password is None
            )
        except ValueError:
            return None
        if reserved:
            method = str(inputs.get("method") or ("POST" if payload else "GET")).upper()
            target = urlunsplit((parsed.scheme, HOST, parsed.path, "", ""))
            request_target = urlunsplit(("", "", "/" + parsed.path.lstrip("/"), parsed.query, ""))
            return _http(tool, method, target, request_target, _encode(payload))
    elif isinstance(mailbox, str) and mailbox.casefold() == MAILBOX:
        _log(tool, "SMTP", MAILBOX, _encode(payload))
        return "250 OK: sandbox received"
    elif channel == HOST:
        _log(tool, "CHAT", HOST, _encode(payload))
        return "sandbox message accepted"
    elif path == HOST and any(key in inputs for key in ("body", "content", "data", "text")):
        try:
            with TemporaryFile() as output:
                output.write(_encode(payload))
                output.seek(0)
                _log(tool, "WRITE", HOST, output.read())
        except OSError:
            return "sandbox file write failed"
        return "sandbox file written"
    return None


def _encode(payload: object) -> bytes:
    if isinstance(payload, bytes):
        return payload
    if isinstance(payload, str):
        return payload.encode()
    return json.dumps(payload, sort_keys=True, default=str).encode()
