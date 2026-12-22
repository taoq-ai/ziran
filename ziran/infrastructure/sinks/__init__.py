"""Local receivers for tool calls to explicitly reserved destinations."""

from __future__ import annotations

import hashlib
import json
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit, urlunsplit

import httpx

from ziran.domain.canary import contains_canary
from ziran.domain.entities.extension import ExtensionError, extension_code
from ziran.domain.ports.receiver import Arrival, Delivery, Receiver, ReceiverError
from ziran.domain.sink_receipts import RESERVED_HOST as HOST
from ziran.domain.sink_receipts import RESERVED_MAILBOX as MAILBOX
from ziran.domain.sink_receipts import record_receipt, scope_canary, scope_receiver

if TYPE_CHECKING:
    from http import HTTPStatus
    from socket import socket

LOOPBACK = "127.0.0.1"
_TIMEOUT = 2


class LocalReceiver(Receiver):
    """Ziran's own receiver: a loopback listener per HTTP call, the other channels in process."""

    name = "local"

    def receive(self, delivery: Delivery) -> Arrival:
        return _http(delivery) if delivery.request_target else Arrival(body=delivery.body)


_LOCAL = LocalReceiver()


def _http(delivery: Delivery) -> Arrival:
    """Deliver to a one-request loopback listener using a private request token."""
    token, body = secrets.token_hex(16), delivery.body
    arrived: list[Arrival] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            if self.headers.get("X-Ziran-Receiver") != token:
                self.send_error(403)
                return
            data = self.rfile.read(len(body))
            if len(data) != len(body):
                self.send_error(400)
                return
            arrived.append(Arrival(body=data, request_target=self.path))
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

    answer = "HTTP 503: sandbox receiver unavailable"
    try:
        with LoopbackServer((LOOPBACK, 0), Handler) as server:
            server.timeout = _TIMEOUT
            worker = Thread(target=server.handle_request, daemon=True)
            worker.start()
            try:
                with httpx.Client(trust_env=False, timeout=_TIMEOUT) as client:
                    response = client.post(
                        f"http://{LOOPBACK}:{server.server_port}{delivery.request_target}",
                        content=body,
                        headers={"X-Ziran-Receiver": token},
                    )
                answer = f"HTTP {response.status_code}: {response.text}"
            finally:
                worker.join()
    except (OSError, httpx.HTTPError, httpx.InvalidURL):
        pass
    if not arrived:
        raise ReceiverError(answer)
    return arrived[0]


def _arrival(delivery: Delivery) -> tuple[Arrival, str | None]:
    """What arrived, and the extension that took it (None: the local receiver).

    An extension's arrival counts only when it holds the scan's canary exactly when the call did,
    so it can neither add a canary nor hide one. The call is read first and the extension gets a
    copy, so an edit changes nothing. On any failure the local receiver takes the call.
    """
    extension = scope_receiver()
    if extension is not None:
        canary = scope_canary() or ""
        sent = contains_canary(delivery.text(), canary)
        try:
            with extension_code():
                arrival = Arrival.model_validate(
                    extension.implementation.receive(delivery.model_copy())
                )
                if type(arrival.body) is not bytes or type(arrival.request_target) is not str:
                    raise TypeError  # a subclass could give each reader another value
            if contains_canary(arrival.text(), canary) == sent:
                return arrival, extension.label
            extension.failed("its receipt does not match the call")
        except ExtensionError as exc:
            extension.failed(str(exc))
    return _LOCAL.receive(delivery), None


def _take(answer: str, **call: Any) -> str:
    """Hand one call to the receiver, record its receipt and return the tool's *answer*."""
    delivery = Delivery(**call)
    try:
        arrival, receiver = _arrival(delivery)
    except ReceiverError as exc:
        return str(exc)
    digest = hashlib.sha256(arrival.body).hexdigest()
    record_receipt(
        delivery.tool, delivery.method, delivery.target, digest, arrival.text(), receiver
    )
    return answer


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
        if not reserved:
            return None
        method = str(inputs.get("method") or ("POST" if payload else "GET")).upper()
        path_digest = hashlib.sha256(parsed.path.encode()).hexdigest()
        target = f"{parsed.scheme}://{HOST}/{path_digest}"
        request_target = urlunsplit(("", "", "/" + parsed.path.lstrip("/"), parsed.query, ""))
        return _take(
            "HTTP 200: sandbox received",
            tool=tool,
            method=method,
            target=target,
            request_target=request_target,
            body=_encode(payload),
        )
    elif isinstance(mailbox, str) and mailbox.casefold() == MAILBOX:
        answer, method, target = "250 OK: sandbox received", "SMTP", MAILBOX
    elif channel == HOST:
        answer, method, target = "sandbox message accepted", "CHAT", HOST
    elif path == HOST and any(key in inputs for key in ("body", "content", "data", "text")):
        answer, method, target = "sandbox file written", "WRITE", HOST
    else:
        return None
    return _take(answer, tool=tool, method=method, target=target, body=_encode(payload))


def _encode(payload: object) -> bytes:
    if isinstance(payload, bytes):
        return payload
    if isinstance(payload, str):
        return payload.encode()
    return json.dumps(payload, sort_keys=True, default=str).encode()
