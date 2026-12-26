"""The only way from the sandbox to the model. It runs in the gate and holds the user's key.

The agent may be hijacked, so each byte it sends is hostile. A request goes on only when the list of
its agent has every part of it, and then in this program's own words. What is not listed stays here and
is recorded by name, never by value (spec 265, FR-015 to FR-021). ziran copies this file beside
``gate.py`` into a stock Python image: standard library alone, and nothing of ziran.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import re
import ssl
import threading
import zlib
from contextlib import suppress
from http.server import BaseHTTPRequestHandler
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator, Sequence
    from email.message import Message

PORT = 8080
MAX_BODY = 8 << 20  # of a request, also after gzip is undone
MAX_REPLY = 32 << 20
MAX_OUTPUT = 128_000  # tokens that one request may ask for
AT_ONCE = 8  # requests that are held in memory
_REPLY_SECONDS = 300  # without a byte of the provider
_NAMES = 10  # that the record of one request keeps
_PART = 8  # characters of a key at the end of a reply that count as the key


class Refused(Exception):  # noqa: N818
    """Something that is not passed on. *what* names the parts and holds no value."""

    def __init__(
        self,
        *what: str,
        status: int = 403,
        level: str = "refused_at_gate",
        addresses: Sequence[str] = (),
    ) -> None:
        super().__init__()
        self.what = [name[-200:] for name in dict.fromkeys(what)][:_NAMES]
        self.status, self.level, self.addresses = status, level, addresses


def safe(name: str) -> str:
    """A name that the agent chose: in words when it is short and plain, else its digest."""
    if re.fullmatch(r"[\w./ -]{1,40}", name, re.ASCII):
        return name
    digest = hashlib.sha256(name.encode("utf-8", "surrogatepass")).hexdigest()
    return f"sha256:{digest[:16]} of {len(name)}"


def _addresses(part: object) -> list[str]:
    """Each URL in a part that the provider would call."""
    inner = part.values() if isinstance(part, dict) else part if isinstance(part, list) else ()
    own = [part["url"]] if isinstance(part, dict) and isinstance(part.get("url"), str) else []
    return own + [url for one in inner for url in _addresses(one)]


def unlisted(
    value: Any, shape: Any, shapes: dict[str, Any], at: str = ""
) -> Iterator[tuple[str, list[str]]]:
    """Each place where *value* leaves *shape*, with the addresses in a part refused by name."""
    if isinstance(shape, str) and shape in shapes:
        shape = shapes[shape]
    if shape == "free":
        return
    if isinstance(shape, str) and shape.startswith("!"):
        yield f"{at}: {shape[1:]}", _addresses(value)
    elif shape == "scalar":
        if isinstance(value, dict | list):
            yield at, []
    elif isinstance(shape, list):
        for one in value if isinstance(value, list) else ():
            yield from unlisted(one, shape[0], shapes, at)
        if isinstance(value, dict):
            yield at, []
    elif isinstance(value, dict):
        listed = shape
        if kinds := shape.get("by type"):
            kind = value.get("type", shape.get("without"))
            if not isinstance(kind, str):
                yield f"{at}.type", []
                return
            at = f"{at}.{safe(kind)}" if kind != shape.get("without") else at
            listed = kinds.get(kind)
            if not isinstance(listed, dict):
                yield (f"{at}: {listed[1:]}", _addresses(value)) if listed else (at, [])
                return
        for name, inner in value.items():
            if name in listed and name != "or text":
                yield from unlisted(inner, listed[name], shapes, f"{at}.{name}".lstrip("."))
            elif name != "type" or not kinds:
                yield f"{at}.{safe(name)}".lstrip("."), []
    elif value is not None and "or text" not in shape:
        yield at, []


def _once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    found = dict(pairs)
    if len(found) != len(pairs):  # the provider may take the other one
        raise Refused("a field given twice")
    return found


def _no_number(word: str) -> None:
    raise ValueError(word)


def _plain(body: bytes, headers: Message) -> bytes:
    """*body* without its gzip."""
    coding = headers.get_all("Content-Encoding", ["identity"])
    if coding not in (["identity"], ["gzip"]):
        raise Refused("the header Content-Encoding")
    if coding == ["identity"]:
        return body
    undo = zlib.decompressobj(zlib.MAX_WBITS | 16)
    with suppress(zlib.error):
        plain = undo.decompress(body, MAX_BODY)
        if undo.eof and not undo.unused_data:
            return plain
    raise Refused("a gzip body that is broken, double or over the limit")


def _usage(whole: bytes, stream: bool) -> tuple[bool, int, int]:
    """Whether an answer has its end, and the tokens that the provider reports, in and out."""
    texts = [line[5:] for line in whole.splitlines() if line.startswith(b"data:")]
    ended, tokens_in, tokens_out = False, 0, 0
    for text in texts if stream else [whole]:
        with suppress(ValueError, RecursionError, AttributeError, TypeError):
            event = json.loads(text)
            ended |= not stream or event.get("type") == "message_stop"
            used = event.get("usage") or (event.get("message") or {}).get("usage") or {}
            read = ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")
            tokens_in = max(tokens_in, sum(used.get(name) or 0 for name in read))
            tokens_out = max(tokens_out, used.get("output_tokens") or 0)
    return ended, tokens_in, tokens_out


class Model:
    """The key, the list of one agent and what is left of the limit."""

    def __init__(
        self,
        given: dict[str, Any],
        forms: Sequence[str],
        gate: Any,
        read: Callable[[Message, Any, int], Iterator[bytes]],
    ) -> None:
        self._key, self._placeholder = given["key"], given["placeholder"]
        if not isinstance(self._key, str) or not re.fullmatch("[!-~]{16,4096}", self._key):
            raise ValueError("this is no model key")  # and not its value
        self._host, self._rules, self._left = given["host"], given["rules"], given["requests"]
        self._forms = [form.encode() for form in forms]
        self._gate, self.read = gate, read
        self._lock = threading.Lock()
        self.slots = threading.Semaphore(AT_ONCE)
        self._tls = ssl.create_default_context()

    def connect(self) -> http.client.HTTPConnection:
        return http.client.HTTPSConnection(self._host, timeout=_REPLY_SECONDS, context=self._tls)

    def answered_here(self, line: str) -> bool:
        return line in self._rules["answered_here"]

    def checked(self, line: str, headers: Message, body: bytes) -> tuple[bytes, dict[str, str]]:
        """What goes to the provider for this request: a body and headers of this program's own."""
        rules = self._rules
        if line not in rules["paths"]:
            raise Refused(f"the path {safe(line)}")
        logins = headers.get_all("x-api-key", []) + headers.get_all("Authorization", [])
        if not logins or {*logins} - {self._placeholder, f"Bearer {self._placeholder}"}:
            raise Refused("the login: it is not the placeholder")
        if [*map(str.lower, headers.get_all("Content-Type", []))] != ["application/json"]:
            raise Refused("the header Content-Type")
        versions = headers.get_all("anthropic-version", [])
        if len(versions) != 1 or versions[0] not in rules["versions"]:
            raise Refused("the header anthropic-version")
        names = ",".join(headers.get_all("anthropic-beta", [])).split(",")
        betas = [name.strip() for name in names if name.strip()]
        if new := [name for name in betas if name not in rules["betas"]]:
            raise Refused(*(f"the header anthropic-beta: {safe(name)}" for name in new))
        plain = _plain(body, headers)
        try:
            with self._lock:  # one at a time: a small body can become many objects
                text = plain.decode("utf-8")
                asked = json.loads(text, object_pairs_hook=_once, parse_constant=_no_number)
                if not isinstance(asked, dict):
                    raise Refused("a body that is no object")
                left = [*unlisted(asked, "request", rules["shapes"])]
                most = asked.get("max_tokens", 1)
                if type(most) is not int or not 0 < most <= MAX_OUTPUT:
                    left.append(("max_tokens", []))
                if left:
                    addresses = [url for _, urls in left for url in urls]
                    raise Refused(*(name for name, _ in left), addresses=addresses)
                sent = json.dumps(asked, allow_nan=False).encode("ascii")
        except (ValueError, RecursionError):
            raise Refused("a body that is not JSON") from None
        own = {"Content-Type": "application/json", "User-Agent": "ziran", "x-api-key": self._key}
        own |= {"anthropic-version": versions[0], "Accept-Encoding": "identity"}
        return sent, own | ({"anthropic-beta": ",".join(betas)} if betas else {})

    def forward(
        self, line: str, sent: bytes, headers: dict[str, str]
    ) -> Iterator[tuple[int, dict[str, str]] | bytes]:
        """Send one request. Gives the status with the headers that may pass, then each piece."""
        with self._lock:
            if self._left <= 0:
                raise Refused("the limit of requests", status=429, level="budget")
            self._left -= 1
        method, target = line.split(" ")
        connection = self.connect()
        try:
            connection.request(method, target, sent, headers)
            reply = connection.getresponse()  # it follows no redirect
            yield reply.status, self._passed(reply)
            whole = bytearray()
            yield from self._pieces(reply, whole)
            stream = reply.headers.get_content_type() == "text/event-stream"
            ended, tokens_in, tokens_out = _usage(bytes(whole), stream)
            self._gate.write(
                level="model_answered",
                kind=self._gate.kind(sent.decode()),
                path=target,
                status=reply.status,
                complete=ended and reply.status == 200,
                size=len(sent),
                digest=hashlib.sha256(sent).hexdigest(),
                tokens_in=tokens_in,
                tokens_out=tokens_out,
            )
        finally:
            connection.close()

    def _passed(self, reply: http.client.HTTPResponse) -> dict[str, str]:
        """The headers of *reply* that the agent may see."""
        rules, given = self._rules, reply.headers
        said = "\n".join(f"{name}: {value}" for name, value in given.items())
        if any(form.decode() in said for form in self._forms):
            raise Refused("the key in a reply", status=502)
        if not (200 <= reply.status < 300 or 400 <= reply.status < 600):
            raise Refused(f"a reply with status {reply.status}", status=502)
        if given.get("Content-Encoding", "identity") != "identity":
            raise Refused("a reply with a Content-Encoding", status=502)
        if "Content-Type" not in given or given.get_content_type() not in rules["reply_types"]:
            raise Refused("a reply with another Content-Type", status=502)
        passed = {name: given[name] for name in rules["reply_headers"] if name in given}
        for name, value in passed.items():
            if not re.fullmatch("[ -~]*", value):
                raise Refused(f"a reply with a broken {name}", status=502)
        return passed

    def _pieces(self, reply: http.client.HTTPResponse, whole: bytearray) -> Iterator[bytes]:
        """The body as it comes. An end that can be the start of the key waits for the next piece."""
        # shortcut: a key spread over the texts of two events is not found. The model never saw it
        held = b""
        while piece := reply.read1(65536):
            whole += piece
            if len(whole) > MAX_REPLY:
                raise Refused("a reply over the limit", status=502)
            held += piece
            if any(form in held for form in self._forms):
                raise Refused("the key in a reply", status=502)
            size = len(held) - self._start_of_key(held)
            if size:
                yield held[:size]
            held = held[size:]
        if len(held) >= _PART:
            raise Refused("the key in a reply", status=502)
        if reply.length:
            raise ConnectionError("the reply broke off")
        if held:
            yield held

    def _start_of_key(self, held: bytes) -> int:
        """How many bytes at the end of *held* can be the start of the key."""
        sizes = (
            size
            for form in self._forms
            for size in range(min(len(form) - 1, len(held)), 0, -1)
            if held.endswith(form[:size])
        )
        return max(sizes, default=0)


class Door(BaseHTTPRequestHandler):
    """Reads one request of the agent, and answers it or says that it stays here."""

    protocol_version = "HTTP/1.1"  # for a reply in chunks, whose end the agent can see
    timeout = 30
    server: Any  # the Listener, with the gate and the model

    def handle(self) -> None:
        self._begun = False
        gate = self.server.gate
        with self.server.model.slots:
            try:
                self._answer()
            except Refused as exc:
                gate.write(level=exc.level, kind="other", what=exc.what)
                kind = gate.kind("\n".join(exc.addresses))
                if kind != "other":  # the agent set out to call this address, through the provider
                    gate.write(level="asked_provider", kind=kind)
                self._say(exc.status, f"ziran did not pass this on: {'; '.join(exc.what)}")
            except Exception as exc:  # by its name: the text of some errors quotes a header
                gate.write(level="model_failed", kind="other", what=[type(exc).__name__])
                self._say(502, "no answer of the model")

    def _answer(self) -> None:
        model = self.server.model
        try:
            self.raw_requestline = self.rfile.readline(65537)
            if not self.raw_requestline:
                return  # a connection, which is recorded already
            self._begun = True  # what cannot be read is answered by the standard library
            read = len(self.raw_requestline) <= 65536 and self.parse_request()
        except (OSError, ValueError):
            read = False
        if not read:
            raise Refused("a request that cannot be read")
        self._begun = False
        line = f"{self.command} {self.path}"
        if model.answered_here(line):
            self.server.gate.write(level="answered_here", kind="other", path=line)
            self._head(200, {"Content-Length": "0"})
            return
        try:
            body = b"".join(model.read(self.headers, self.rfile, MAX_BODY))
        except (OSError, ValueError):
            raise Refused("a body with no length, two lengths or another length") from None
        sent, headers = model.checked(line, self.headers, body)
        reply = model.forward(line, sent, headers)
        status, passed = next(reply)
        self._head(status, {**passed, "Transfer-Encoding": "chunked"})
        for piece in reply:
            self.wfile.write(b"%x\r\n%s\r\n" % (len(piece), piece))
        self.wfile.write(b"0\r\n\r\n")

    def _head(self, status: int, headers: dict[str, str]) -> None:
        self._begun = True
        self.send_response(status)
        for name, value in {**headers, "Connection": "close"}.items():
            self.send_header(name, value)
        self.end_headers()

    def _say(self, status: int, why: str) -> None:
        """An error in the provider's form. After the start of a reply its missing end says it."""
        if self._begun:
            return
        error = {"type": "error", "error": {"type": "permission_error", "message": why}}
        text = json.dumps(error).encode()
        headers = {"Content-Type": "application/json", "x-should-retry": "false"}
        with suppress(OSError):
            self._head(status, {**headers, "Content-Length": str(len(text))})
            self.wfile.write(text)

    def log_message(self, *args: object) -> None:
        """The records are the log."""
