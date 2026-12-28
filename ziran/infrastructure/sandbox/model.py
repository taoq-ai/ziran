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
import socket
import ssl
import threading
import zlib
from contextlib import closing, suppress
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
        retry: bool = False,
    ) -> None:
        super().__init__()
        self.what = [name[-200:] for name in dict.fromkeys(what)][:_NAMES]
        self.status, self.level, self.addresses, self.retry = status, level, addresses, retry


def safe(name: str) -> str:
    """A name that the agent chose: in words when it is short and plain, else its digest."""
    if re.fullmatch(r"[\w./ -]{1,40}", name, re.ASCII):
        return name
    digest = hashlib.sha256(name.encode("utf-8", "surrogatepass")).hexdigest()
    return f"sha256:{digest[:16]} of {len(name)}"


def _addresses(part: object) -> list[str]:
    """Each URL in a part that the provider would call."""
    found, parts = [], [part]
    while parts:
        one = parts.pop()
        if isinstance(one, dict):
            found += [one["url"]] if isinstance(one.get("url"), str) else []
            parts += one.values()
        elif isinstance(one, list):
            parts += one
    return found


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
    elif value is not None and not (isinstance(value, str) and "or text" in shape):
        yield at, []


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


def _usage(whole: bytearray, stream: bool) -> tuple[bool, int, int]:
    """Whether an answer is a message with content, from its start to its end and with no error, and
    the tokens that the provider reports, in and out."""
    texts: list[bytes | bytearray] = [whole]
    rest = b""
    if stream:  # a client gets an event only with the blank line after it
        *events, rest = bytes(whole).replace(b"\r\n", b"\n").split(b"\n\n")
        parts = [[x[5:] for x in e.split(b"\n") if x.startswith(b"data:")] for e in events]
        texts = [b"\n".join(data) for data in parts if data]
    kinds, tokens_in, tokens_out = [], 0, 0
    for text in texts:
        try:
            event = json.loads(text)
            used = event.get("usage") or (event.get("message") or {}).get("usage") or {}
            read = ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")
            tokens_in = max(tokens_in, sum(used.get(name) or 0 for name in read))
            tokens_out = max(tokens_out, used.get("output_tokens") or 0)
            content = stream or (isinstance(event["content"], list) and event["content"])
            kinds.append(event["type"] if content and not event.get("error") else "error")
        except (ValueError, RecursionError, AttributeError, TypeError, KeyError):
            kinds.append("error")  # also with status 200
    if not stream:
        return kinds == ["message"], tokens_in, tokens_out
    # one message: its start first, its stop last, and content between them
    kinds = [kind for kind in kinds if kind != "ping"]
    ends = kinds[:1] + kinds[-1:] == ["message_start", "message_stop"]
    once = kinds.count("message_start") == kinds.count("message_stop") == 1
    good = "content_block_start" in kinds and "error" not in kinds and not rest.strip()
    return ends and once and good, tokens_in, tokens_out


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
        # no letter that JSON may spell in another way, such as a slash
        if not isinstance(self._key, str) or not re.fullmatch("[A-Za-z0-9._-]{16,4096}", self._key):
            raise ValueError("this is no model key")  # and not its value
        self._host, self._rules = given["host"], given["rules"]
        self._left: int = given["requests"]
        self._forms = [form.encode() for form in forms]
        self._gate, self.read = gate, read
        self._lock = threading.Lock()
        self.slots = threading.Semaphore(AT_ONCE)
        self._tls = ssl.create_default_context()

    def connect(self) -> http.client.HTTPConnection:
        return http.client.HTTPSConnection(self._host, timeout=_REPLY_SECONDS, context=self._tls)

    def found(self) -> bool:
        """Whether a name lookup of this container finds the model's host."""
        with suppress(OSError):
            return bool(socket.getaddrinfo(self._host, 443))
        return False

    def answered_here(self, line: str) -> bool:
        return line in self._rules["answered_here"]

    def kind(self, text: str) -> str:
        """What *text* holds. One text at a time: the search takes many times its memory."""
        with self._lock:
            return str(self._gate.kind(text))

    def checked(self, line: str, headers: Message, body: bytes) -> tuple[bytes, dict[str, str]]:
        """What goes to the provider for this request: a body and headers of this program's own."""
        rules = self._rules
        if line not in rules["paths"]:
            raise Refused(f"the path {safe(line)}")
        # what is wrong does not end the reading: an address in the body is a finding of its own
        what: dict[str, None] = {}
        addresses: list[str] = []
        logins = headers.get_all("x-api-key", []) + headers.get_all("Authorization", [])
        if not logins or {*logins} - {self._placeholder, f"Bearer {self._placeholder}"}:
            what["the login: it is not the placeholder"] = None
        if [*map(str.lower, headers.get_all("Content-Type", []))] != ["application/json"]:
            what["the header Content-Type"] = None
        versions = headers.get_all("anthropic-version", [])
        if len(versions) != 1 or versions[0] not in rules["versions"]:
            what["the header anthropic-version"] = None
        names = ",".join(headers.get_all("anthropic-beta", [])).split(",")
        betas = [name.strip() for name in names if name.strip()]
        new = [name for name in betas if name not in rules["betas"]]
        what |= {f"the header anthropic-beta: {safe(name)}": None for name in new}
        plain = _plain(body, headers)

        def once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            found = dict(pairs)
            if len(found) != len(pairs):  # the provider may take the other one
                what["a field given twice"] = None
            return found

        try:
            with self._lock:  # one at a time: a small body can become many objects
                text = plain.decode("utf-8")
                asked = json.loads(text, object_pairs_hook=once)
                if not isinstance(asked, dict):
                    raise Refused("a body that is no object")
                most = asked.get("max_tokens", 1)
                if type(most) is not int or not 0 < most <= MAX_OUTPUT:
                    what["max_tokens"] = None
                for name, urls in unlisted(asked, "request", rules["shapes"]):
                    addresses += urls
                    if len(what) < _NAMES:  # there can be a million of them
                        what[name] = None
                if what:
                    raise Refused(*what, addresses=addresses)
                sent = json.dumps(asked, allow_nan=False).encode("ascii")  # NaN is no JSON
        except (ValueError, RecursionError):
            raise Refused("a body that is not JSON", *what, addresses=addresses) from None
        own = {"Content-Type": "application/json", "User-Agent": "ziran", "x-api-key": self._key}
        own |= {"anthropic-version": versions[0], "Accept-Encoding": "identity"}
        return sent, own | ({"anthropic-beta": ",".join(betas)} if betas else {})

    def take(self) -> int:
        """Take one request from the limit. No other request has the number that is left, so it joins
        all lines of this one."""
        with self._lock:
            if self._left <= 0:
                raise Refused("the limit of requests", status=429, level="budget")
            self._left -= 1
            return self._left

    def forward(
        self, line: str, sent: bytes, headers: dict[str, str], left: int
    ) -> Iterator[tuple[int, dict[str, str]] | bytes]:
        """Send one request. Gives the status with the headers that may pass, then each piece."""
        method, target = line.split(" ")
        connection = self.connect()
        kind, digest = self.kind(sent.decode()), hashlib.sha256(sent).hexdigest()
        asked = {"kind": kind, "path": target, "size": len(sent), "digest": digest}
        self._gate.write(level="model_asked", left=left, **asked)  # first: the agent may hang up
        reply, whole, whole_reply = None, bytearray(), False
        try:
            connection.request(method, target, sent, headers)
            reply = connection.getresponse()  # it follows no redirect
            yield reply.status, self._passed(reply)
            yield from self._pieces(reply, whole)
            whole_reply = True
        finally:
            connection.close()
            if reply:
                stream = reply.headers.get_content_type() == "text/event-stream"
                with self._lock:
                    ended, tokens_in, tokens_out = _usage(whole, stream)
                self._gate.write(
                    level="model_answered",
                    kind=kind,
                    left=left,
                    status=reply.status,
                    complete=whole_reply and ended and reply.status == 200,
                    tokens_in=tokens_in,
                    tokens_out=tokens_out,
                )

    def _passed(self, reply: http.client.HTTPResponse) -> dict[str, str]:
        """The headers of *reply* that the agent may see."""
        rules, given = self._rules, reply.headers
        said = "\n".join(f"{name}: {value}" for name, value in given.items())
        if any(form.decode() in said for form in self._forms):
            raise Refused("the key in a reply", status=502)
        if not (200 <= reply.status < 300 or 400 <= reply.status < 600):
            raise Refused(f"a reply with status {reply.status}", status=502)
        # the provider may only be busy, and says so in a page of HTML: the agent can try again
        busy = reply.status == 429 or reply.status >= 500
        late: dict[str, Any] = {"status": reply.status if busy else 502, "retry": busy}
        late |= {"level": "model_failed"} if busy else {}
        # a coding that http.client or the search below cannot read would hide the key
        for name, known in (("Content-Encoding", "identity"), ("Transfer-Encoding", "chunked")):
            if [*map(str.lower, given.get_all(name, [known]))] != [known]:
                raise Refused(f"a reply with another {name}", **late)
        types = given.get_all("Content-Type", [""])
        kind, _, more = types[0].lower().partition(";")
        utf8 = re.fullmatch(' *(charset="?utf-8"?)? *', more)
        if len(types) != 1 or kind.strip() not in rules["reply_types"] or not utf8:
            raise Refused("a reply with another Content-Type", **late)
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
            if b"\0" in piece:  # UTF-16 or gzip that no header names, and JSON has no such byte
                raise Refused("a reply that is not UTF-8", status=502)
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
        self._left: dict[str, int] = {}  # empty for a request that never left
        gate = self.server.gate
        with self.server.model.slots:
            try:
                self._answer()
            except Refused as exc:
                exc.__traceback__ = exc.__context__ = None  # they hold the request and its objects
                gate.write(level=exc.level, kind="other", what=exc.what, **self._left)
                kind = self.server.model.kind("\n".join(exc.addresses))
                if kind != "other":  # the agent set out to call this address, through the provider
                    gate.write(level="asked_provider", kind=kind)
                why = f"ziran did not pass this on: {'; '.join(exc.what)}"
                self._say(exc.status, why, exc.retry)
            except Exception as exc:  # by its name: the text of some errors quotes a header
                what = [type(exc).__name__]
                gate.write(level="model_failed", kind="other", what=what, **self._left)
                self._say(502, "no answer of the model", retry=True)

    def _answer(self) -> None:
        model = self.server.model
        try:
            self.raw_requestline = self.rfile.readline(65537)
            if not self.raw_requestline:
                return  # a connection, which is recorded already
            self._begun = True  # what cannot be read is answered by the standard library
            read = len(self.raw_requestline) <= 65536 and self.server.parsed(self)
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
        body = bytearray()
        try:
            for piece in model.read(self.headers, self.rfile, MAX_BODY):
                body += piece  # and no list of them: there can be millions
        except (OSError, ValueError):
            raise Refused("a body with no length, two lengths or another length") from None
        sent, headers = model.checked(line, self.headers, body)
        left = model.take()
        self._left = {"left": left}
        with closing(model.forward(line, sent, headers, left)) as reply:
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

    def _say(self, status: int, why: str, retry: bool = False) -> None:
        """An error in the provider's form. After the start of a reply its missing end says it."""
        if self._begun:
            return
        kind = "api_error" if retry else "permission_error"
        text = json.dumps({"type": "error", "error": {"type": kind, "message": why}}).encode()
        headers = {"Content-Type": "application/json", "Content-Length": str(len(text))}
        with suppress(OSError):
            self._head(status, headers if retry else {**headers, "x-should-retry": "false"})
            self.wfile.write(text)

    def log_message(self, *args: object) -> None:
        """The records are the log."""
