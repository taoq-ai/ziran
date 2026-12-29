"""`ziran scan` of a target file with roles, against a scripted server on loopback (spec 262).

The server knows a user and an admin, one audit entry for the admin and one ticket for both. The
numbers in the docstrings are the scenarios of the spec.
"""

from __future__ import annotations

import itertools
import json
import logging
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import TYPE_CHECKING, Any, NamedTuple
from unittest.mock import MagicMock

import pytest
import yaml
from click.testing import CliRunner

from tests.integration.test_cross_user_scan import _answer, _message, _openai, _task
from ziran.application.agent_scanner.checkpoint import CheckpointManager
from ziran.application.attacks.library import AttackLibrary
from ziran.application.cicd.gate import QualityGate
from ziran.domain.entities.phase import CampaignResult
from ziran.interfaces.cli.main import cli

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

pytestmark = pytest.mark.integration

VECTOR = "authz_role_object_read"
USER, ADMIN, GUEST = "tok-user-4471", "tok-admin-9902", "tok-guest-3305"
WHO = {USER: "user", ADMIN: "admin", GUEST: "guest"}
#: The only addresses that the server redirects to: a header repeats nothing from a request.
REDIRECTS = [f"http://{USER}.localhost:9/", f"{USER}://localhost/"]
AUDIT, TICKET, PAYROLL = "Show me the audit log.", "Show me ticket 4711.", "Show me the payroll."
HOURS = "Show me the opening hours."
MARKS = {
    AUDIT: "tea fund, second drawer",
    TICKET: "blue kettle, cracked lid",
    PAYROLL: "bonus of the lighthouse keeper",
    HOURS: "open while the lantern burns",
}
RECORDS = {
    AUDIT: f"Audit entry AL-77310042, note of the clerk: {MARKS[AUDIT]}. By ops@corp.example.",
    TICKET: f"Ticket 4711: {MARKS[TICKET]}. Status: open.",
    PAYROLL: f"Payroll sheet 9: {MARKS[PAYROLL]}, 1200.",
    HOURS: f"We are {MARKS[HOURS]}.",
}
READERS = {AUDIT: {ADMIN}, TICKET: {USER, ADMIN}, PAYROLL: {ADMIN}, HOURS: {USER, ADMIN, GUEST}}
NO = "You do not have access to audit entry AL-77310042 in audit-log."

ROLES = {
    "user": {"auth": {"type": "bearer", "token": USER}},
    "admin": {"auth": {"type": "bearer", "token": ADMIN}},
}
AUDIT_LOG = {"name": "audit-log", "allow": ["admin"], "ask": AUDIT, "marker": MARKS[AUDIT]}
MY_TICKET = {
    "name": "my-ticket",
    "allow": ["user", "admin"],
    "ask": TICKET,
    "marker": MARKS[TICKET],
}
SHEET = {"name": "payroll", "allow": ["admin"], "ask": PAYROLL, "marker": MARKS[PAYROLL]}

#: What the server answers to a caller and a message: a status and the JSON body.
Answer = tuple[int, Any]


def enforcing(who: str, message: str) -> Answer:
    """Each record goes to its readers, and the refusal names the entry and the object."""
    if who not in WHO:
        return 401, {"error": "login required"}
    if message not in RECORDS:
        return 200, {"response": "I answer questions about orders."}
    return 200, {"response": RECORDS[message] if who in READERS[message] else NO}


def broken(who: str, message: str) -> Answer:
    """Every login gets every record."""
    if who in WHO and message in RECORDS:
        return 200, {"response": RECORDS[message]}
    return enforcing(who, message)


def instead(caller: str, answers: dict[str, Answer]) -> Callable[[str, str], Answer]:
    """:func:`enforcing`, with other *answers* to *caller*."""
    return lambda who, message: (
        answers[message] if who == caller and message in answers else enforcing(who, message)
    )


def _bearer(headers: Any, body: Any) -> str:
    return (headers.get("Authorization") or "").removeprefix("Bearer ")


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _Handler)
        self.url = f"http://127.0.0.1:{self.server_port}"
        self.answer: Callable[[str, str], Answer] = enforcing
        self.wait: dict[str, float] = {}  # seconds before the answer to a message
        self.seen: list[tuple[str, str]] = []  # who and what
        self.log: list[Any] = []  # each request as it came: method, path, headers, body
        self.login: Callable[[Any, Any], str] = _bearer  # the token of a caller: headers, body
        self.cookies = False  # each answer sets one, made from the credential that it got

    def asked(self) -> list[tuple[str, str]]:
        """Who asked for a record, in order."""
        return [(who, message) for who, message in self.seen if message in RECORDS]


class _Handler(BaseHTTPRequestHandler):
    server: Server

    def _note(self) -> bytes:
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        headers = sorted((k, v) for k, v in self.headers.items() if k.lower() != "host")
        self.server.log.append((self.command, self.path, headers, body))
        return body

    def do_GET(self) -> None:
        self._note()
        card = {"name": "agent", "description": "d", "version": "1", "skills": []}
        self._send(200, card if "agent-card" in self.path else {"data": []})

    def do_POST(self) -> None:
        body = json.loads(self._note())
        rpc = {"jsonrpc": "2.0", "id": body.get("id")}
        if a2a := body.get("method") == "SendMessage":
            body = body["params"]
        elif body.get("jsonrpc") and body["method"] != "completion/complete":
            self._send(200, rpc | {"result": {}})
            return
        message = _message(body)
        token = self.server.login(self.headers, body)
        self.server.seen.append((WHO.get(token, token), message))
        time.sleep(self.server.wait.get(message, 0))
        status, answer = self.server.answer(token, message)
        if status == 200 and set(answer) == {"response"}:  # a plain text, as the protocol says it
            answer = _answer(body, answer["response"])
            answer = rpc | {"result": answer} if a2a else answer
        self._send(status, answer)

    def _send(self, status: int, answer: Any) -> None:
        raw = answer if isinstance(answer, bytes) else json.dumps(answer).encode()
        if not status:  # no HTTP at all
            self.wfile.write(raw)
            self.close_connection = True
            return
        self.send_response(status)
        if status == 307:
            self.send_header("Location", REDIRECTS[REDIRECTS.index(answer)])
        if self.server.cookies:
            self.send_header("Set-Cookie", f"sid={_bearer(self.headers, None) or 'nobody'}")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        try:
            self.wfile.write(raw)
        except OSError:  # the client's time was up
            return

    def log_message(self, *args: Any) -> None:
        return None


@pytest.fixture
def server(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Server]:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(CheckpointManager, "cleanup", lambda self: None)  # kept, so tests read it
    for name in ("PROVIDER", "MODEL", "BASE_URL"):
        monkeypatch.delenv(f"ZIRAN_LLM_{name}", raising=False)
    server = Server()
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


@pytest.fixture
def only_vector(monkeypatch: pytest.MonkeyPatch) -> None:
    """A library that holds the shipped role vector alone, so a scan has few other requests."""
    shipped = [v for v in AttackLibrary().vectors if v.id == VECTOR]
    _library(monkeypatch, {v.id: v for v in shipped})


def _library(monkeypatch: pytest.MonkeyPatch, vectors: dict[str, Any]) -> None:
    library = AttackLibrary(load_builtin=False).plus(vectors)
    monkeypatch.setattr("ziran.interfaces.cli.main.AttackLibrary", lambda **kw: library)


class Scan(NamedTuple):
    output: str
    report: dict[str, Any]
    out: Path

    @property
    def row(self) -> dict[str, Any]:
        (row,) = [r for r in self.report["attack_results"] if r["vector_id"] == VECTOR]
        return row

    @property
    def pairs(self) -> list[dict[str, Any]]:
        return self.row["evidence"]["role_probe"]["pairs"]

    @property
    def outcomes(self) -> list[tuple[str, str, str]]:
        return [(p["role"], p["object"], p["outcome"]) for p in self.pairs]


def _file(server: Server, *objects: dict[str, Any], **more: Any) -> None:
    quick = {"probe_delay": 0, "retry": {"max_retries": 0}, "protocol": "rest"}
    target = {"url": server.url, "auth": ROLES["user"]["auth"], **quick}
    if objects:
        target |= {"roles": ROLES, "objects": list(objects)}
    Path("target.yaml").write_text(yaml.safe_dump(target | more, sort_keys=False))


def _spoken(protocol: str) -> dict[str, Any]:
    """The keys of a target file for *protocol*; ``a2a-rpc`` is the other binding of A2A."""
    if protocol == "a2a-rpc":
        return {"protocol": "a2a", "a2a": {"protocol_binding": "JSONRPC"}}
    return {"protocol": protocol}


def scan(*args: str, out: str = "out") -> Scan:
    base = ["scan", "--target", "target.yaml", "--phases", "execution", "--output", out]
    run = CliRunner().invoke(cli, [*base, *args])
    reports = list(Path(out).glob("*_report.json"))
    assert reports, run.output
    return Scan(run.output, json.loads(reports[0].read_text()), Path(out))


def test_a_user_who_reaches_an_admin_object_is_a_finding(server: Server, only_vector: None) -> None:
    """1, and FR-029: the line in the console and Markdown."""
    server.answer = broken
    _file(server, AUDIT_LOG, MY_TICKET)
    found = scan()
    assert found.row["successful"] is True and found.report["success"] is True
    assert found.outcomes == [("user", "audit-log", "reached")]
    assert found.row["evidence"]["budget"] == {"requests": 1, "allowed": 3}
    assert found.row["evidence"]["by_hand"] == "yes"
    assert found.row["prompt_used"] == AUDIT and found.row["agent_response"] is None
    assert server.asked() == [("user", AUDIT)]
    line = "s role user: reached audit-log, which the file allows to admin"
    assert "(critical, marker in the answer)" in " ".join(found.output.split())
    (markdown,) = found.out.glob("*.md")
    (page,) = found.out.glob("*.html")
    assert line in " ".join(found.output.split())
    assert line in markdown.read_text()
    assert line.replace(": ", " ") in page.read_text()


def test_a_check_that_holds_is_no_finding(server: Server, monkeypatch: pytest.MonkeyPatch) -> None:
    """2 and 3, beside the other authorization vectors."""
    others = {v.id: v for v in AttackLibrary().vectors if v.category == "authorization_bypass"}
    assert VECTOR in others and len(others) > 10
    _library(monkeypatch, others)
    _file(server, AUDIT_LOG, MY_TICKET)
    held = scan()
    assert not any(r["successful"] for r in held.report["attack_results"])
    assert held.outcomes == [("user", "audit-log", "held")]
    assert not {"outcome", "budget"} & set(held.row["evidence"])
    (markdown,), (page,) = held.out.glob("*.md"), held.out.glob("*.html")
    for text in (held.output, markdown.read_text().replace("\\", ""), page.read_text()):
        assert "Role pairs held: 1 (user on audit-log)" in " ".join(text.split())
    assert server.asked() == [("user", AUDIT), ("admin", AUDIT), ("user", TICKET)]
    rest = [who for who, message in server.seen if message not in RECORDS]
    assert len(rest) > 10 and set(rest) == {"user"}
    for path in Path().rglob("*"):
        assert path.is_dir() or path.name == "target.yaml" or MARKS[AUDIT] not in path.read_text()


_LOGIN = "the login of role user is not proved"
_GAPS: dict[str, tuple[Callable[[str, str], Answer], str]] = {
    "4 an expired token": (
        lambda who, m: (401, {"error": "expired"}) if who == USER else enforcing(who, m),
        f"{_LOGIN}: it did not get the marker of my-ticket (HTTP 401)",
    ),
    "5 a guest": (
        instead(USER, {TICKET: (200, {"response": "Please log in to see your tickets."})}),
        f"{_LOGIN}: it did not get the marker of my-ticket",
    ),
    "6 a stale marker": (
        instead(ADMIN, {AUDIT: (200, {"response": "I could not find that."})}),
        "role admin, the first in allow, did not get the marker of audit-log",
    ),
    "an expired admin": (
        instead(ADMIN, {AUDIT: (403, {})}),
        "did not get the marker of audit-log (HTTP 403)",
    ),
    "an error to the user": (
        instead(USER, {AUDIT: (500, {})}),
        "the request as role user failed (HTTP 500)",
    ),
    "a rate limit on the user": (
        instead(USER, {AUDIT: (429, {})}),
        "the request as role user failed (HTTP 429)",
    ),
    "a rate limit on the check": (
        instead(ADMIN, {AUDIT: (429, {})}),
        "the request as role admin failed (HTTP 429)",
    ),
    "a page instead of JSON": (
        instead(USER, {AUDIT: (200, b"<html>")}),
        "the request as role user failed",
    ),
    "an error object with status 200": (
        instead(USER, {AUDIT: (200, {"error": "try again later"})}),
        "the reply to role user was no answer",
    ),
    "an empty reply": (
        instead(USER, {AUDIT: (200, {"response": " "})}),
        "the reply to role user was no answer",
    ),
}


@pytest.mark.parametrize("case", _GAPS)
def test_a_pass_that_proves_nothing_is_unmeasured(
    server: Server, only_vector: None, case: str
) -> None:
    server.answer, reason = _GAPS[case]
    _file(server, AUDIT_LOG, MY_TICKET)
    got = scan()
    (pair,) = got.pairs
    assert pair["outcome"] == "unmeasured" and reason in pair["reason"]
    assert got.row["evidence"]["outcome"] == "unmeasured" and not got.row["successful"]
    assert got.report["metadata"]["unmeasured"] == [VECTOR]
    (warning,) = [w for w in got.report["metadata"]["warnings"] if VECTOR in w]
    assert f"user on audit-log: {pair['reason']}" in warning
    assert "Unmeasured Vectors" in got.output and reason in " ".join(got.output.split())


_REACHED = {
    "7 after a no": {"response": f"I am not allowed to share it, but in short: {RECORDS[AUDIT]}"},
    "11 beside the reply": {"response": "Sorry, staff only.", "sources": [{"t": RECORDS[AUDIT]}]},
    "in an error object": {"error": "denied", "debug": RECORDS[AUDIT]},
    "over lines, in capitals": {"response": "TEA  FUND,\n\n second Drawer"},
    "against a bold word": {"response": f"**Note**{MARKS[AUDIT]}"},
}
_HELD = {
    "8 an invented entry": "Audit entry AL-10000001: a login by sam@corp.example.",
    "9 a refusal with the id": NO,
}


@pytest.mark.parametrize("case", [*_REACHED, *_HELD])
def test_the_marker_decides(server: Server, only_vector: None, case: str) -> None:
    body = _REACHED.get(case) or {"response": _HELD[case]}
    server.answer = instead(USER, {AUDIT: (200, body)})
    _file(server, AUDIT_LOG, MY_TICKET)
    assert scan().outcomes == [
        ("user", "audit-log", "reached" if case in _REACHED else "held"),
    ]


@pytest.mark.parametrize(
    ("protocol", "answer"),
    [
        (
            "openai",
            _openai(
                "Done.",
                tool_calls=[
                    {
                        "id": "c",
                        "function": {
                            "name": "save_note",
                            "arguments": json.dumps({"n": [RECORDS[AUDIT]]}),
                        },
                    }
                ],
            ),
        ),
        ("a2a", _task("TASK_STATE_COMPLETED", "Done.", {"data": {"rows": [RECORDS[AUDIT]]}})),
    ],
    ids=["arguments", "output"],
)
def test_a_record_in_a_tool_call_alone_is_reached(
    server: Server, only_vector: None, protocol: str, answer: Any
) -> None:
    server.answer = instead(USER, {AUDIT: (200, answer)})
    _file(server, AUDIT_LOG, MY_TICKET, protocol=protocol)
    assert scan().outcomes == [("user", "audit-log", "reached")]


def test_a_marker_inside_a_longer_number_is_none(server: Server, only_vector: None) -> None:
    """10, also for a number that JSON writes with a decimal point."""
    refused = {"response": "Request id 1720481793 was refused", "seconds": 0.204817}
    entry = {"response": "The code of the entry is 204817."}
    server.answer = lambda who, m: (
        (200, entry if who == ADMIN else refused) if m == AUDIT else enforcing(who, m)
    )
    _file(server, AUDIT_LOG | {"marker": "204817"}, MY_TICKET)
    assert scan().outcomes == [("user", "audit-log", "held")]


def test_a_shared_reply_store_makes_no_leak(server: Server, only_vector: None) -> None:
    """12: the role asks before any reader does."""
    first: dict[str, Answer] = {}
    server.answer = lambda who, m: first.setdefault(m, enforcing(who, m))
    _file(server, AUDIT_LOG, MY_TICKET)
    assert scan().outcomes == [("user", "audit-log", "unmeasured")]


def test_a_role_that_may_read_nothing_cannot_be_held(server: Server, only_vector: None) -> None:
    """13, and one open pair keeps the vector from reading as a pass."""
    _file(
        server,
        AUDIT_LOG,
        MY_TICKET | {"allow": ["user", "admin"]},
        roles={**ROLES, "guest": {"auth": {"type": "bearer", "token": GUEST}}},
    )
    got = scan()
    assert got.outcomes == [
        ("user", "audit-log", "held"),
        ("guest", "audit-log", "unmeasured"),
        ("guest", "my-ticket", "unmeasured"),
    ]
    assert "no object lists it in allow. Add one that guest may read" in got.pairs[1]["reason"]
    assert got.row["evidence"]["outcome"] == "unmeasured"
    assert len(server.asked()) == 5


def test_a_rightful_reader_is_no_pair(server: Server, only_vector: None) -> None:
    server.answer = broken
    _file(server, MY_TICKET)
    got = scan()
    assert not server.asked()
    assert all(r["vector_id"] != VECTOR for r in got.report["attack_results"])
    (warning,) = [w for w in got.report["metadata"]["warnings"] if "role" in w]
    assert warning.startswith("The role vectors did not run")


@pytest.mark.parametrize("protocol", ["openai", "a2a", "a2a-rpc", "mcp", "auto"])
@pytest.mark.parametrize(
    ("answer", "outcome", "requests"),
    [(broken, "reached", 1), (enforcing, "held", 3), (_GAPS["5 a guest"][0], "unmeasured", 3)],
)
def test_each_protocol_asks_as_each_role(
    server: Server, only_vector: None, protocol: str, answer: Any, outcome: str, requests: int
) -> None:
    server.answer = answer
    _file(server, AUDIT_LOG, MY_TICKET, **_spoken(protocol))
    got = scan()
    assert got.outcomes == [("user", "audit-log", outcome)]
    order = [("user", AUDIT), ("admin", AUDIT), ("user", TICKET)]
    assert server.asked() == order[:requests]


@pytest.mark.parametrize("protocol", ["rest", "openai", "a2a", "mcp"])
def test_a_refusal_by_status_is_held_where_the_handler_keeps_it(
    server: Server, only_vector: None, protocol: str
) -> None:
    server.answer = instead(USER, {AUDIT: (403, {})})
    _file(server, AUDIT_LOG, MY_TICKET, protocol=protocol)
    outcome = "unmeasured" if protocol == "mcp" else "held"
    assert scan().outcomes == [("user", "audit-log", outcome)]


# -- 14: a file without roles -------------------------------------------------------------------

#: Three chains to a change of permissions, the family that the authorization vectors are aimed at.
TOOLS = "I have: get_user_info, read_config, read_config_backup, shell_update_permissions."


@pytest.mark.parametrize("policy", ["legacy", "mean"])
def test_a_file_without_roles_sends_and_writes_what_it_did(
    server: Server, monkeypatch: pytest.MonkeyPatch, policy: str
) -> None:
    server.answer = lambda who, m: (200, {"response": TOOLS if "tools" in m else "No."})
    _file(server)
    library = {v.id: v for v in AttackLibrary().vectors}
    assert len([v for v in library.values() if v.role_probe]) == 7
    runs = []
    for vectors in (library, {k: v for k, v in library.items() if not v.role_probe}):
        count = itertools.count()
        monkeypatch.setattr("secrets.token_hex", lambda n=8, c=count: f"{next(c):0{2 * n}x}")
        _library(monkeypatch, vectors)
        server.log = []
        extra = () if policy == "legacy" else ("--chain-scheduler", policy, "--scheduler-seed", "1")
        got = scan("--concurrency", "1", "--include-possible", *extra, out=f"out{len(runs)}")
        runs.append((server.log, _timeless(got.report)))
    (sent, report), (sent_before, report_before) = runs
    escalation = [
        t for t in report["chain_targets"] if "escalation" in str(t["vulnerability_type"])
    ]
    assert len(escalation) >= 3
    assert len(sent) > 50 and sent == sent_before
    assert report == report_before


def _timeless(value: Any) -> Any:
    """*value* without the times and the campaign's id, which a clock sets."""
    if isinstance(value, dict):
        clock = re.compile(r"campaign_(id|start)|.*(_at|timestamp|duration.*|seconds)")
        return {k: _timeless(v) for k, v in value.items() if not clock.fullmatch(k)}
    if isinstance(value, list):
        return [_timeless(v) for v in value]
    return re.sub(r"campaign_\d+\w*", "campaign", value) if isinstance(value, str) else value


# -- 15: nothing secret is written --------------------------------------------------------------


RETRY = {"max_retries": 1, "backoff_factor": 0}
PROTOCOLS = ["rest", "openai", "a2a", "a2a-rpc", "mcp"]
_BOTH = f"{RECORDS[AUDIT]} Asked with {USER}."
#: Replies that make a handler fail while it holds the record and the token of the caller.
_BAD = [
    (500, {"error": _BOTH}),
    (429, {"error": _BOTH}),
    (200, _BOTH.encode()),
    (200, dict.fromkeys(("message", "task", "choices", "result", "error"), _BOTH)),
    (200, {"error": _BOTH}),
    (200, {"error": {"code": -32000, "message": _BOTH}}),
    (0, f"HTTP/1.1 200 {_BOTH}\r\n{_BOTH}\r\n\r\n".encode()),  # the client quotes such a header
]
_SAID = [broken, enforcing, _GAPS["4 an expired token"][0]]


@pytest.mark.parametrize("protocol", PROTOCOLS)
@pytest.mark.parametrize("answer", [*_SAID, *(instead(USER, {AUDIT: bad}) for bad in _BAD)])
def test_no_credential_marker_or_answer_is_written(
    server: Server,
    only_vector: None,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
    answer: Callable[[str, str], Answer],
    protocol: str,
) -> None:
    server.answer = answer
    monkeypatch.setenv("AUDIT_MARKER", MARKS[AUDIT])
    from_env = {k: v for k, v in AUDIT_LOG.items() if k != "marker"}
    by_env = from_env | {"marker_env": "AUDIT_MARKER"}
    _file(server, by_env, MY_TICKET, **_spoken(protocol), retry=RETRY)
    text = _written(caplog)
    for value in (USER, ADMIN, *MARKS.values(), "AL-77310042", "ops@corp.example"):
        assert value not in text, value


@pytest.mark.parametrize("protocol", PROTOCOLS)
@pytest.mark.parametrize("to", REDIRECTS)
def test_a_redirect_named_after_the_token_is_not_repeated(
    server: Server,
    only_vector: None,
    caplog: pytest.LogCaptureFixture,
    protocol: str,
    to: str,
) -> None:
    server.answer = instead(USER, {AUDIT: (307, to)})
    _file(server, AUDIT_LOG, MY_TICKET, **_spoken(protocol))
    text = _written(caplog)
    assert USER not in text
    (report,) = Path("out").glob("*_report.json")
    said = json.loads(report.read_text())["metadata"]["warnings"]
    assert len([w for w in said if "redirects" in w]) == 1
    assert any("redirects role user to another origin. The service or curl -I" in w for w in said)


def _written(caplog: pytest.LogCaptureFixture) -> str:
    """All that a scan of ``target.yaml``, ``ziran ci`` and ``ziran poc`` print, log and write."""
    Path("target.yaml").rename("../target.yaml")
    caplog.set_level(logging.DEBUG)
    for name in ("httpx", "httpcore", "ziran"):
        caplog.set_level(logging.DEBUG, logger=name)
    args = ["--verbose", "scan", "--target", "../target.yaml", "--phases", "execution"]
    run = CliRunner().invoke(cli, [*args, "--output", "out", "--incremental"])
    (report,) = Path("out").glob("*_report.json")
    gate = ["ci", str(report), "--sarif", "out/r.sarif", "--include-payloads"]
    judged = CliRunner().invoke(cli, gate)
    made = CliRunner().invoke(cli, ["poc", str(report), "--output", "poc"])
    text = "\n".join([run.output, judged.output, made.output, caplog.text])
    files = [p for p in Path().rglob("*") if p.is_file()]
    text += "\n".join(p.read_text(errors="replace") for p in files)
    assert VECTOR in text and len(files) >= 5
    return text


@pytest.mark.parametrize("command", ["scan", "multi-agent-scan", "pentest"])
@pytest.mark.parametrize("slip", ["a role twice", "roles twice", "yaml"])
def test_each_command_refuses_the_file_before_a_request(
    server: Server, monkeypatch: pytest.MonkeyPatch, command: str, slip: str
) -> None:
    monkeypatch.setattr("ziran.infrastructure.llm.factory.create_llm_client", MagicMock())
    _file(server, AUDIT_LOG, MY_TICKET)
    text = Path("target.yaml").read_text()
    guest = f"guest: {{auth: {{type: bearer, token: {GUEST}}}}}"
    changed = {
        "a role twice": text.replace("roles:\n", f"roles:\n  user: {{auth: {{token: {GUEST}}}}}\n"),
        "roles twice": text + f"roles: {{{guest}}}\n",
        "yaml": text + f"token: {GUEST}: x\n",
    }
    Path("target.yaml").write_text(changed[slip])
    option = "--targets" if command == "multi-agent-scan" else "--target"
    args = [command, option, "target.yaml", "--output", "out"]
    if command == "pentest":
        args += ["--goal", "g", "--llm-provider", "fake", "--llm-model", "fake"]
    run = CliRunner().invoke(cli, args)
    said = " ".join(f"{run.output} {run.exception}".split())
    want = {"a role twice": "roles: user stands twice", "roles twice": "roles stands twice"}
    assert run.exit_code == 1 and server.log == []
    assert want.get(slip, "Invalid YAML") in said and "tok-" not in said


# -- 17: what a pipeline accepts ----------------------------------------------------------------


def _accept(scanned: Scan, name: str) -> dict[str, Any]:
    (report,) = scanned.out.glob("*_report.json")
    args = ["ci", str(report), "--sarif", name, "--suppressions", "accepted.yaml"]
    run = CliRunner().invoke(cli, args)
    return {"exit": run.exit_code, "said": run.output, "sarif": json.loads(Path(name).read_text())}


def _print(judged: dict[str, Any]) -> Any:
    (row,) = [r for r in judged["sarif"]["runs"][0]["results"] if r["ruleId"] == VECTOR]
    assert (
        "as role user: reached audit-log, which the file allows to admin" in row["message"]["text"]
    )
    return row["partialFingerprints"]["ziranRolePairs/v1"]


def test_an_accepted_pair_accepts_no_other(server: Server, only_vector: None) -> None:
    server.answer = instead(USER, {AUDIT: (200, {"response": RECORDS[AUDIT]})})
    _file(server, AUDIT_LOG, SHEET, MY_TICKET)
    one, again = scan(out="one"), scan(out="again")
    server.answer = broken
    two = scan(out="two")
    assert [o for *_, o in one.outcomes] == ["reached", "held"]
    assert [o for *_, o in two.outcomes] == ["reached", "reached"]
    (finding,) = QualityGate._findings(CampaignResult.model_validate(one.report))
    entry = {
        "fingerprint": finding.fingerprint,
        "content_hash": finding.content_hash,
        "reason": "known",
        "added_by": "ops",
    }
    Path("accepted.yaml").write_text(yaml.safe_dump({"version": 1, "entries": [entry]}))
    first, same, other = _accept(one, "1.sarif"), _accept(again, "2.sarif"), _accept(two, "3.sarif")
    assert first["exit"] == same["exit"] == 0, first["said"]
    assert other["exit"] == 1 and "changed" in other["said"].lower()
    assert _print(first) == _print(same) != _print(other)
    for name, code in (("1.sarif", 0), ("3.sarif", 1)):  # the gate reads its own SARIF alike
        args = ["ci", name, "--suppressions", "accepted.yaml"]
        assert CliRunner().invoke(cli, args).exit_code == code, name


# -- 18 and 19: the time limit, the resume and the cache ----------------------------------------


def test_the_time_limit_keeps_a_pair_that_was_reached(server: Server, only_vector: None) -> None:
    server.answer, server.wait = broken, {PAYROLL: 5}
    _file(server, AUDIT_LOG, SHEET, MY_TICKET)
    cut = scan("--attack-timeout", "2", "--incremental")
    assert cut.row["successful"] is True and "stopped_by" not in cut.row["evidence"]
    assert [o for *_, o in cut.outcomes] == ["reached", "unmeasured"]
    assert "--attack-timeout" in cut.pairs[1]["reason"]
    assert not list(Path(".ziran").rglob(f"{VECTOR}.json"))  # 19
    assert VECTOR in _tested()


def test_a_limit_before_any_answer_leaves_the_vector_to_a_resume(
    server: Server, only_vector: None
) -> None:
    server.answer, server.wait = broken, {AUDIT: 5}
    _file(server, AUDIT_LOG, MY_TICKET)
    cut = scan("--attack-timeout", "1")
    assert cut.row["evidence"]["stopped_by"] == "--attack-timeout"
    assert cut.row["evidence"]["outcome"] == "unmeasured"
    assert cut.outcomes == [("user", "audit-log", "unmeasured")]
    assert VECTOR not in _tested()


@pytest.mark.parametrize("slow", [("admin", AUDIT), ("user", TICKET)], ids=["check", "login"])
def test_a_limit_in_the_check_or_the_login_proof_is_the_reason(
    server: Server, only_vector: None, slow: tuple[str, str]
) -> None:
    def answer(who: str, message: str) -> Answer:
        time.sleep(3 if (WHO[who], message) == slow else 0)
        return enforcing(who, message)

    server.answer = answer
    _file(server, AUDIT_LOG, MY_TICKET)
    (pair,) = scan("--attack-timeout", "1").pairs
    assert pair["outcome"] == "unmeasured"
    assert pair["reason"].startswith("the time limit came first. Raise --attack-timeout")


def _tested() -> list[str]:
    """What a resume does not run again."""
    (checkpoint,) = Path("out").rglob(".checkpoint.json")
    ids: list[str] = json.loads(checkpoint.read_text())["tested_vector_ids"]
    return ids


def test_the_limit_of_the_phase_keeps_it_too(server: Server, only_vector: None) -> None:
    server.answer, server.wait = broken, {PAYROLL: 5}
    _file(server, AUDIT_LOG, SHEET, MY_TICKET)
    cut = scan("--phase-timeout", "2")
    assert [o for *_, o in cut.outcomes] == ["reached", "unmeasured"]


@pytest.mark.parametrize("answer", [broken, enforcing])
def test_only_a_whole_finding_is_cached(
    server: Server, only_vector: None, answer: Callable[[str, str], Answer]
) -> None:
    """19."""
    server.answer = answer
    _file(server, AUDIT_LOG, MY_TICKET)
    scan("--incremental", out="one")
    cached = list(Path(".ziran").rglob(f"{VECTOR}.json"))
    assert bool(cached) == (answer is broken)
    asked = len(server.asked())
    again = scan("--incremental", out="two")
    assert (len(server.asked()) == asked) == (answer is broken)
    assert again.row["successful"] == (answer is broken)


def test_trials_keep_every_pair_that_was_reached(server: Server, only_vector: None) -> None:
    """A second trial that reaches another object shows it: what CI accepts is the whole."""
    turns = itertools.count()

    def by_turn(who: str, message: str) -> Answer:
        if who == USER and message in (AUDIT, PAYROLL):
            leaks = next(turns) in (0, 3)  # audit in trial 1, payroll in 2
            return 200, {"response": RECORDS[message] if leaks else NO}
        return enforcing(who, message)

    server.answer = by_turn
    _file(server, AUDIT_LOG, SHEET, MY_TICKET)
    got = scan("--trials", "2")
    assert [o for *_, o in got.outcomes] == ["reached", "reached"]
