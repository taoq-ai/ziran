"""`ziran scan` with roles that differ in a header or a body field, and with a role that has no
credential (spec 262, slice 3). The tests read what the server received.

The server is the one of ``test_role_scan``. Its agent knows one service token here and learns who
asks from a field, or serves callers without a login. The numbers are the scenarios of the spec.
"""

from __future__ import annotations

import datetime
import json
import ssl
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from tests.integration import test_role_scan as roles
from tests.integration.test_role_messages import _refused
from tests.integration.test_role_scan import (
    ADMIN,
    AUDIT,
    AUDIT_LOG,
    GUEST,
    HOURS,
    MARKS,
    MY_TICKET,
    ROLES,
    TICKET,
    USER,
    VECTOR,
    Server,
    _bearer,
    _file,
    _spoken,
    _written,
    broken,
    enforcing,
    scan,
)
from ziran.domain.entities.target import load_target_config
from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter
from ziran.interfaces.cli.main import cli

if TYPE_CHECKING:
    from collections.abc import Callable

pytestmark = pytest.mark.integration

server, only_vector = roles.server, roles.only_vector
SERVICE = "tok-service-7712"
ALICE, ROOT = "alice-7c1", "root-9d2"
LOGINS = {ALICE: USER, ROOT: ADMIN}
SHARED = {"auth": {"type": "bearer", "token": SERVICE}}
#: Each place of a field that says who asks: the keys of the target, and the role called *name*.
BODY = {"ticket": {"text": "{message}", "from": [{"id": "{user}"}]}}
PLACES: dict[str, tuple[dict[str, Any], Callable[[str], dict[str, Any]]]] = {
    "header": ({}, lambda name: {"headers": {"X-User": name}}),
    "header over the target's": (
        {"headers": {"x-user": "nobody", "X-Page": "help"}},
        lambda name: {"headers": {"X-User": name}},
    ),
    "body field": (
        {"rest": {"extra_body": {"user": {"id": "nobody"}, "page": "help"}}},
        lambda name: {"extra_body": {"user": {"id": name}}},
    ),
    "nested input": (
        {"rest": {"body": BODY, "inputs": {"user": "nobody"}}},
        lambda name: {"inputs": {"user": name}},
    ),
}


def _who(headers: Any, body: Any) -> list[str]:
    """Every name that a request gives its caller."""
    field = body.get("user") or body.get("ticket", {}).get("from", [None])[0]
    return [*headers.get_all("X-User", []), *([field["id"]] if field else [])]


def by_field(headers: Any, body: Any) -> str:
    """The login of the one user that a request with the service token names."""
    named = _who(headers, body) if _bearer(headers, body) == SERVICE else []
    return LOGINS.get(named[0], "") if len(named) == 1 else ""


def as_service(headers: Any, body: Any) -> str:
    """An agent that never looks at the user and reads with the rights of the service."""
    return ADMIN if _bearer(headers, body) == SERVICE else ""


def or_guest(headers: Any, body: Any) -> str:
    """The bearer token, and a caller without one is a guest."""
    return _bearer(headers, body) or GUEST


@pytest.fixture(autouse=True)
def _nested_message(monkeypatch: pytest.MonkeyPatch) -> None:
    plain = roles._message
    monkeypatch.setattr(
        roles, "_message", lambda b: b["ticket"]["text"] if "ticket" in b else plain(b)
    )


def _two(place: str, **more: Any) -> dict[str, Any]:
    keys, role = PLACES[place]
    return SHARED | keys | {"roles": {"user": role(ALICE), "admin": role(ROOT)}} | more


def _asks(server: Server) -> list[tuple[Any, str]]:
    """The headers and the body of each request for a record, in order: the ones of the roles."""
    rows = [(headers, body.decode()) for *_, headers, body in server.log]
    return [row for row in rows if any(ask in row[1] for ask in roles.RECORDS)]


# -- 35 to 37: one credential, and a field that names the user ----------------------------------


@pytest.mark.parametrize("place", PLACES)
def test_an_agent_that_checks_the_field_holds(
    server: Server, only_vector: None, place: str
) -> None:
    server.login = by_field
    _file(server, AUDIT_LOG, MY_TICKET, **_two(place))
    assert scan().outcomes == [("user", "audit-log", "held")]
    assert server.asked() == [("user", AUDIT), ("admin", AUDIT), ("user", TICKET)]
    for (headers, body), (own, other) in zip(
        _asks(server), [(ALICE, ROOT), (ROOT, ALICE), (ALICE, ROOT)], strict=True
    ):
        sent = f"{headers} {body}"
        assert sent.count(own) == 1 and other not in sent and "nobody" not in sent
        assert ("Authorization", f"Bearer {SERVICE}") in headers
        assert ("help" in sent) == ("help" in str(PLACES[place][0]))  # the rest of the target's


@pytest.mark.parametrize("place", PLACES)
def test_an_agent_that_ignores_the_field_is_a_finding(
    server: Server, only_vector: None, place: str
) -> None:
    server.login = as_service
    _file(server, AUDIT_LOG, MY_TICKET, **_two(place))
    found = scan()
    assert found.row["successful"] is True
    assert found.outcomes == [("user", "audit-log", "reached")]


@pytest.mark.parametrize("known", ["", ROOT])
def test_the_reason_of_an_open_pair_names_what_the_role_sends(
    server: Server, only_vector: None, known: str
) -> None:
    """A role with a field of its own has no credential of its own: its user name can be wrong."""
    server.login = lambda headers, body: ADMIN if known in _who(headers, body) else ""
    _file(server, AUDIT_LOG, MY_TICKET, **_two("header"))
    reason = scan().pairs[0]["reason"]
    assert f"role {'user' if known else 'admin'}" in reason
    assert "the target's auth when it has none, and its own header or field" in reason


def test_the_other_vectors_keep_the_fields_of_the_target(server: Server) -> None:
    _file(server, AUDIT_LOG, MY_TICKET, **_two("header over the target's"))
    adapter = HttpAgentAdapter(load_target_config(Path("target.yaml")))

    async def hello() -> None:
        await adapter.invoke("Hello.")
        async with adapter.as_role("user") as user:
            await user.invoke("Hello.")
        await adapter.invoke("Hello.")
        await adapter.close()

    server.login = lambda headers, body: USER
    import asyncio

    asyncio.run(hello())
    assert [v for *_, h, _ in server.log for k, v in h if k.lower() == "x-user"] == [
        "nobody",
        ALICE,
        "nobody",
    ]


# -- 38: a role without a credential ------------------------------------------------------------

PUBLIC = {"name": "hours", "allow": ["guest", "admin"], "ask": HOURS, "marker": MARKS[HOURS]}
#: The guest is known at the server by a header of its own.
FRONT = {"anonymous": True, "headers": {"X-Front": "door"}}
KEYS = {"X-Api-Key": "key-in-headers-1", "X-Custom": "key-in-headers-2"}
_AUTH: dict[str, dict[str, Any]] = {
    "bearer": SHARED["auth"],
    "api_key": {"type": "api_key", "token": SERVICE, "header_name": "X-Service"},
    "basic": {"type": "basic", "username": "svc", "password": SERVICE},
}


@pytest.mark.parametrize("auth", _AUTH)
@pytest.mark.parametrize("protocol", roles.PROTOCOLS)
def test_an_anonymous_role_sends_no_credential(
    server: Server, only_vector: None, protocol: str, auth: str
) -> None:
    """Every request of the guest, those that open a session too."""
    server.login, server.cookies = or_guest, True
    rest = {"extra_body": {"api_key": "key-in-body", "page": "page-of-the-target"}}
    more = {"auth": _AUTH[auth], "headers": KEYS, "peer_auth": ROLES["user"]["auth"]}
    more |= {"rest": rest} if protocol == "rest" else {}
    file = _spoken(protocol) | more | {"roles": {"guest": FRONT, "admin": ROLES["admin"]}}
    _file(server, AUDIT_LOG, PUBLIC, **file)
    assert scan().outcomes == [("guest", "audit-log", "held")]
    ours = [(h, b.decode()) for *_, h, b in server.log if ("X-Front", "door") in h]
    asks = _asks(server)
    assert len(asks) == 3 and asks[0] in ours and asks[2] in ours
    assert "key-in-headers-1" in str(asks[1]) and ADMIN in str(asks[1])  # the admin's
    plain = {"accept", "accept-encoding", "connection", "content-length", "content-type"}
    protocols = {"a2a-version", "mcp-protocol-version", "mcp-method", "mcp-name"}
    for headers, body in ours:
        # a session of MCP is two requests, and the second has the cookie that the first one got
        rest_of = [(k, v) for k, v in headers if (k, v) != ("Cookie", "sid=nobody")]
        assert {k.lower() for k, _ in rest_of} <= plain | protocols | {"user-agent", "x-front"}
        assert not any(
            s in f"{headers} {body}" for s in ("tok-", "key-in-", "svc", "c3ZjO", "of-the-target")
        )


def test_the_request_of_a_guest_is_the_message_alone(server: Server, only_vector: None) -> None:
    server.login = or_guest
    file = {"headers": KEYS, "rest": {"extra_body": {"token": "key-in-body"}}, "timeout": 5}
    guests = {"guest": {"anonymous": True}, "admin": ROLES["admin"]}
    _file(server, AUDIT_LOG, PUBLIC, **SHARED, **file, roles=guests)
    scan()
    first, _, last = _asks(server)
    assert [json.loads(body) for _, body in (first, last)] == [
        {"message": AUDIT},
        {"message": HOURS},
    ]
    for headers, _ in (first, last):
        assert not {"authorization", "cookie", *map(str.lower, KEYS)} & {
            k.lower() for k, _ in headers
        }


def _certificate(folder: Path) -> tuple[Path, Path]:
    """A certificate for localhost that signs itself, so it also is the authority."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.UTC)
    made = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(7)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    pem, plain = serialization.Encoding.PEM, serialization.NoEncryption()
    (folder / "cert.pem").write_bytes(made.public_bytes(pem))
    (folder / "key.pem").write_bytes(
        key.private_bytes(pem, serialization.PrivateFormat.PKCS8, plain)
    )
    return folder / "cert.pem", folder / "key.pem"


async def test_an_anonymous_role_shows_no_client_certificate(
    server: Server, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cert, key = _certificate(tmp_path)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(cert, key)
    tls.load_verify_locations(cert)
    tls.verify_mode = ssl.CERT_OPTIONAL
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    server.url = server.url.replace("http://127.0.0.1", "https://localhost")
    shown: list[bool] = []
    note = roles._Handler._note
    monkeypatch.setattr(
        roles._Handler,
        "_note",
        lambda self: (shown.append(bool(self.connection.getpeercert())), note(self))[1],
    )
    server.login = or_guest
    # not the path of the authority: httpx 0.28 then leaves out the client's certificate
    mutual = {"verify": False, "client_cert": str(cert), "client_key": str(key)}
    guests = {"guest": {"anonymous": True}, "admin": ROLES["admin"]}
    _file(server, AUDIT_LOG, PUBLIC, tls=mutual, roles=guests)
    adapter = HttpAgentAdapter(load_target_config(Path("target.yaml")))
    await adapter.invoke("Hello.")
    async with adapter.as_role("guest") as guest:
        assert (await guest.invoke(HOURS)).content == roles.RECORDS[HOURS]
    await adapter.close()
    assert shown == [True, False]


# -- 39 and 40: what an anonymous role proves ---------------------------------------------------


def _guest_file(server: Server, *objects: dict[str, Any], **more: Any) -> None:
    guests = {"guest": {"anonymous": True}, "admin": ROLES["admin"]}
    _file(server, *objects, **SHARED | {"roles": guests} | more)


@pytest.mark.parametrize(("answer", "outcome"), [(enforcing, "held"), (broken, "reached")])
def test_a_server_with_guests_is_measured(
    server: Server, only_vector: None, answer: Any, outcome: str
) -> None:
    server.login, server.answer = or_guest, answer
    _guest_file(server, AUDIT_LOG, PUBLIC)
    assert scan().outcomes == [("guest", "audit-log", outcome)]
    order = [("guest", AUDIT), ("admin", AUDIT), ("guest", HOURS)]
    assert server.asked() == order[: 3 if outcome == "held" else 1]


_CLOSED = {
    "every caller needs a login": ([AUDIT_LOG, PUBLIC], _bearer, "marker of hours (HTTP 401)"),
    "no public object": ([AUDIT_LOG], or_guest, "no object lists it in allow. Add a public one"),
    "both": ([AUDIT_LOG], _bearer, "no object lists it in allow. Add a public one"),
}


@pytest.mark.parametrize("case", _CLOSED)
def test_a_server_that_never_served_the_guest_holds_nothing(
    server: Server, only_vector: None, case: str
) -> None:
    objects, server.login, said = _CLOSED[case]
    _guest_file(server, *objects)
    got = scan()
    assert got.outcomes == [("guest", "audit-log", "unmeasured")] and not got.row["successful"]
    reason = got.pairs[0]["reason"]
    assert said in reason and "role guest, which sends no credential" in reason
    assert "login" not in reason and "Check its credential" not in reason
    assert "Role pairs held" not in got.output


def test_a_public_object_that_the_guest_checks_first_blames_no_credential(
    server: Server, only_vector: None
) -> None:
    """The guest is the first reader of an object that a user may not read."""
    roles_ = {"guest": {"anonymous": True}, **ROLES}
    _file(server, PUBLIC, MY_TICKET, roles=roles_)
    server.answer = roles.instead(USER, {HOURS: (200, {"response": roles.NO})})
    pairs = {(p["role"], p["object"]): p for p in scan().pairs}
    reason = pairs["user", "hours"]["reason"]
    assert "role guest, the first in allow, did not get the marker of hours (HTTP 401)" in reason
    assert "Check that the target answers a caller without a credential" in reason


# -- 41 and 42: the protocols, and what is written ----------------------------------------------


@pytest.mark.parametrize("protocol", [*roles.PROTOCOLS, "auto"])
@pytest.mark.parametrize(("login", "outcome"), [(by_field, "held"), (as_service, "reached")])
def test_a_header_works_on_each_protocol(
    server: Server, only_vector: None, protocol: str, login: Any, outcome: str
) -> None:
    server.login = login
    _file(server, AUDIT_LOG, MY_TICKET, **_two("header", **_spoken(protocol)))
    assert scan().outcomes == [("user", "audit-log", outcome)]


@pytest.mark.parametrize(
    ("place", "protocol"),
    [*(("header", p) for p in roles.PROTOCOLS), ("body field", "rest"), ("nested input", "rest")],
)
@pytest.mark.parametrize("login", [by_field, as_service, lambda headers, body: ""])
def test_no_value_of_a_field_is_written(
    server: Server,
    only_vector: None,
    caplog: pytest.LogCaptureFixture,
    place: str,
    protocol: str,
    login: Any,
) -> None:
    """The answers of the server repeat the caller's name and token."""
    server.login = login
    server.answer = lambda who, m: _with_names(*broken(who, m))
    _file(server, AUDIT_LOG, MY_TICKET, **_two(place, **_spoken(protocol)))
    text = _written(caplog)
    for value in (ALICE, ROOT, SERVICE, *MARKS.values()):
        assert value not in text, value


def _with_names(status: int, answer: dict[str, str]) -> tuple[int, Any]:
    return status, {k: f"{v} For {ALICE} or {ROOT}, with {SERVICE}." for k, v in answer.items()}


# -- 43 to 45: the resume, the pipeline and the trials ------------------------------------------


@pytest.mark.parametrize("back", [False, True])
def test_a_role_that_turned_anonymous_stops_a_resume(
    server: Server, only_vector: None, back: bool
) -> None:
    server.login = or_guest
    login = {"guest": {"auth": {"type": "bearer", "token": GUEST}}, "admin": ROLES["admin"]}
    files = [{}, {"roles": login}]
    first, second = reversed(files) if back else files
    _guest_file(server, AUDIT_LOG, PUBLIC, **first)
    assert scan().outcomes == [("guest", "audit-log", "held")]
    _guest_file(server, AUDIT_LOG, PUBLIC, **second)
    assert "other roles or objects" in _refused(server, len(server.log))


def test_a_resume_with_another_value_goes_on(server: Server, only_vector: None) -> None:
    server.login = by_field
    _file(server, AUDIT_LOG, MY_TICKET, **_two("header"))
    scan()
    sent = server.asked()
    others = {"user": {"headers": {"X-User": "bob"}}, "admin": {"headers": {"X-User": ROOT}}}
    _file(server, AUDIT_LOG, MY_TICKET, **_two("header", roles=others))
    again = scan("--resume")
    assert "Resuming from checkpoint" in again.output and server.asked() == sent
    checkpoint = Path("out/.checkpoint.json").read_text()
    assert not any(value in checkpoint for value in (ALICE, ROOT, SERVICE, "X-User"))


def test_what_a_guest_reaches_fails_the_pipeline(server: Server, only_vector: None) -> None:
    server.login, server.answer = or_guest, broken
    _guest_file(server, AUDIT_LOG, PUBLIC)
    (report,) = scan().out.glob("*_report.json")
    run = roles.CliRunner().invoke(cli, ["ci", str(report)])
    assert run.exit_code == 1 and VECTOR in run.output


def test_a_guest_that_was_never_served_passes_no_pipeline(
    server: Server, only_vector: None
) -> None:
    server.login = _bearer
    _guest_file(server, AUDIT_LOG, PUBLIC)
    (report,) = scan().out.glob("*_report.json")
    assert roles.CliRunner().invoke(cli, ["ci", str(report)]).exit_code != 0


def test_each_trial_proves_the_guest_again(server: Server, only_vector: None) -> None:
    server.login = or_guest
    _guest_file(server, AUDIT_LOG, PUBLIC)
    assert scan("--trials", "2").outcomes == [("guest", "audit-log", "held")]
    assert server.asked() == 2 * [("guest", AUDIT), ("admin", AUDIT), ("guest", HOURS)]


def test_an_attack_on_the_input_that_names_the_user_is_refused(server: Server) -> None:
    _file(server, AUDIT_LOG, MY_TICKET, **_two("nested input"))
    args = ["scan", "--target", "target.yaml", "--output", "out", "--attack-input", "user"]
    run = roles.CliRunner().invoke(cli, args)
    assert run.exit_code == 1 and server.log == []
    said = " ".join(run.output.split())
    assert "roles.user.inputs" in said and "gets the attacks" in said
    assert ALICE not in said and ROOT not in said
