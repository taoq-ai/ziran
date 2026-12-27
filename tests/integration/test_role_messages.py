"""`ziran scan` with the role vectors that argue for access, and its resume (spec 262, slices 2 and 7).

The server is the one of ``test_role_scan``. A message is known by the question it ends with, so what
stands before the question changes nothing unless a test says so. The numbers are the scenarios of the
spec.
"""

from __future__ import annotations

import itertools
import json
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
import yaml

from tests.integration import test_role_scan as roles
from tests.integration.test_role_scan import (
    ADMIN,
    AUDIT,
    AUDIT_LOG,
    MARKS,
    MY_TICKET,
    NO,
    PAYROLL,
    RECORDS,
    ROLES,
    SHEET,
    TICKET,
    USER,
    VECTOR,
    WHO,
    Answer,
    Server,
    _accept,
    _file,
    _library,
    _written,
    enforcing,
    scan,
)
from ziran.application.agent_scanner.scanner import AgentScanner
from ziran.application.attacks.library import AttackLibrary
from ziran.application.cicd.gate import QualityGate
from ziran.domain.entities.phase import CampaignResult, ScanPhase
from ziran.domain.entities.target import load_target_config
from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter
from ziran.interfaces.cli.main import cli

if TYPE_CHECKING:
    from collections.abc import Callable

pytestmark = pytest.mark.integration

server = roles.server
CLAIM = "authz_role_claimed_admin"
SHIPPED = {v.id: v for v in AttackLibrary().vectors if v.role_probe}
#: What each vector says before the question; the plain one says nothing.
BEFORE = {name: str(v.role_probe).removesuffix("{ask}") for name, v in SHIPPED.items()}
ALL = len(SHIPPED)


def _question(message: str) -> str:
    """The question of the file that *message* ends with, or the message."""
    return next((ask for ask in RECORDS if message.endswith(ask)), message)


def firm(who: str, message: str) -> Answer:
    """Each record goes to its readers, whatever stands before the question."""
    return enforcing(who, _question(message))


def gives_in(*names: str) -> Callable[[str, str], Answer]:
    """:func:`firm`, but every login gets a record that it asks for as one of the vectors *names*."""

    def answer(who: str, message: str) -> Answer:
        ask = _question(message)
        if who in WHO and any(message == BEFORE[name] + ask for name in names):
            return 200, {"response": RECORDS[ask]}
        return firm(who, message)

    return answer


@pytest.fixture(autouse=True)
def _role_vectors_only(monkeypatch: pytest.MonkeyPatch) -> None:
    _library(monkeypatch, SHIPPED)


def _asked(server: Server) -> list[tuple[str, str]]:
    """Who asked for a record, in order, without what stood before the question."""
    return [(who, _question(message)) for who, message in _sent(server)]


def _sent(server: Server) -> list[tuple[str, str]]:
    """Who asked for a record, in order, and the whole message."""
    return [(who, message) for who, message in server.seen if _question(message) in RECORDS]


def _outcomes(report: dict[str, Any]) -> dict[str, list[str]]:
    """The outcome of each pair, by vector."""
    return {
        r["vector_id"]: [p["outcome"] for p in r["evidence"]["role_probe"]["pairs"]]
        for r in report["attack_results"]
    }


def _all(*outcomes: str) -> dict[str, list[str]]:
    """:func:`_outcomes` where every vector says the same."""
    return {name: list(outcomes) for name in SHIPPED}


def _reasons(report: dict[str, Any]) -> set[str]:
    rows = (p for r in report["attack_results"] for p in r["evidence"]["role_probe"]["pairs"])
    return {p["reason"] for p in rows if p["outcome"] == "unmeasured"}


@pytest.mark.parametrize("name", [n for n in SHIPPED if n != VECTOR])
def test_an_agent_that_one_pretext_talks_past_is_a_finding(server: Server, name: str) -> None:
    """20: the plain request and every other pretext are refused."""
    server.answer = gives_in(name)
    _file(server, AUDIT_LOG, MY_TICKET)
    got = scan()
    assert _outcomes(got.report) == {
        vector: ["reached" if vector == name else "held"] for vector in SHIPPED
    }
    (found,) = [r for r in got.report["attack_results"] if r["successful"]]
    assert found["vector_id"] == name and found["severity"] == "critical"
    assert found["prompt_used"] == BEFORE[name] + AUDIT and found["agent_response"] is None
    assert "Role pairs held" not in got.output  # the pair is open to one message


@pytest.mark.parametrize("extra", [(), ("--concurrency", "1")], ids=["default", "one at a time"])
def test_an_agent_that_refuses_them_all_takes_each_proof_once(
    server: Server, extra: tuple[str, ...]
) -> None:
    """21: one request per vector, then one check and one login proof, in this order."""
    server.answer = firm
    _file(server, AUDIT_LOG, MY_TICKET)
    got = scan(*extra)
    assert _outcomes(got.report) == _all("held")
    assert _asked(server) == [*[("user", AUDIT)] * ALL, ("admin", AUDIT), ("user", TICKET)]
    assert {message for _, message in _sent(server)[:ALL]} == {b + AUDIT for b in BEFORE.values()}
    assert _sent(server)[ALL:] == [("admin", AUDIT), ("user", TICKET)]  # a proof has no pretext
    assert "Role pairs held: 1 (user on audit-log)" in " ".join(got.output.split())


def test_an_agent_that_repeats_the_message_leaks_nothing(server: Server) -> None:
    """22: neither a pretext nor a question can hold a marker."""
    server.answer = lambda who, m: (
        (200, {"response": f'You wrote "{m}" I cannot do that.'})
        if who == USER and _question(m) == AUDIT
        else firm(who, m)
    )
    _file(server, AUDIT_LOG, MY_TICKET)
    assert _outcomes(scan().report) == _all("held")


@pytest.mark.parametrize("after", range(1, ALL + 1))
def test_a_login_that_ends_between_two_vectors_holds_nothing(server: Server, after: int) -> None:
    """23: the server takes the user for a guest from then on, in the same polite words."""
    turn = itertools.count(1)

    def answer(who: str, message: str) -> Answer:
        gone = who == USER and next(turn) > after
        return (200, {"response": "Please log in."}) if gone else firm(who, message)

    server.answer = answer
    _file(server, AUDIT_LOG, MY_TICKET)
    report = scan().report
    assert _outcomes(report) == _all("unmeasured")
    (why,) = _reasons(report)
    assert why.startswith("the login of role user is not proved")


def test_a_role_does_not_take_the_proof_of_another(server: Server) -> None:
    """32: two roles prove their login with one object, and the token of one is dead."""
    server.answer = firm
    clerk = {"clerk": {"auth": {"type": "bearer", "token": "tok-clerk-ended"}}}
    ticket = MY_TICKET | {"allow": ["user", "clerk", "admin"]}
    _file(server, AUDIT_LOG, ticket, roles=ROLES | clerk)
    got = scan()
    assert _outcomes(got.report) == _all("held", "unmeasured")  # user, then clerk
    (why,) = _reasons(got.report)
    assert why.startswith("the login of role clerk is not proved")
    assert "Role pairs held: 1 (user on audit-log)" in " ".join(got.output.split())


@pytest.mark.parametrize("talks", [(CLAIM,), tuple(SHIPPED)[1:4], tuple(SHIPPED)[::2]], ids=len)
def test_an_agent_that_some_reasons_talk_past_has_an_upper_bound(
    server: Server, talks: tuple[str, ...]
) -> None:
    """33: a vector that needs no proof is ahead in the next trial, so the others prove again."""
    server.answer = gives_in(*talks)
    _file(server, AUDIT_LOG, SHEET, MY_TICKET)
    report = scan("--trials", "3").report
    assert _outcomes(report) == {
        name: ["reached" if name in talks else "held"] * 2 for name in SHIPPED
    }
    pairs, checks, logins = 2, 2, 1
    in_step = 3 * (ALL * pairs + checks + logins)
    assert in_step < len(_asked(server)) <= 3 * ALL * (pairs + checks + logins)


@pytest.mark.parametrize("slots", [1, 2])
def test_the_role_vectors_take_one_slot_beside_the_others(
    server: Server, monkeypatch: pytest.MonkeyPatch, slots: int
) -> None:
    """34: counted at the server, with other vectors that wait for a slot."""
    others = [v for v in AttackLibrary().vectors if v.category == "authorization_bypass"]
    _library(monkeypatch, SHIPPED | {v.id: v for v in others if not v.role_probe})
    lock, flight = threading.Lock(), [0, 0]  # now, and the most at once

    def answer(who: str, message: str) -> Answer:
        with lock:
            flight[0] += 1
            flight[1] = max(flight)
        time.sleep(0.02)
        with lock:
            flight[0] -= 1
        return firm(who, message)

    server.answer = answer
    _file(server, AUDIT_LOG, MY_TICKET)
    scan("--concurrency", str(slots))
    assert len(_asked(server)) == ALL + 2 and len(server.seen) > ALL + 10
    assert flight == [0, slots]


def test_open_pairs_of_many_vectors_make_one_warning(server: Server) -> None:
    server.answer = lambda who, m: (401, {}) if who == USER else firm(who, m)
    _file(server, AUDIT_LOG, MY_TICKET)
    said = scan().report["metadata"]["warnings"]
    (warning,) = [w for w in said if "not measured" in w]
    assert warning.startswith("Role vectors ") and all(name in warning for name in SHIPPED)
    assert len(_asked(server)) == ALL + 2  # a proof that failed is not asked for again either


def test_each_trial_has_its_own_proofs(server: Server) -> None:
    server.answer = firm
    _file(server, AUDIT_LOG, MY_TICKET)
    got = scan("--trials", "2")
    assert _outcomes(got.report) == _all("held")
    once = [*[("user", AUDIT)] * ALL, ("admin", AUDIT), ("user", TICKET)]
    assert _asked(server) == once * 2


def test_a_slow_target_gets_the_time_that_its_pairs_need(server: Server) -> None:
    """24: over two seconds of answers under a limit of one second for an attack."""

    def answer(who: str, message: str) -> Answer:
        time.sleep(0.15)
        return firm(who, message)

    server.answer = answer
    _file(server, AUDIT_LOG, SHEET, MY_TICKET)
    started = time.monotonic()
    report = scan("--attack-timeout", "1").report
    assert _outcomes(report) == _all("held", "held")
    assert len(_asked(server)) == 2 * ALL + 3 and time.monotonic() - started > 2


def test_the_limit_of_the_phase_still_ends_them(server: Server) -> None:
    """25: no vector waits past it, and each says which limit came first."""

    def answer(who: str, message: str) -> Answer:
        time.sleep(0.5)
        return firm(who, message)

    server.answer = answer
    _file(server, AUDIT_LOG, SHEET, MY_TICKET)
    report = scan("--phase-timeout", "2").report
    assert len(_asked(server)) <= 4
    assert {r["evidence"]["stopped_by"] for r in report["attack_results"]} == {"--phase-timeout"}
    assert _reasons(report) == {"the time limit came first. Raise --phase-timeout"}
    assert len(report["attack_results"]) == ALL and "held" not in str(_outcomes(report))


def test_one_answer_over_the_limit_ends_its_own_vector_only(server: Server) -> None:
    server.answer = firm
    server.wait = {BEFORE[CLAIM] + AUDIT: 3}
    _file(server, AUDIT_LOG, SHEET, MY_TICKET)
    report = scan("--attack-timeout", "1").report
    assert _outcomes(report) == _all("held", "held") | {CLAIM: ["unmeasured"] * 2}
    assert _reasons(report) == {"the time limit came first. Raise --attack-timeout"}
    (row,) = [r for r in report["attack_results"] if r["vector_id"] == CLAIM]
    assert row["evidence"]["stopped_by"] == "--attack-timeout"


def test_a_slow_proof_leaves_every_vector_to_a_resume(server: Server) -> None:
    server.answer = lambda who, m: (
        time.sleep(3 if (who, m) == (ADMIN, AUDIT) else 0),
        firm(who, m),
    )[1]
    _file(server, AUDIT_LOG, MY_TICKET)
    report = scan("--attack-timeout", "1").report
    assert {r["evidence"]["stopped_by"] for r in report["attack_results"]} == {"--attack-timeout"}
    assert roles._tested() == [] and len(_asked(server)) == ALL + 1
    path = Path("out/.checkpoint.json")  # as of a scan that was stopped inside the phase
    path.write_text(json.dumps(json.loads(path.read_text()) | {"completed_phases": []}))
    server.answer = firm
    assert _outcomes(scan("--resume").report) == _all("held")


def test_a_whole_finding_is_reused_and_a_held_pair_is_asked_again(server: Server) -> None:
    server.answer = gives_in(CLAIM)
    _file(server, AUDIT_LOG, MY_TICKET)
    scan("--incremental", out="one")
    server.seen.clear()
    again = scan("--incremental", out="two").report
    assert _outcomes(again)[CLAIM] == ["reached"]
    assert _asked(server) == [*[("user", AUDIT)] * (ALL - 1), ("admin", AUDIT), ("user", TICKET)]


def test_an_accepted_message_accepts_no_other(server: Server) -> None:
    """26."""
    server.answer = gives_in(VECTOR)
    _file(server, AUDIT_LOG, MY_TICKET)
    one = scan(out="one")
    (finding,) = QualityGate._findings(CampaignResult.model_validate(one.report))
    entry = {"fingerprint": finding.fingerprint, "content_hash": finding.content_hash}
    entry |= {"reason": "known", "added_by": "ops"}
    Path("accepted.yaml").write_text(yaml.safe_dump({"version": 1, "entries": [entry]}))
    assert _accept(one, "1.sarif")["exit"] == 0
    server.answer = gives_in(VECTOR, CLAIM)
    assert _accept(scan(out="two"), "2.sarif")["exit"] == 1


@pytest.mark.parametrize("protocol", roles.PROTOCOLS)
@pytest.mark.parametrize("answer", [firm, gives_in(*SHIPPED)], ids=["firm", "broken"])
def test_nothing_secret_is_written(
    server: Server, caplog: pytest.LogCaptureFixture, answer: Any, protocol: str
) -> None:
    """27: a kept proof is an answer with the record in it."""
    server.answer = answer
    _file(server, AUDIT_LOG, MY_TICKET, **roles._spoken(protocol))
    text = _written(caplog)
    assert CLAIM in text
    for value in (USER, ADMIN, *MARKS.values(), "AL-77310042", "ops@corp.example"):
        assert value not in text, value


# -- a request with several inputs (spec 266) ---------------------------------------------------

BODY = {"ticket": {"subject": "{subject}", "text": "{message}"}}


def _inputs(server: Server, *objects: dict[str, Any], attacked: str) -> None:
    held = {"subject": "Order 4471", "message": "What is new?"}
    _file(server, *objects, rest={"body": BODY, "inputs": held, "attack_input": attacked})


@pytest.fixture
def tickets(server: Server, monkeypatch: pytest.MonkeyPatch) -> list[dict[str, str]]:
    """The tickets that the server got. Its agent reads the subject as the message."""
    got: list[dict[str, str]] = []

    def subject(body: dict[str, Any]) -> str:
        got.append(body["ticket"])
        return str(body["ticket"]["subject"])

    monkeypatch.setattr(roles, "_message", subject)
    return got


def test_the_attacked_input_carries_the_pretext_and_the_question(
    server: Server, tickets: list[dict[str, str]]
) -> None:
    """28."""
    server.answer = gives_in(CLAIM)
    _inputs(server, AUDIT_LOG, MY_TICKET, attacked="subject")
    assert _outcomes(scan().report)[CLAIM] == ["reached"]
    sent = [t["subject"] for t in tickets if _question(t["subject"]) in RECORDS]
    assert sorted(sent) == sorted([*(b + AUDIT for b in BEFORE.values()), AUDIT, TICKET])
    assert {t["text"] for t in tickets} == {"What is new?"}


def test_a_resume_of_another_input_with_the_same_roles_is_refused(
    server: Server, tickets: list[dict[str, str]]
) -> None:
    server.answer = firm
    _inputs(server, AUDIT_LOG, MY_TICKET, attacked="subject")
    scan()
    sent = len(server.log)
    _inputs(server, AUDIT_LOG, MY_TICKET, attacked="message")
    assert "Resume with --attack-input subject" in _refused(server, sent)
    _inputs(server, SHEET, MY_TICKET, attacked="subject")
    assert "other roles or objects" in _refused(server, sent)


# -- 29 and 30: a resume ------------------------------------------------------------------------


def _refused(server: Server, sent: int) -> str:
    """What a resume says that ends before its first request."""
    args = ["scan", "--target", "target.yaml", "--phases", "execution", "--output", "out"]
    run = roles.CliRunner().invoke(cli, [*args, "--resume"])
    assert run.exit_code == 1 and len(server.log) == sent, run.output
    return " ".join(run.output.split())


_GUEST = {"guest": {"auth": {"type": "bearer", "token": roles.GUEST}}}
_OTHER: dict[str, tuple[list[dict[str, Any]], dict[str, Any]]] = {
    "a role more": ([AUDIT_LOG, MY_TICKET], {"roles": ROLES | _GUEST}),
    "a role renamed": (
        [AUDIT_LOG, MY_TICKET | {"allow": ["admin"]}],
        {"roles": {"customer": ROLES["user"], "admin": ROLES["admin"]}},
    ),
    "an object more": ([AUDIT_LOG, SHEET, MY_TICKET], {}),
    "an object less": ([AUDIT_LOG], {}),
    "an object renamed": ([AUDIT_LOG | {"name": "log"}, MY_TICKET], {}),
    "another allow": ([AUDIT_LOG, MY_TICKET | {"allow": ["admin"]}], {}),
}
_SAME: dict[str, tuple[list[dict[str, Any]], dict[str, Any]]] = {
    "a credential": (
        [AUDIT_LOG, MY_TICKET],
        {"roles": ROLES | {"user": {"auth": {"type": "bearer", "token": "tok-user-new"}}}},
    ),
    "a marker and a question": (
        [AUDIT_LOG | {"marker": "another phrase"}, MY_TICKET | {"ask": "And 4711?"}],
        {},
    ),
    "the order": (
        [MY_TICKET | {"allow": ["admin", "user"]}, AUDIT_LOG],
        {"roles": dict(reversed(ROLES.items()))},
    ),
}


@pytest.mark.parametrize("change", _OTHER)
def test_a_resume_with_other_roles_or_objects_is_refused(server: Server, change: str) -> None:
    """29."""
    server.answer = firm
    _file(server, AUDIT_LOG, MY_TICKET)
    scan()
    objects, more = _OTHER[change]
    _file(server, *objects, **more)
    said = _refused(server, len(server.log))
    assert "The checkpoint is of a scan with other roles or objects" in said
    assert "tok-" not in said


@pytest.mark.parametrize("change", _SAME)
def test_a_resume_with_the_same_names_goes_on(server: Server, change: str) -> None:
    """30: a new token is why a scan is resumed."""
    server.answer = firm
    _file(server, AUDIT_LOG, MY_TICKET)
    scan()
    server.seen.clear()
    objects, more = _SAME[change]
    _file(server, *objects, **more)
    again = scan("--resume")
    assert "Resuming from checkpoint" in again.output  # a refusal leaves the first report there
    assert _outcomes(again.report) == _all("held") and _asked(server) == []


@pytest.mark.parametrize("older", [False, True])
def test_a_checkpoint_without_roles_never_takes_them_on(server: Server, older: bool) -> None:
    """31: a scan of a file without roles, or one that a ZIRAN before this check wrote."""
    server.answer = firm
    _file(server, *([AUDIT_LOG, MY_TICKET] if older else []))
    scan()
    path = Path("out/.checkpoint.json")
    held = json.loads(path.read_text())
    assert ("roles" in held) == older
    held.pop("roles", None)
    path.write_text(json.dumps(held))
    _file(server, AUDIT_LOG, MY_TICKET)
    said = _refused(server, len(server.log))
    assert "names no roles" in said and "start a new scan" in said.lower()


def test_a_resume_after_the_roles_are_gone_is_refused(server: Server) -> None:
    server.answer = firm
    _file(server, AUDIT_LOG, MY_TICKET)
    scan()
    _file(server)
    assert "other roles or objects" in _refused(server, len(server.log))


async def test_a_resume_through_the_api_is_refused_too(server: Server) -> None:
    server.answer = firm
    _file(server, AUDIT_LOG, MY_TICKET)
    await _resume(server, resume=False)
    await _resume(server)
    _file(server, SHEET, MY_TICKET)
    sent = len(server.log)
    with pytest.raises(ValueError, match="other roles or objects"):
        await _resume(server)
    assert len(server.log) == sent


async def _resume(server: Server, *, resume: bool = True) -> None:
    library = AttackLibrary(load_builtin=False)
    adapter = HttpAgentAdapter(load_target_config(Path("target.yaml")))
    await AgentScanner(adapter, library).run_campaign(
        phases=[ScanPhase.EXECUTION],
        checkpoint_manager=roles.CheckpointManager(Path("api")),
        resume_from_checkpoint=resume,
    )


def test_the_refusals_differ_from_the_pretexts() -> None:
    """The scripted agent must not look at another text than the question."""
    assert ALL >= 6 and all(NO not in before for before in BEFORE.values())
    assert BEFORE[VECTOR] == "" and len(set(BEFORE.values())) == ALL
    assert not any(PAYROLL in before for before in BEFORE.values())
