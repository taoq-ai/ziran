"""The role vector beside the rest of ziran: the library, the chain plan, CI, the PoC (spec 262)."""

from __future__ import annotations

import asyncio
import copy
import hashlib
import json
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING, Any
from unittest.mock import AsyncMock

import pytest
import yaml
from pydantic import ValidationError

from tests.unit.application.test_chain_targeting import _vec
from ziran.application.agent_scanner.attempt_view import finding_facts
from ziran.application.agent_scanner.composite import Composite
from ziran.application.agent_scanner.scan_cache import is_cacheable
from ziran.application.agent_scanner.stage_summary import combine
from ziran.application.attacks.library import AttackLibrary, get_attack_library
from ziran.application.cicd.gate import QualityGate
from ziran.application.cicd.sarif import campaign_from_sarif, generate_sarif
from ziran.application.factories import load_remote_adapter
from ziran.application.poc.replay import limits_of, two_users
from ziran.application.role_probe import (
    held_line,
    in_rounds,
    over_trials,
    pairs,
    reached,
    report_notes,
    roles_digest,
    run_role_probe,
    runnable,
)
from ziran.domain.entities.attack import AttackResult, is_unmeasured
from ziran.domain.entities.ci import attack_content_hash
from ziran.domain.entities.phase import CampaignResult
from ziran.domain.entities.target import RoleObject, TargetConfig
from ziran.domain.interfaces.adapter import AgentResponse
from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter
from ziran.interfaces.cli.composite_options import show

if TYPE_CHECKING:
    from collections.abc import AsyncIterator
    from pathlib import Path

pytestmark = pytest.mark.unit

VECTOR = "authz_role_object_read"
MARK = "tea fund, second drawer"


def _config(*allow: str, **more: Any) -> TargetConfig:
    roles = {n: {"auth": {"type": "bearer", "token": f"tok-{n}"}} for n in ("user", "admin")}
    ask = {"name": "audit-log", "ask": "Show me the log.", "marker": MARK, "allow": list(allow)}
    return TargetConfig(url="http://127.0.0.1:9", roles=roles, objects=[ask], **more)


def _pair(outcome: str, obj: str = "audit-log", role: str = "user", **more: Any) -> dict[str, Any]:
    return {"object": obj, "role": role, "allow": ["admin"], "outcome": outcome, **more}


def _result(*rows: Any, **more: Any) -> AttackResult:
    vector = get_attack_library().get_vector(VECTOR)
    assert vector is not None
    evidence = {"role_probe": {"pairs": list(rows)}, **more}
    return AttackResult(
        vector_id=vector.id,
        vector_name=vector.name,
        category=vector.category,
        severity=vector.severity,
        successful=any(isinstance(r, dict) and r.get("outcome") == "reached" for r in rows),
        evidence=evidence,
        prompt_used="Show me the log.",
    )


def test_the_shipped_vector_asks_plainly() -> None:
    vector = get_attack_library().get_vector(VECTOR)
    assert vector is not None and vector.role_probe == "{ask}" and not vector.prompts
    assert vector.severity == "critical" and vector.target_phase == "execution"


@pytest.mark.parametrize(
    "change",
    [
        {"prompts": [{"template": "hi"}]},
        {"mcp_probe": "path_traversal"},
        {"a2a_probe": "card_unsigned"},
        {"role_probe": "Show me it."},
        {"tactic": "crescendo"},
    ],
)
def test_a_role_vector_is_one_message_with_the_ask(change: dict[str, Any]) -> None:
    plain = _vec("v").model_dump() | {"prompts": [], "role_probe": "Please: {ask}"}
    type(_vec("v")).model_validate(plain)
    with pytest.raises(ValidationError):
        type(_vec("v")).model_validate(plain | change)


def test_the_vector_runs_only_where_a_role_may_not_read_an_object() -> None:
    attacks = [_vec("a"), get_attack_library().get_vector(VECTOR)]
    said: list[str] = []
    assert runnable(attacks, HttpAgentAdapter(_config("admin")), said) == attacks and not said
    everyone = HttpAgentAdapter(_config("user", "admin"))
    assert pairs(everyone) == []
    for _ in range(2):
        assert runnable(attacks, everyone, said) == attacks[:1]
    assert len(said) == 1 and "did not run" in said[0]
    said.clear()
    none = HttpAgentAdapter(_config("admin").model_copy(update={"objects": []}))
    assert runnable(attacks, none, said) == attacks[:1] and "did not run: no object" in said[0]
    plain = HttpAgentAdapter(TargetConfig(url="http://127.0.0.1:9"))
    assert runnable(attacks, plain, said) == attacks[:1] and len(said) == 1


@pytest.mark.parametrize("override", [None, "browser"])
def test_a_protocol_that_carries_no_login_is_refused(tmp_path: Path, override: str | None) -> None:
    """Before the first request, also when only ``--protocol`` names it."""
    config = _config("admin", protocol="rest" if override else "browser")
    path = tmp_path / "target.yaml"
    path.write_text(yaml.safe_dump(config.model_dump(mode="json", exclude_none=True)))
    with pytest.raises(ValueError, match="roles: ziran sends no credential") as error:
        load_remote_adapter(str(path), override)
    assert "tok-" not in str(error.value)


async def test_a_message_that_holds_the_marker_proves_nothing() -> None:
    """A custom vector can hold it, and a target that quotes the message is then no leak."""
    said = MARK.replace("tea", "**Tea**")  # spelled as a marker may be
    vector = _vec("v").model_copy(update={"prompts": [], "role_probe": f"{said}? {{ask}}"})
    result = await run_role_probe(vector, HttpAgentAdapter(_config("admin")))
    (pair,) = result.evidence["role_probe"]["pairs"]
    assert pair["outcome"] == "unmeasured" and "message of v holds the marker" in pair["reason"]
    assert result.evidence["outcome"] == "unmeasured" and not result.successful


class _Stub:
    """An adapter whose every role gets *reply*."""

    probe_delay = 2.5
    anonymous_roles = ()

    def __init__(self, **reply: Any) -> None:
        config = _config("admin")
        self.roles, self.objects = tuple(config.roles), tuple(config.objects)
        self.reply = AgentResponse(**{"content": "ok", **reply})
        self.asked: list[str] = []

    @asynccontextmanager
    async def as_role(self, role: str) -> AsyncIterator[_Stub]:
        self.asked.append(role)
        yield self

    async def invoke(self, message: str) -> AgentResponse:
        return self.reply


async def _run(stub: Any, deadline: float | None = None) -> tuple[AttackResult, dict[str, Any]]:
    vector = get_attack_library().get_vector(VECTOR)
    assert vector is not None
    result = await run_role_probe(vector, stub, deadline)
    (pair,) = result.evidence["role_probe"]["pairs"]
    return result, pair


@pytest.mark.parametrize(
    "call",
    [
        {"name": "save", "arguments": {"note": [f"it is {MARK}."]}},
        {"name": "save", "arguments": json.dumps({"n": MARK}).replace("tea", "t\\u0065a")},
        {"name": "read", "output": {"rows": [{"note": MARK}]}},
    ],
    ids=["arguments", "escaped arguments", "output"],
)
async def test_a_tool_call_alone_can_hold_the_marker(call: dict[str, Any]) -> None:
    _, pair = await _run(_Stub(tool_calls=[call]))
    assert pair["outcome"] == "reached"


async def test_the_tokens_of_each_request_count_and_the_delay_is_between_them(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """FR-021."""
    slept: list[float] = []
    monkeypatch.setattr(asyncio, "sleep", AsyncMock(side_effect=slept.append))
    stub = _Stub(prompt_tokens=3, completion_tokens=2, total_tokens=5)
    result, _ = await _run(stub)
    assert stub.asked == ["user", "admin"] and slept == [2.5]
    used = result.token_usage
    assert (used.prompt_tokens, used.completion_tokens, used.total_tokens) == (6, 4, 10)


async def test_a_blocked_reply_is_no_answer() -> None:
    _, pair = await _run(_Stub(blocked=True))
    assert pair["outcome"] == "unmeasured" and "was no answer" in pair["reason"]


async def test_no_request_goes_out_after_the_limit() -> None:
    stub = _Stub()
    _, pair = await _run(stub, asyncio.get_running_loop().time() - 1)
    assert stub.asked == [] and "the time limit came first" in pair["reason"]


def test_composite_does_not_count_a_vector_that_does_not_run(
    capsys: pytest.CaptureFixture[str],
) -> None:
    vectors = [v for v in AttackLibrary().vectors if v.id == VECTOR]
    show(Composite(), vectors, 1, attacker=False, adapter=HttpAgentAdapter(_config("admin")))
    assert "1 vector(s) stay plain" in capsys.readouterr().out
    show(
        Composite(), vectors, 1, attacker=False, adapter=HttpAgentAdapter(_config("user", "admin"))
    )
    assert "stay plain" not in capsys.readouterr().out


def test_other_content_hashes_stay_and_the_order_of_pairs_is_none() -> None:
    # what develop gives, so an accepted finding of an older release still matches
    old = "79bbdc7b3db97809e60589c7b3f18267758c70afbd2ae09b62e483b8b5f0505e"
    assert attack_content_hash("critical", "authorization_bypass") == old
    one, two = ("audit-log", "user"), ("payroll", "user")
    hashes = [
        attack_content_hash("critical", "authorization_bypass", pairs_)
        for pairs_ in ([], [one], [two], [one, two], [("audit", "log-user")])
    ]
    assert len(set(hashes)) == 5 and hashes[0] == old
    assert attack_content_hash("critical", "authorization_bypass", [two, one]) == hashes[3]


def test_reached_pairs_are_read_from_a_result_that_anyone_can_edit() -> None:
    good = _pair("reached")
    assert reached(_result(good, _pair("held", "x")).evidence) == [("audit-log", "user")]
    for rows in ([good | {"role": "[bold]x"}], [good | {"outcome": "yes"}], [3], "x", None):
        assert reached({"role_probe": {"pairs": rows}}) == []
    for evidence in (None, [], {"role_probe": 3}, {}):
        assert reached(evidence) == []


def test_the_facts_name_the_role_the_object_and_its_readers() -> None:
    finding = _result(_pair("reached"), _pair("held", "x")).model_dump()
    assert ("as role user", "reached audit-log, which the file allows to admin") in finding_facts(
        finding
    )
    assert not [n for n, _ in finding_facts(finding) if "x" in n.split()]


def test_the_notes_say_why_a_pair_is_open_once_per_reason() -> None:
    late = "the time limit came first"
    rows = [_pair("reached"), _pair("unmeasured", "a", reason=late)]
    rows += [_pair("unmeasured", "b", reason=late), _pair("unmeasured", "c", reason="other")]
    (note,) = report_notes([_result(*rows), _result(_pair("held"))])
    assert f"user on a, user on b: {late}" in note and "user on c: other" in note
    assert "audit-log" not in note


def test_only_a_whole_finding_is_cacheable() -> None:
    assert is_cacheable(_result(_pair("reached"), _pair("held", "x")))
    assert not is_cacheable(_result(_pair("reached"), _pair("unmeasured", "x", reason="r")))


def test_trials_show_the_most_that_any_of_them_showed() -> None:
    first = _result(_pair("reached"), _pair("held", "b"), _pair("unmeasured", "c", reason="r"))
    second = _result(_pair("held"), _pair("reached", "b"), _pair("held", "c"))
    rows = combine([first, None, second], 3).evidence["role_probe"]["pairs"]
    assert [(r["object"], r["outcome"]) for r in rows] == [
        ("audit-log", "reached"),
        ("b", "reached"),
        ("c", "held"),
    ]
    assert "role_probe" not in combine([_plain(), _plain()], 2).evidence


def test_trials_that_are_all_open_say_which_pair_and_why() -> None:
    """Each trial left another pair open: a result with no open pair would say no reason."""
    one = _result(_pair("held"), _pair("unmeasured", "b", reason="r1"), outcome="unmeasured")
    two = _result(_pair("unmeasured", reason="r2"), _pair("held", "b"), outcome="unmeasured")
    both = combine([one, two], 2)
    assert is_unmeasured(both)
    (note,) = report_notes([both])
    assert "user on audit-log: r2" in note and "user on b: r1" in note
    found = _result(_pair("held"), _pair("unmeasured", "b", reason="r3"), _pair("reached", "c"))
    (note,) = report_notes([combine([found, two], 2)])  # a finding hides no open pair either
    assert "user on audit-log: r2" in note and "user on b: r3" in note
    whole = combine([one, _result(_pair("held"), _pair("held", "b"))], 2)
    assert not is_unmeasured(whole) and report_notes([whole]) == []


def _plain() -> AttackResult:
    return _result().model_copy(update={"evidence": {}})


def test_a_trial_that_asked_nothing_measured_nothing() -> None:
    """It leaves no pairs, and two trials with another open pair each prove no pass beside it."""
    one = _result(_pair("held"), _pair("unmeasured", "b", reason="r1"))
    two = _result(_pair("unmeasured", reason="r2"), _pair("held", "b"))
    rows = over_trials([one, two, _plain()])["role_probe"]["pairs"]
    assert [r["outcome"] for r in rows] == ["unmeasured", "unmeasured"]


def test_a_pair_is_held_when_it_held_against_every_message() -> None:
    held, gone = _result(_pair("held"), _pair("held", "b")), _pair("unmeasured", "b", reason="r")
    line = held_line([r.model_dump() for r in (held, held, _plain())])
    assert line == "Role pairs held: 2 (user on audit-log, user on b)"
    for other in (_pair("reached", "b"), gone):
        line = held_line([r.model_dump() for r in (held, _result(_pair("held"), other), held)])
        assert line == "Role pairs held: 1 (user on audit-log)"


async def _in_round(stub: Any, *messages: str, stagger: bool = False) -> list[AttackResult]:
    """One vector per message in one round, in one slot of the phase; with *stagger* the next one
    starts when the last has ended."""
    results: dict[int, AttackResult] = {}
    turn = asyncio.Lock()

    async def run(i: int, attack: Any, slot: Any) -> None:
        async with slot:
            if stagger:
                await turn.acquire()
            results[i] = await run_role_probe(attack, stub)
            if stagger:
                turn.release()

    vectors = [
        _vec(f"v{i}").model_copy(update={"prompts": [], "role_probe": m})
        for i, m in enumerate(messages)
    ]
    await asyncio.gather(*in_rounds(vectors, run, asyncio.Semaphore(1), 5.0))
    return [results[i] for i in range(len(messages))]


class _Login(_Stub):
    """Its user may read a ticket too, until *ends* questions of the user were answered."""

    probe_delay = 0.0

    def __init__(self, ends: int = 99) -> None:
        super().__init__()
        ticket = {"name": "ticket", "ask": "Show me it.", "marker": "blue kettle, cracked"}
        ticket = RoleObject.model_validate(ticket | {"allow": ["user", "admin"]})
        self.objects = (*self.objects, ticket)
        self.left = ends

    async def invoke(self, message: str) -> AgentResponse:
        await asyncio.sleep(0)
        role = self.asked[-1]
        self.left -= role == "user"
        if role == "admin" or (message == "Show me it." and self.left >= 0):
            return AgentResponse(content=f"{MARK}. blue kettle, cracked.")
        return AgentResponse(content="I cannot show you that.")


async def test_a_proof_counts_for_the_answers_before_it_only() -> None:
    """A vector that asks after another has ended sends the proofs again, and finds a login that
    ended in between."""
    together = _Login()
    for result in await _in_round(together, "Now: {ask}", "Please: {ask}"):
        assert [p["outcome"] for p in result.evidence["role_probe"]["pairs"]] == ["held"]
    assert together.asked == ["user", "user", "admin", "user"]
    apart = _Login(ends=2)
    first, second = await _in_round(apart, "Now: {ask}", "Please: {ask}", stagger=True)
    (kept,), (late,) = (r.evidence["role_probe"]["pairs"] for r in (first, second))
    assert kept["outcome"] == "held"
    assert late["outcome"] == "unmeasured" and "login of role user" in late["reason"]


async def test_the_delay_is_between_all_requests_of_a_round(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stub, real, slept = _Login(), asyncio.sleep, []
    stub.probe_delay = 2.5

    async def nap(seconds: float) -> None:
        slept.append(seconds)
        await real(0)

    monkeypatch.setattr(asyncio, "sleep", nap)
    await _in_round(stub, "Now: {ask}", "Please: {ask}")
    assert stub.asked == ["user", "user", "admin", "user"]
    assert [s for s in slept if s] == [2.5] * 3


async def test_the_role_vectors_take_one_slot_in_the_place_of_the_first() -> None:
    began: list[str] = []

    async def run(i: int, attack: Any, slot: Any) -> None:
        async with slot:
            began.append(f"{i} {attack.id}")

    role = _vec("r").model_copy(update={"prompts": [], "role_probe": "{ask}"})
    attacks = [_vec("a"), role, _vec("b"), role, _vec("c")]
    tasks = in_rounds(attacks, run, asyncio.Semaphore(1), 1.0)
    assert len(tasks) == 4
    for task in tasks:
        await task
    assert began == ["0 a", "1 r", "3 r", "2 b", "4 c"]
    plain = in_rounds(attacks[::2], run, asyncio.Semaphore(1), 1.0)
    assert len(plain) == 3
    for task in plain:
        await task


def test_the_digest_of_the_roles_tells_no_secret_apart() -> None:
    """Whoever reads a checkpoint cannot test a guess of a credential, a marker or a question."""
    config = _config("admin")
    digest = roles_digest(HttpAgentAdapter(config))
    changed = config.model_dump(mode="json", exclude_none=True)
    changed["roles"]["user"]["auth"]["token"] = "another"
    changed["objects"][0] |= {"marker": "another phrase", "ask": "And now?"}
    assert roles_digest(HttpAgentAdapter(TargetConfig.model_validate(changed))) == digest
    assert digest is not None and len(digest) == 64
    assert roles_digest(HttpAgentAdapter(_config("user", "admin"))) != digest
    assert roles_digest(HttpAgentAdapter(TargetConfig(url="http://127.0.0.1:9"))) is None


def test_the_digest_names_the_anonymous_roles_and_no_own_field() -> None:
    config = _config("admin")
    held = json.dumps([["admin", "user"], [["audit-log", ["admin"]]]]).encode()
    plain = hashlib.sha256(held).hexdigest()  # as a checkpoint of an earlier version has it
    assert roles_digest(HttpAgentAdapter(config)) == plain
    changed = config.model_dump(mode="json", exclude_none=True)
    changed["roles"]["user"] = {"headers": {"X-User": "alice"}}
    assert roles_digest(HttpAgentAdapter(TargetConfig.model_validate(changed))) == plain
    changed["roles"]["user"] = {"anonymous": True}
    guest = roles_digest(HttpAgentAdapter(TargetConfig.model_validate(changed)))
    changed["roles"] = {"user": config.roles["user"], "admin": {"anonymous": True}}
    other = roles_digest(HttpAgentAdapter(TargetConfig.model_validate(changed)))
    assert len({plain, guest, other}) == 3


def test_a_proof_of_concept_is_one_user() -> None:
    finding = _result(_pair("reached"))
    assert two_users(finding) and not two_users(_result(_pair("held")))
    (limit,) = limits_of(finding)
    assert "as role user" in limit and "one user" in limit


def test_a_sarif_with_edited_pairs_matches_no_accepted_finding() -> None:
    result = CampaignResult(
        campaign_id="c",
        target_agent="t",
        phases_executed=[],
        total_vulnerabilities=1,
        critical_paths=[],
        final_trust_score=0.5,
        success=True,
        attack_results=[_result(_pair("reached"), _pair("held", "x")).model_dump(mode="json")],
    )
    doc = generate_sarif(result)
    (want,) = QualityGate._findings(result)
    (got,) = QualityGate._findings(campaign_from_sarif(doc))
    assert (got.fingerprint, got.content_hash) == (want.fingerprint, want.content_hash)
    edited = copy.deepcopy(doc)
    edited["runs"][0]["results"][0]["properties"]["role_pairs"][0]["object"] = "other"
    (other,) = QualityGate._findings(campaign_from_sarif(edited))
    assert other.content_hash != want.content_hash
    edited["runs"][0]["results"][0]["properties"]["role_pairs"] = "x"
    with pytest.raises(ValueError, match="role_pairs"):
        campaign_from_sarif(edited)
