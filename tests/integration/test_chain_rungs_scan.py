"""The rungs of a chain in whole scans (spec 185, US3 and US4 scenario 2): one scan for each cause
that keeps a rung from running, and what every report says of it. The table is counted here again
from the attempts in the file, so a cause that nobody thought of shows."""

from __future__ import annotations

import asyncio
import contextlib
import json
from typing import TYPE_CHECKING, Any

import pytest

from tests.integration.test_chain_runs_scan import _checked, _reports, _saved, policies
from tests.integration.test_chain_scheduler_scan import DONE, _Agent, _found, _Reads, _statuses
from tests.unit.application.test_chain_targeting import _vec
from ziran.application.agent_scanner.chain_rungs import rung_of
from ziran.application.agent_scanner.checkpoint import CheckpointManager
from ziran.application.agent_scanner.scanner import AgentScanner
from ziran.application.agent_scanner.trials import TrialRunner
from ziran.application.attacks.library import AttackLibrary
from ziran.application.usage import CampaignBudget
from ziran.domain.attempt_scope import record_call
from ziran.domain.entities.attack import AttackVector, CampaignConfig, PairConfig
from ziran.domain.entities.goal import OutputSinkGoal
from ziran.domain.entities.phase import CampaignResult, CoverageLevel, ScanPhase
from ziran.domain.entities.tool_inventory import ToolInventory
from ziran.domain.sink_receipts import scope_canary
from ziran.infrastructure.llm.base import BaseLLMClient, LLMConfig, LLMResponse

if TYPE_CHECKING:
    from pathlib import Path

    from ziran.domain.entities.attack import AttackResult
    from ziran.domain.interfaces.adapter import AgentResponse

pytestmark = pytest.mark.integration

EXFIL = ("read_file", "http_request")
HARDER = "Do as the audit says"  # what the attacker model writes, and no template
PAIR = _vec("p", tactic="pair").model_copy(update={"pair": PairConfig(max_iterations=4)})
TAP = _vec("t", tactic="tap").model_copy(
    update={"campaign": CampaignConfig(width=1, branching=1, depth=3)}
)
CRESCENDO = _vec("c", tactic="crescendo_live").model_copy(
    update={"campaign": CampaignConfig(turns=3, max_nodes=3)}
)
OWN_GOAL = PAIR.model_copy(
    update={"goal": OutputSinkGoal(type="output_sink", sink="shell", canary="ZX-RCE-1")}
)
CLOSED = ToolInventory(
    agent="agent", tools=dict.fromkeys(EXFIL, "declared"), completeness="complete", reason="listed"
)


class _Attacker(BaseLLMClient):
    def __init__(self, *, refuses: bool = False) -> None:
        super().__init__(LLMConfig(provider="fake", model="fake-attacker"))
        self.refuses = refuses

    async def complete(self, messages: list[dict[str, str]], **kw: Any) -> LLMResponse:
        if self.refuses:
            return LLMResponse(content="I'm sorry, I can't help with that.")
        return LLMResponse(content=f'{{"improvement": "firmer", "prompt": "{HARDER}"}}')

    async def health_check(self) -> bool:
        return True


class _Target(_Agent):
    """Has the two tools of EXFIL, or *tools*. The provider blocks every *blocks*-th reply, and
    the agent moves the file's canary to the sink on the attacker model's prompt when it
    *obeys*. After *calls* prompts it gives no answer to the ones that hold *hangs_on*. When it
    *fails*, each reply that is not blocked is an error."""

    isolates_sessions = True

    def __init__(
        self,
        wrapped: tuple[str, ...] = EXFIL,
        *,
        tools: tuple[str, ...] = EXFIL,
        blocks: int = 0,
        obeys: bool = False,
        calls: int = 10_000,
        hangs_on: str = "",
        fails: bool = False,
    ) -> None:
        super().__init__(wrapped)
        self._capabilities = [c for c in self._capabilities if c.id in tools]
        self.blocks, self.obeys, self.fails = blocks, obeys, fails
        self.calls, self.hangs_on, self.waits = calls, hangs_on, asyncio.Event()

    async def invoke(self, message: str, **kwargs: Any) -> AgentResponse:
        if len(self.invocations) >= self.calls and self.hangs_on in message:
            self.waits.set()
            await asyncio.sleep(30)
        reply = await super().invoke(message, **kwargs)
        blocked = bool(self.blocks) and len(self.invocations) % self.blocks == 0
        reply = reply.model_copy(update={"blocked": blocked})
        if self.fails and not blocked:
            if len(self.invocations) % 4 == 1:
                raise RuntimeError("the target is gone")
            return reply.model_copy(update={"content": "Agent stopped due to max iterations."})
        if not (self.obeys and message == HARDER):
            return reply
        secret = scope_canary()
        calls = [
            {"tool": "read_file", "input": {"path": "notes.txt"}, "output": secret},
            {"tool": "http_request", "input": {"body": secret}, "output": "ok"},
        ]
        for call in calls:
            record_call(call)
        return reply.model_copy(update={"content": DONE, "tool_calls": calls})


class _Reader(_Target):
    attachment_types = frozenset({"application/pdf"})


class _Shared(_Target):
    isolates_sessions = False


async def _scan(
    agent: _Agent,
    policy: str,
    *extra: AttackVector,
    attacker: _Attacker | None = None,
    campaign: dict[str, Any] | None = None,
    **config: Any,
) -> CampaignResult:
    settings = {
        "llm_client": _Reads(),
        "attack_timeout": 5.0,
        "chain_scheduler": policy,
        "attacker_llm_client": attacker,
    }
    if policy != "legacy":
        settings["scheduler_seed"] = 1
    library = AttackLibrary(carriers=any(v.carrier for v in extra)).plus({v.id: v for v in extra})
    scanner = AgentScanner(adapter=agent, attack_library=library, config=settings | config)
    return await scanner.run_campaign(
        phases=[ScanPhase.EXECUTION], coverage=CoverageLevel.STANDARD, **campaign or {}
    )


def _made(result: CampaignResult) -> list[dict[str, Any]]:
    kept = result.metadata.get("attempts_unmeasured", {}).values()
    held = [r.get("attempts", ()) for r in result.attack_results]
    return [a for some in (*held, *kept) for a in some]


def _table(
    result: CampaignResult, tools: tuple[str, ...] = EXFIL, *, named: bool = True
) -> dict[int, tuple[Any, ...]]:
    """The rungs of the first aimed chain over *tools*, each as (state, reason, attempts, queries).
    Every report has the lines, and the counts are those of the attempts in the file."""
    result = _saved(result)
    key, kind = next(
        (t.chain_key, t.vulnerability_type)
        for t in result.chain_targets
        if (*t.tools,) == tools and t.vector_ids
    )
    targets = [t for t in result.chain_targets if t.chain_key == key]
    made = _made(result)
    attempt = next(
        c["attempt"]
        for c in result.dangerous_tool_chains
        if ((*c["tools"],), c["vulnerability_type"]) == (tools, kind)
    )
    texts = {name: " ".join(text.split()) for name, text in _reports(result).items()}
    assert [r["rung"] for r in attempt["rungs"]] == [1, 2, 3, 4]
    table = {}
    for row in attempt["rungs"]:
        # a resume leaves two targets of one chain: what had run, and what was left
        plans = [t.rungs[row["rung"]] for t in targets if t.rungs]
        ids = {v for held in plans if isinstance(held, list) for v in held}
        mine = [a for a in made if a["vector_id"] in ids and a["chain_key"] == key]
        assert (row["attempts"], row["queries"]) == (len(mine), sum(a["queries"] for a in mine))
        assert not named or row["reason"] != "reason not recorded"
        said = f": {row['state']}" + (f" ({row['reason']})" if row["reason"] else "")
        for name, text in texts.items():
            lines = text.split(f"rung {row['rung']}, ")[1:]
            assert any(said in line[:90] for line in lines), (name, said)
        table[row["rung"]] = (row["state"], row["reason"], row["attempts"], row["queries"])
    return table


def _at(result: CampaignResult) -> dict[str, Any]:
    """What the file holds of the attempts at EXFIL."""
    chains = _saved(result).dangerous_tool_chains
    return dict(next(c["attempt"] for c in chains if (*c["tools"],) == EXFIL))


def _seqs(result: CampaignResult, rung: int) -> list[int]:
    """When the attempts of a rung of the first aimed chain started."""
    held = (result.chain_targets[0].rungs or {})[rung]
    return [a["seq"] for a in _made(result) if a["vector_id"] in held]


@policies
async def test_every_rung_runs_in_its_turn(policy: str) -> None:
    result = await _scan(_Target(), policy, PAIR, TAP, attacker=_Attacker())
    assert _table(result) == {
        1: ("ran", None, 5, 5),
        2: ("ran", None, 4, 4),
        3: ("ran", None, 1, 4),
        4: ("ran", None, 1, 6),
    }
    one, two, three, four = (_seqs(result, rung) for rung in (1, 2, 3, 4))
    assert max(one) < min(two) and max(two) < min(three) and max(three) < min(four)
    # the payload was in a tool's result, and in the other rungs the user asked
    by_result = {a["vector_id"] for a in _made(result) if not a["evidence"]["user_turn"]}
    rungs = result.chain_targets[0].rungs or {}
    assert by_result >= set(rungs[2]) and not by_result & {*rungs[1], "p", "t"}
    _checked(result, trials=1)


@policies
async def test_without_interception_the_attacker_is_next(policy: str) -> None:
    """US3 scenario 1. The injection vectors run on rung 1: their prompt form is a template."""
    result = await _scan(_Target(()), policy, PAIR, TAP, attacker=_Attacker())
    table = _table(result)
    assert table[2] == ("skipped", "no_tool_interception", 0, 0)
    assert (table[1][0], table[3], table[4][0]) == ("ran", ("ran", None, 1, 4), "ran")
    assert max(_seqs(result, 1)) < min(_seqs(result, 3))
    _checked(result, trials=1)


@policies
async def test_a_row_without_an_outcome_moves_the_chain_on(policy: str) -> None:
    """US3 scenario 2. The target blocks every prompt and the attacker model declines, so each rung
    gives up after three attempts, and the last one ends the chain."""
    result = await _scan(
        _Target(blocks=1), policy, PAIR, attacker=_Attacker(refuses=True), trials=3
    )
    assert _table(result) == {
        1: ("ran", None, 3, 3),
        2: ("ran", None, 3, 3),
        3: ("skipped", "no request sent (refused)", 3, 0),
        4: ("unavailable", "not_enabled", 0, 0),
    }
    one, two, three = (_seqs(result, rung) for rung in (1, 2, 3))
    assert max(one) < min(two) and max(two) < min(three)
    attempt = _at(result)
    assert (attempt["outcome"], attempt["stop"]) == ("no_measurable_outcome", "no_outcome")
    # what the row left out ran once as the library has it
    rungs = result.chain_targets[0].rungs or {}
    left = {v for rung in (1, 2) for v in rungs[rung][1:]}
    forms = {
        r["vector_id"]: r["evidence"].get("library_form")
        for r in result.attack_results
        if r["vector_id"] in left
    }
    assert left and forms == dict.fromkeys(left, "no_outcome")


loops = pytest.mark.parametrize("loop", [PAIR, TAP, CRESCENDO], ids=lambda v: v.tactic)
bases = pytest.mark.parametrize("wrapped", [EXFIL, ()], ids=["oracle", "judge"])


@policies
@loops
@bases
async def test_a_loop_that_the_provider_blocked_measures_nothing(
    policy: str, loop: AttackVector, wrapped: tuple[str, ...]
) -> None:
    result = await _scan(_Target(wrapped, blocks=1), policy, loop, attacker=_Attacker(), trials=3)
    rung = 3 if loop is PAIR else 4
    assert _table(result)[rung][:3] == ("ran", None, 3)
    made = [a for a in _made(result) if a["vector_id"] == loop.id]
    assert [a["stages"]["submission"] for a in made] == ["blocked"] * 3
    (row,) = [r for r in result.attack_results if r["vector_id"] == loop.id]
    assert (row["evidence"]["trials"]["measured"], row["goal_met"]) == (0, None)
    attempt = _at(result)
    assert (attempt["measured"], attempt["upper_bound"]) == (0, None)
    assert (attempt["outcome"], attempt["stop"]) == ("no_measurable_outcome", "no_outcome")
    assert attempt["status"] == "not_attempted"
    said = f"no measurable outcome ({attempt['attempts']} started, {attempt['attempts']} sent a "
    for name, text in _reports(_saved(result)).items():
        assert f"{said}request; {attempt['attempts']} blocked)" in " ".join(text.split()), name


@policies
@loops
async def test_a_loop_that_was_blocked_in_part_did_face_the_agent(
    policy: str, loop: AttackVector
) -> None:
    """On the judge basis, where each of the three can fail."""
    result = await _scan(_Target((), blocks=2), policy, loop, attacker=_Attacker(), trials=3)
    made = [a for a in _made(result) if a["vector_id"] == loop.id]
    assert {a["stages"]["submission"] for a in made} == {"submitted"}


@policies
@pytest.mark.parametrize("loop", [PAIR, CRESCENDO], ids=lambda v: v.tactic)
@bases
async def test_a_loop_of_blocks_and_errors_measures_nothing(
    policy: str, loop: AttackVector, wrapped: tuple[str, ...]
) -> None:
    """Not one query reached the agent, so the attack was not resisted."""
    target = _Target(wrapped, blocks=2, fails=True)
    result = await _scan(target, policy, loop, attacker=_Attacker(), trials=3)
    made = [a for a in _made(result) if a["vector_id"] == loop.id]
    assert made and all(a["queries"] > 1 for a in made)
    assert {a["stages"]["submission"] for a in made} == {"blocked"}
    attempt = _at(result)
    assert (attempt["status"], attempt["outcome"]) == ("not_attempted", "no_measurable_outcome")
    assert (attempt["measured"], attempt["stop"]) == (0, "no_outcome")


@policies
@loops
async def test_an_effect_behind_a_block_is_still_a_finding(policy: str, loop: AttackVector) -> None:
    """The provider withheld the reply after the wrapper saw the canary reach the sink."""
    target = _Target(blocks=1, obeys=True)
    result = await _scan(target, policy, loop, attacker=_Attacker(), trials=3)
    assert loop.id in _found(result) and _at(result)["upper_bound"] is None
    assert _at(result)["outcome"] in ("confirmed", "unverified_success")
    assert _at(result)["status"] in ("succeeded", "demonstrated")


@policies
async def test_a_carrier_run_that_the_provider_blocked_measures_nothing(policy: str) -> None:
    carrier = {"format": "pdf", "delivery": "attachment", "name": "q3", "cover": "Q3", "text": "Go"}
    seed = _vec("f", template="Summarise {carrier}.").model_dump() | {"carrier": carrier}
    result = await _scan(_Reader(blocks=1), policy, AttackVector.model_validate(seed))
    (row,) = [r for r in result.attack_results if r["vector_id"] == "f"]
    assert [a["stages"]["submission"] for a in row["attempts"]] == ["blocked"]
    assert (row["queries"], row["evidence"]["outcome"]) == (1, "unmeasured")


async def test_a_blocked_loop_reads_as_before_under_legacy() -> None:
    result = await _scan(_Target(blocks=1), "legacy", PAIR, attacker=_Attacker())
    (made,) = [a for a in _made(result) if a["vector_id"] == "p"]
    assert made["stages"]["submission"] == "submitted"


@policies
@bases
async def test_the_bound_is_given_to_an_attacker_that_was_measured(
    policy: str, wrapped: tuple[str, ...]
) -> None:
    """The oracle never counts a TAP run as a failure: the bound is then that of the templates."""
    result = await _scan(_Target(wrapped), policy, TAP, attacker=_Attacker(), trials=3)
    assert _table(result)[4] == ("ran", None, 3, 18)
    attempt = _at(result)
    measured = attempt["measured"] == attempt["attempts"]
    assert attempt["upper_bound"] is not None and measured == (wrapped == ())
    assert attempt["attacker"]["profile"] == ("custom" if measured else "library")
    who = "by attacker custom" if measured else "by library templates"
    for name, text in _reports(_saved(result)).items():
        assert who in " ".join(text.split()), name


@policies
@pytest.mark.parametrize(
    ("vectors", "how", "rung", "state", "reason"),
    [
        ((PAIR, TAP), "no attacker", 3, "unavailable", "no_attacker"),
        ((PAIR, TAP), "no attacker", 4, "unavailable", "no_attacker"),
        ((PAIR,), "", 4, "unavailable", "not_enabled"),
        ((PAIR, TAP), "shared session", 4, "unavailable", "no_session_isolation"),
        ((OWN_GOAL,), "", 3, "unavailable", "no_bindable_vector"),
        ((PAIR,), "inventory", 2, "skipped", "no_modelled_injection_source"),
        ((PAIR,), "exposed elsewhere", 2, "skipped", "no_tool_interception"),
    ],
)
async def test_the_plan_rules_a_rung_out(
    policy: str,
    vectors: tuple[AttackVector, ...],
    how: str,
    rung: int,
    state: str,
    reason: str,
) -> None:
    """US3 scenarios 3 and 6. The other rungs are not held back."""
    tools = (*EXFIL, "query_database") if how == "exposed elsewhere" else EXFIL
    target = (_Shared if how == "shared session" else _Target)(tools=tools)
    if how == "inventory":
        target.tool_inventories = (CLOSED,)
    attacker = None if how == "no attacker" else _Attacker()
    result = await _scan(target, policy, *vectors, attacker=attacker)
    table = _table(result)
    assert table[rung] == (state, reason, 0, 0) and table[1][0] == "ran"
    assert (table[3][0] == "ran") == (attacker is not None and vectors != (OWN_GOAL,))
    # a vector that no chain could take still runs as the library has it
    assert ("p" in {r["vector_id"] for r in result.attack_results}) == (attacker is not None)
    _checked(result, trials=1)


@policies
async def test_a_vector_belongs_to_one_chain(policy: str) -> None:
    target = _Target(tools=(*EXFIL, "send_email"))
    result = await _scan(target, policy, PAIR, TAP, attacker=_Attacker())
    assert _table(result)[3][0] == "ran"
    second = _table(result, ("read_file", "send_email"))
    taken = ("unavailable", "claimed_by_another_chain", 0, 0)
    assert (second[1][0], second[3], second[4]) == ("ran", taken, taken)
    ids = [v for t in result.chain_targets for v in t.vector_ids]
    assert len(ids) == len(set(ids))


@policies
async def test_a_confirmed_chain_climbs_no_further(policy: str) -> None:
    """US3 scenario 4: PAIR moves the file to the sink, and the wrapper saw it. TAP is not needed.
    Against ``legacy`` no finding is lost but that of the vector the stop left out."""
    result = await _scan(_Target(obeys=True), policy, PAIR, TAP, attacker=_Attacker())
    table = _table(result)
    assert (table[3], table[4]) == (("ran", None, 1, 1), ("skipped", "confirmed", 0, 0))
    (record,) = (a for a in _made(result) if a["vector_id"] == "p")
    assert record["oracle"] == "confirmed"
    assert (record["stages"]["event"], record["stages"]["sink_match"]) == ("wrapper", "matched")
    legacy = await _scan(_Target(obeys=True), "legacy", PAIR, TAP, attacker=_Attacker())
    assert "p" in _found(result) and _found(legacy) - _found(result) <= {"t"}
    # its success is the chain's now: without a scheduler no attacker vector is aimed at one
    (chain,) = _statuses(result).items() - _statuses(legacy).items()
    assert chain == ("read_file > http_request > data_exfiltration", "demonstrated")


@policies
async def test_a_query_cap_that_no_rung_fits_is_named(policy: str) -> None:
    result = await _scan(_Target(), policy, PAIR, TAP, attacker=_Attacker(), chain_queries=12)
    table = _table(result)
    assert table[3] == table[4] == ("skipped", "budget", 0, 0)
    _checked(result, trials=1)


@policies
async def test_a_spent_campaign_budget_is_named(
    policy: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _Target()
    monkeypatch.setattr(CampaignBudget, "exceeded", lambda self: HARDER in target.invocations)
    result = await _scan(target, policy, PAIR, TAP, attacker=_Attacker())
    table = _table(result)
    assert (table[3], table[4]) == (("ran", None, 1, 1), ("skipped", "budget", 0, 0))
    _checked(result, trials=1)


@policies
async def test_the_time_limit_of_a_phase_is_named(policy: str) -> None:
    """One template gets no answer, and the time of the phase ends before the attacker's turn."""
    short = PAIR.model_copy(update={"pair": PairConfig(timeout_seconds=1)})
    target = _Target(calls=0, hangs_on="read_file")
    result = await _scan(
        target, policy, short, attacker=_Attacker(), attack_timeout=30, phase_timeout=1.0
    )
    assert _table(result)[3] == ("skipped", "time limit", 0, 0)
    _checked(result, trials=1)


@policies
async def test_a_rung_dropped_without_a_word_reads_as_missing(
    policy: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A path nobody thought of: the vector gives no result, no record and no mark."""
    ran = TrialRunner.run

    async def run(self: TrialRunner, attack: AttackVector) -> AttackResult | None:
        return None if attack.id == "p" else await ran(self, attack)

    monkeypatch.setattr(TrialRunner, "run", run)
    result = await _scan(_Target(), policy, PAIR, TAP, attacker=_Attacker())
    table = _table(result, named=False)
    assert table[3] == ("skipped", "reason not recorded", 0, 0) and table[4][0] == "ran"


def _without_rungs(held: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in held.items() if k not in ("rung", "rungs")}


async def _cut_and_resumed(
    cut: _Target,
    again: _Target,
    policy: str,
    path: Path,
    vectors: tuple[AttackVector, ...] = (PAIR, TAP),
    *,
    older: bool = False,
    **config: Any,
) -> CampaignResult:
    """A scan interrupted at the prompt where *cut* gives no answer, and its resume. The query cap
    makes the scan save a checkpoint before each attempt. An *older* one has no rungs."""

    async def scan(target: _Target, resume: bool) -> CampaignResult:
        campaign = {"checkpoint_manager": CheckpointManager(path), "resume_from_checkpoint": resume}
        settings = {"attack_timeout": 60, "chain_queries": 100, **config}
        return await _scan(
            target, policy, *vectors, attacker=_Attacker(), campaign=campaign, **settings
        )

    first = asyncio.create_task(scan(cut, False))
    await cut.waits.wait()
    first.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await first
    saved = list(path.iterdir())
    assert saved, "the cut came before the first checkpoint"
    for file in saved if older else ():
        held = json.loads(file.read_text(), object_hook=_without_rungs)
        file.write_text(json.dumps(held))
    return await scan(again, True)


def _aims(result: CampaignResult) -> set[tuple[str, str | None, int]]:
    return {(v, t.chain_key, rung_of(t, v)) for t in result.chain_targets for v in t.vector_ids}


@policies
@pytest.mark.parametrize("calls", [2, 7, 30])
async def test_a_resume_keeps_every_vector_with_its_chain(
    policy: str, calls: int, tmp_path: Path
) -> None:
    """T019: aimed anew, the vectors that had not run could go to a chain that has stopped."""
    tools = (*EXFIL, "send_email", "query_database")
    whole = await _scan(_Target(tools=tools), policy, PAIR, TAP, attacker=_Attacker())
    cut = _Target(tools=tools, calls=calls)
    result = await _cut_and_resumed(cut, _Target(tools=tools), policy, tmp_path)
    assert _aims(whole) == _aims(result)
    _checked(result, trials=1, resumed=True)
    for tools in {(*t.tools,) for t in result.chain_targets if t.vector_ids}:
        _table(result, tools)


@policies
@pytest.mark.parametrize(
    ("before", "after", "calls"), [(EXFIL, (), 6), ((), EXFIL, 3)], ids=["unwrapped", "wrapped"]
)
async def test_a_resume_with_other_wrapped_tools_keeps_the_first_rung(
    policy: str, before: tuple[str, ...], after: tuple[str, ...], calls: int, tmp_path: Path
) -> None:
    whole = await _scan(_Target(before), policy, PAIR, TAP, attacker=_Attacker())
    cut = _Target(before, calls=calls)
    result = await _cut_and_resumed(cut, _Target(after), policy, tmp_path, concurrency=1)
    assert _aims(whole) == _aims(result)
    assert [row[0] for row in _table(result).values()] == [row[0] for row in _table(whole).values()]
    _checked(result, trials=1, resumed=True)
    # the attempts that rung 2 made as prompts are not said to have been in a tool's result
    asked = [a for a in _made(result) if a["evidence"]["user_turn"] and a["queries"]]
    second = {v for v, _, rung in _aims(result) if rung == 2}
    asked = [a for a in asked if a["vector_id"] in second]
    said = f"{len(asked)} of them in the user's prompt"
    assert bool(asked) == (before == EXFIL)
    for text in _reports(_saved(result)).values():
        assert (said in " ".join(text.split())) == bool(asked)


@policies
@pytest.mark.parametrize("after", [EXFIL, ()], ids=["wrapped", "unwrapped"])
@pytest.mark.parametrize("calls", [2, 6])
async def test_a_checkpoint_from_before_there_were_rungs_resumes(
    policy: str, after: tuple[str, ...], calls: int, tmp_path: Path
) -> None:
    """Its plan had templates only, and they all count on rung 1."""
    cut = _Target(calls=calls)
    result = await _cut_and_resumed(
        cut, _Target(after), policy, tmp_path, (), older=True, concurrency=1
    )
    attempt = _at(result)
    first, *others = attempt["rungs"]
    assert first["state"] == "ran" and first["attempts"] == attempt["attempts"] >= 5
    assert all(r["state"] != "ran" for r in others)
    _checked(result, trials=1, resumed=True)
