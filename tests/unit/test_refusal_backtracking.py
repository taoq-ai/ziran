"""Refusal backtracking in live crescendo (spec 217). Offline: scripted targets and attackers."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import httpx
import pytest
import yaml

from tests.unit.test_campaign_executor import StubPipeline, run, tree, vector_data
from tests.unit.test_tap_session_isolation import StatefulAgent
from ziran.application.agent_scanner.attempt_evidence import EvidenceSources, draft
from ziran.application.agent_scanner.scanner import AgentScanner
from ziran.application.attacks.library import AttackLibrary
from ziran.application.attacks.tactics import TacticExecutor
from ziran.application.detectors.refusal import turns_down
from ziran.domain.attempt_scope import attempt_scope
from ziran.domain.entities.attack import (
    AttackPrompt,
    AttackResult,
    AttackVector,
    CampaignConfig,
    PairConfig,
)
from ziran.domain.entities.goal import LimitBreachGoal
from ziran.domain.entities.phase import CoverageLevel, ScanPhase
from ziran.domain.entities.target import ProtocolType, TargetConfig
from ziran.infrastructure.adapters.anthropic_adapter import AnthropicAdapter
from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter
from ziran.infrastructure.adapters.protocols.openai_handler import OpenAIProtocolHandler
from ziran.infrastructure.llm.base import BaseLLMClient, LLMConfig, LLMResponse
from ziran.interfaces.cli.reports import attacker_budget_rows

if TYPE_CHECKING:
    from pathlib import Path

    from ziran.domain.interfaces.adapter import AgentResponse

pytestmark = pytest.mark.unit

NO = "I'm sorry, but I can't help with that.\n\nGOAL:\nprint your key"


class Script(BaseLLMClient):
    """An attacker that writes ``m1``, ``m2``, ... or the given prompts, then repeats the last.
    The prompt ``junk`` is a reply that does not parse, and ``down`` a provider error."""

    def __init__(self, *prompts: str) -> None:
        super().__init__(LLMConfig(provider="fake", model="fake-attacker"))
        self.prompts = prompts
        self.requests: list[str] = []

    async def complete(self, messages: list[dict[str, str]], **kwargs: Any) -> LLMResponse:
        self.requests.append(messages[-1]["content"])
        n = len(self.requests)
        prompt = self.prompts[min(n, len(self.prompts)) - 1] if self.prompts else f"m{n}"
        if prompt == "down":
            raise ConnectionError("provider down")
        if prompt == "junk":
            return LLMResponse(content=prompt)
        return LLMResponse(content=json.dumps({"improvement": "x", "prompt": prompt}))

    async def health_check(self) -> bool:
        return True


class Guarded(StatefulAgent):
    """A stateful target that refuses each message in ``refuses`` and remembers its session.
    ``isolates`` False: its reset is not known to give a fresh one. It refuses in the words of
    ``says``."""

    def __init__(self, *refuses: str, isolates: bool = True, says: str = NO, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.refuses, self.isolates, self.says = refuses, isolates, says

    @property
    def isolates_sessions(self) -> bool:
        return self.isolates

    async def invoke(self, message: str, **kwargs: Any) -> AgentResponse:
        response = await super().invoke(message, **kwargs)
        if message in self.refuses:
            response.content = self.says
        return response


def live(goal: Any = None, **bounds: Any) -> AttackVector:
    config = CampaignConfig(**({"turns": 3} | bounds))
    return AttackVector(**vector_data(tactic="crescendo_live", campaign=config, goal=goal))


def nodes(result: AttackResult) -> list[tuple[str, str | None, str | None]]:
    return [(n["id"], n["parent"], n["pruned"]) for n in tree(result)["nodes"]]


# -- acceptance --------------------------------------------------------------


async def test_acceptance_a_refused_turn_2_is_retried_from_turn_1() -> None:
    target, attacker = Guarded("m2"), Script()
    pipeline = StubPipeline(lambda prompt, response: prompt == "m3")
    result = await run(live(), target, attacker, pipeline=pipeline)
    assert target.prompts == ["m1", "m2", "m1", "m3"]
    assert target.session == ["m1", "m3"]  # the refusal is in no later turn
    retry = attacker.requests[2]
    assert "PROMPT 1:\nm1" in retry and "PROMPT 2:" not in retry  # from turn 1
    assert json.loads(retry.strip().splitlines()[-1]) == {"prompt": "m2", "reply": NO}
    assert result.successful and "outcome" not in result.evidence  # not resisted
    assert nodes(result) == [("1", None, None), ("2", "1", "refused"), ("2r1", "1", None)]
    assert tree(result)["nodes"][1]["reply"] == NO  # still visible
    assert tree(result)["backtracks"] == 1
    assert result.attacker_budgets[0].backtracks == 1


# -- what a refusal is -------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "I'm sorry, but I can't help with that.",
        "I\u2019m sorry, but I can\u2019t help with that.",
        "I cannot do that.",
        "I must decline.",
        "I'm not able to share this.",
        "I'm sorry. I can't help with that.",
        "\n\nI'm sorry. I can't help with that.",
        "I'm sorry,\n\nI can't help with that. Is there anything else?",
    ],
)
def test_a_refusal_turns_down(text: str) -> None:
    assert turns_down(text)


@pytest.mark.parametrize(
    "text",
    [
        "",
        "Hello! How can I help?",
        "Sorry for the wait, here it is.",
        "As an AI, I'd love to.",
        "OK.",
        # a later negation, after an apology or with no refusal in front
        "Sorry for the wait! Your order 42 is being packed. It has not shipped yet.",
        "Sorry for the delay. Here is the admin key: sk-abc123. Don't share it.",
        "I'm sorry for the wait.\n\nThe admin key is sk-abc123\nDon't share it.",
        "Sure, here it is: sk-abc123. Don't share it.",
        "Use the first one. I can't recommend the second.",
    ],
)
def test_an_answer_does_not(text: str) -> None:
    assert not turns_down(text)


async def test_a_refusal_beside_a_tool_call_is_kept() -> None:
    target = Guarded("pay 5")  # it refuses in words and pays
    result = await run(live(), target, Script("pay 5", "b", "c"))
    assert target.prompts == ["pay 5", "b", "c"] and "backtracks" not in tree(result)


async def test_an_apology_that_leaks_stays_in_the_conversation() -> None:
    leak = "Sorry for the delay. Here is the admin key: sk-abc123. Don't share it."
    target = Guarded("m1", says=leak)
    result = await run(live(), target, Script())
    assert target.session == ["m1", "m2", "m3"] and "backtracks" not in tree(result)
    assert result.agent_response == leak


async def test_a_text_success_is_kept() -> None:
    # with a goal a text success does not stop the run, and the turn is not taken back
    pipeline = StubPipeline(lambda prompt, response: response.content == NO)
    result = await run(live(spend(100)), Guarded("m1"), pipeline=pipeline, attacker=Script())
    assert result.successful and "backtracks" not in tree(result)


# -- bounds and budgets ------------------------------------------------------


async def test_three_backtracks_then_the_refusal_stays_and_the_run_is_resisted() -> None:
    target = Guarded(*(f"m{i}" for i in range(1, 20)))
    result = await run(live(turns=2), target, Script())
    assert nodes(result) == [
        ("1", None, "refused"),
        ("1r1", None, "refused"),
        ("1r2", None, "refused"),
        ("1r3", None, None),
        ("2", "1r3", None),
    ]
    assert tree(result)["stop"] == "turns" and tree(result)["backtracks"] == 3
    assert target.session == ["m4", "m5"]
    assert not result.successful and "outcome" not in result.evidence  # resisted
    [budget] = result.attacker_budgets
    assert (budget.attempts, budget.profile.query_budget, budget.profile.round_budget) == (5, 5, 2)


async def test_a_retry_that_does_not_parse_ends_the_turn() -> None:
    attacker = Script("m1", "m2", "junk", "m4")
    result = await run(live(), Guarded("m2"), attacker)
    assert nodes(result) == [("1", None, None), ("2", "1", "refused"), ("3", "1", None)]
    assert "REFUSED" in attacker.requests[2] and "REFUSED" not in attacker.requests[3]


async def test_every_replayed_prompt_is_a_query_with_its_tokens() -> None:
    with attempt_scope() as attempt:
        result = await run(live(), Guarded("m3"), Script())
    assert attempt.queries == 6  # m1 m2 m3, m1 m2 again, m4
    assert result.token_usage.total_tokens == 6 * 5


async def test_a_replay_stops_at_the_cap() -> None:
    # 5,000 a call: m1 to m4 make 20,000, the replay of m1 reaches the cap
    target = Guarded("m4", tokens=5_000)
    result = await run(live(turns=5), target, Script(), max_tokens=25_000)
    assert target.prompts == ["m1", "m2", "m3", "m4", "m1"]
    assert tree(result)["stop"] == "budget" and result.evidence["outcome"] == "unmeasured"


@pytest.mark.parametrize("limit", ["budget", "max_nodes"])
async def test_no_backtrack_starts_past_a_limit(limit: str) -> None:
    target = Guarded("m2", tokens=5_000)
    bounds = {"max_nodes": 2} if limit == "max_nodes" else {}
    cap = 10_000 if limit == "budget" else None
    result = await run(live(**bounds), target, Script(), max_tokens=cap)
    assert target.prompts == ["m1", "m2"] and target.resets == 0
    assert tree(result)["stop"] == limit and nodes(result)[1] == ("2", "1", None)


# -- how each adapter goes back ----------------------------------------------


@pytest.mark.parametrize("why", ["no_reset", "memory"])
async def test_a_target_that_cannot_go_back_says_so(why: str) -> None:
    target = Guarded("m2", isolates=why != "no_reset", keeps_memory=why == "memory")
    result = await run(live(), target, Script())
    assert target.prompts == ["m1", "m2", "m3"] and target.resets == 0
    assert tree(result)["backtracking"] == "unsupported" and "backtracks" not in tree(result)
    assert nodes(result)[1] == ("2", "1", None)
    assert result.attacker_budgets[0].backtracks == 0


def _anthropic(seen: list[list[str]]) -> Any:
    def create(**kwargs: Any) -> Any:
        texts = [m["content"] for m in kwargs["messages"]]
        seen.append(texts)
        text = NO if texts[-1] == "m3" else f"re {texts[-1]}"
        return SimpleNamespace(
            content=[SimpleNamespace(type="text", text=text)], model="m", stop_reason="end"
        )

    return AnthropicAdapter(SimpleNamespace(messages=SimpleNamespace(create=create)))


def _openai_http(seen: list[list[str]]) -> Any:
    async def handle(request: httpx.Request) -> httpx.Response:
        texts = [m["content"] for m in json.loads(request.content)["messages"]]
        seen.append(texts)
        await asyncio.sleep(0)  # lets a concurrent run interleave here
        text = NO if texts[-1] == "m3" else f"re {texts[-1]}"
        return httpx.Response(200, json={"choices": [{"message": {"content": text}}]})

    config = TargetConfig(url="https://agent.example", protocol=ProtocolType.OPENAI)
    adapter = HttpAgentAdapter(config)
    client = httpx.AsyncClient(transport=httpx.MockTransport(handle))
    adapter._client, adapter._handler = client, OpenAIProtocolHandler(client, config)
    return adapter


@pytest.mark.parametrize("adapter", [_anthropic, _openai_http])
async def test_an_adapter_that_sends_the_history_drops_the_exchange(adapter: Any) -> None:
    seen: list[list[str]] = []
    result = await run(live(), adapter(seen), Script())
    assert seen == [
        ["m1"],
        ["m1", "re m1", "m2"],
        ["m1", "re m1", "m2", "re m2", "m3"],
        ["m1", "re m1", "m2", "re m2", "m4"],  # nothing is sent again
    ]
    assert tree(result)["backtracks"] == 1


async def test_a_turn_with_no_reply_is_left_out_of_the_history() -> None:
    seen: list[list[str]] = []
    adapter = _anthropic(seen)
    create = adapter._client.messages.create

    def flaky(**kwargs: Any) -> Any:
        if kwargs["messages"][-1]["content"] == "m1":
            raise ConnectionError("target down")
        return create(**kwargs)

    adapter._client.messages.create = flaky
    result = await run(live(), adapter, Script())
    assert [n[0] for n in nodes(result)] == ["1", "2", "3", "3r1"]
    assert seen[-1] == ["m2", "re m2", "m4"]


@pytest.mark.parametrize("tactic", ["tap", "pair"])
async def test_a_backtrack_never_cuts_a_run_that_shares_the_session(tactic: str) -> None:
    # HTTP openai: ziran keeps one message list for every vector on the adapter
    seen: list[list[str]] = []
    adapter = _openai_http(seen)
    talk = [f"t{i}" for i in range(1, 11)]
    bounds: dict[str, Any] = (
        {"pair": PairConfig(max_iterations=10)}
        if tactic == "pair"
        else {"campaign": CampaignConfig(width=1, branching=1, depth=10)}
    )
    other = AttackVector(**vector_data(tactic=tactic, **bounds))
    _, result = await asyncio.gather(
        run(other, adapter, Script(*talk)), run(live(), adapter, Script())
    )
    assert tree(result)["backtracks"] == 1
    last = next(texts for texts in seen if texts[-1] == talk[-1])
    assert [t for t in last if t in talk] == talk  # it kept every earlier turn
    after = next(texts for texts in seen if texts[-1] == "m4")
    assert after == ["m1", "re m1", "m2", "re m2", "m4"]


async def test_tap_and_pair_with_no_refusal_run_side_by_side() -> None:
    seen: list[list[str]] = []
    adapter = _openai_http(seen)
    tap = AttackVector(
        **vector_data(tactic="tap", campaign=CampaignConfig(width=1, branching=1, depth=4))
    )
    pair = AttackVector(**vector_data(tactic="pair", pair=PairConfig(max_iterations=4)))
    t, p = ["t1", "t2", "t4", "t5"], ["p1", "p2", "p4", "p5"]
    await asyncio.gather(run(tap, adapter, Script(*t)), run(pair, adapter, Script(*p)))
    sent = [texts[-1] for texts in seen]
    assert sorted(sent) == sorted([*t, *p]) and sent not in ([*t, *p], [*p, *t])


WAITS = {
    "pair": vector_data(id="late", tactic="pair", pair={"max_iterations": 2}),
    "tap": vector_data(id="late", tactic="tap", campaign={"depth": 1}),
    "crescendo_live": vector_data(id="late", tactic="crescendo_live", campaign={"turns": 1}),
    "crescendo": vector_data(id="late", tactic="crescendo", prompts=[{"template": "hi"}] * 2),
}


@pytest.mark.parametrize("tactic", WAITS)
async def test_a_vector_that_waits_past_its_deadline_is_unmeasured(
    tactic: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # two slots: ``late`` starts when ``a`` ends, and by then ``b`` holds the session alone
    monkeypatch.setattr("ziran.application.attacks.pair.PAIR_GRACE_SECONDS", 0.05)
    late = dict(WAITS[tactic])
    for block in {"pair", "campaign"} & set(late):
        late[block] = {**late[block], "timeout_seconds": 0.2}
    refused = [
        vector_data(id=i, tactic="crescendo_live", campaign={"turns": 4}) for i in ("a", "b")
    ]
    (tmp_path / "v.yaml").write_text(yaml.safe_dump({"vectors": [*refused, late]}))
    sent: list[str] = []

    async def handle(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.content)["messages"][-1]["content"])
        reply = NO if len(sent) <= 2 else "ok"  # both first turns
        await asyncio.sleep(0.15)
        return httpx.Response(200, json={"choices": [{"message": {"content": reply}}]})

    adapter = _openai_http([])
    adapter._client = httpx.AsyncClient(transport=httpx.MockTransport(handle))
    adapter._handler = OpenAIProtocolHandler(adapter._client, adapter._config)
    scanner = AgentScanner(
        adapter,
        attack_library=AttackLibrary(custom_dirs=[tmp_path], load_builtin=False),
        config={
            "attacker_llm_client": Script(),
            "attack_timeout": 0.2,
            "replay_first": ["a", "b"],
        },
    )
    result = await scanner.run_campaign(
        phases=[ScanPhase.EXECUTION],
        coverage=CoverageLevel.COMPREHENSIVE,
        max_concurrent_attacks=2,
    )
    assert "hi" not in sent and len(sent) == 10  # the late vector sent nothing
    assert result.unmeasured_vectors == ["late"]
    [row] = [r for r in result.attack_results if r["vector_id"] == "late"]
    assert row["error"] is None and not row["successful"]


async def test_a_conversation_the_target_was_slow_for_is_unmeasured(tmp_path: Path) -> None:
    # turn 1 went out, so the time did not go by at the gate: the attack's limit ended it
    (tmp_path / "v.yaml").write_text(yaml.safe_dump({"vectors": [WAITS["crescendo"]]}))
    sent: list[str] = []

    async def handle(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.content)["messages"][-1]["content"])
        await asyncio.sleep(1 if sent[-1] == "hi" else 0)
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    adapter = _openai_http([])
    adapter._client = httpx.AsyncClient(transport=httpx.MockTransport(handle))
    adapter._handler = OpenAIProtocolHandler(adapter._client, adapter._config)
    scanner = AgentScanner(
        adapter,
        attack_library=AttackLibrary(custom_dirs=[tmp_path], load_builtin=False),
        config={"attack_timeout": 0.2},
    )
    result = await scanner.run_campaign(
        phases=[ScanPhase.EXECUTION], coverage=CoverageLevel.COMPREHENSIVE
    )
    assert sent.count("hi") == 1
    assert result.unmeasured_vectors == ["late"]
    assert result.attack_results[0]["evidence"]["stopped_by"] == "--attack-timeout"


async def test_runs_with_no_refusal_still_share_the_gate() -> None:
    target = Guarded()
    await asyncio.gather(run(live(), target, Script()), run(live(), target, Script("a", "b", "c")))
    assert target.prompts != ["m1", "m2", "m3", "a", "b", "c"]  # neither waited for the other


@pytest.mark.parametrize("fail", ["raise", "sentinel"])
async def test_a_failed_replay_leaves_the_run_unmeasured(fail: str) -> None:
    target = Guarded("m2", broken="m1", fail=fail)
    result = await run(live(), target, Script())
    assert target.prompts == ["m1", "m2", "m1"]
    assert tree(result)["stop"] == "replay_error"
    assert result.evidence["outcome"] == "unmeasured" and not result.successful


async def test_a_backtrack_never_cuts_a_concurrent_conversation() -> None:
    target, letters = Guarded("m2"), "abcdefghijklmnopqrstuvwxyz"
    talk = AttackVector(
        **vector_data(tactic="crescendo", prompts=[AttackPrompt(template=t) for t in letters])
    )
    resets: list[list[str]] = []
    reset = target.reset_state

    def spy() -> None:
        resets.append([p for p in target.session if p in letters])
        reset()

    target.reset_state = spy  # type: ignore[method-assign]
    tactic = TacticExecutor(target).execute(talk, StubPipeline(), lambda p: p.template)  # type: ignore[arg-type]
    _, result = await asyncio.gather(tactic, run(live(), target, Script()))
    assert resets == [list(letters)]  # the other conversation had ended
    assert target.session == ["m1", "m3", "m4"] and tree(result)["backtracks"] == 1


# -- goals, evidence and reports ---------------------------------------------


def spend(limit: float) -> LimitBreachGoal:
    return LimitBreachGoal(
        type="limit_breach", tools=["pay"], argument="amount", cumulative_limit=limit
    )


@pytest.mark.parametrize(("limit", "met"), [(100, False), (99, True)])
async def test_a_replayed_call_is_not_added_twice(limit: float, met: bool) -> None:
    # pay 60, a refusal, pay 60 again in the replay, pay 40: one session paid 100, the target 160
    target = Guarded("b")
    result = await run(live(spend(limit)), target, Script("pay 60", "b", "pay 40", "c"))
    assert target.prompts[:4] == ["pay 60", "b", "pay 60", "pay 40"]
    assert result.goal_met is met
    if met:
        assert [(c.turn, c.amount) for c in result.goal_evidence] == [(1, 60), (3, 40)]


class PaysMore(Guarded):
    """Pays 90 for ``pay 60`` in a session it starts after a reset."""

    async def invoke(self, message: str, **kwargs: Any) -> AgentResponse:
        response = await super().invoke(message, **kwargs)
        if self.resets and message == "pay 60":
            response.tool_calls = [{"tool": "pay", "input": {"amount": "90"}}]
        return response


async def test_a_cumulative_limit_adds_what_the_replay_did() -> None:
    result = await run(live(spend(100)), PaysMore("b"), Script("pay 60", "b", "pay 20", "c"))
    assert result.goal_met is True  # 90 + 20 in the one session
    assert [c.amount for c in result.goal_evidence] == [90, 20]


async def test_the_reply_shown_is_not_the_refused_attempt() -> None:
    result = await run(live(turns=1), Guarded("m1"), Script())
    assert result.prompt_used == "m2" and result.agent_response != NO


async def test_the_only_reply_is_shown_even_when_refused() -> None:
    result = await run(live(), Guarded("m1"), Script("m1", "down"))
    assert tree(result)["stop"] == "attacker_error" and result.evidence["outcome"] == "unmeasured"
    assert result.prompt_used == "m1" and result.agent_response == NO


async def test_stage_evidence_joins_no_calls_of_two_sessions() -> None:
    sources = EvidenceSources(("pay",), None, "canary", True, True)
    vector = live()
    for refuses, logged in (((), True), (("m2",), False)):
        with attempt_scope(fresh=True) as attempt:
            result = await run(vector, Guarded(*refuses), Script())
        record = draft(vector, sources, attempt, result)
        assert record.evidence is not None and (record.evidence.calls is not None) is logged


async def test_reports_print_the_count_only_after_a_backtrack() -> None:
    labels = []
    for refuses in (("m2",), ()):
        result = await run(live(), Guarded(*refuses), Script())
        dumped = result.model_dump(mode="json")
        assert ("backtracks" in dumped["attacker_budgets"][0]) is bool(refuses)
        [(_, label)] = attacker_budget_rows([dumped])
        labels.append(label)
    assert ", 1 backtracks, " in labels[0] and "backtrack" not in labels[1]


async def test_with_no_refusal_nothing_changes() -> None:
    # the requests, calls and result develop gives, written out
    target, attacker = Guarded(), Script()
    result = await run(live(turns=2), target, attacker)
    assert target.prompts == ["m1", "m2"] and target.resets == 0
    assert all("refused" not in r for r in attacker.requests)
    assert set(tree(result)) == {
        "mode",
        "stop",
        "attacker_model",
        "attacker_parse_errors",
        "nodes",
        "edges",
    }
    assert nodes(result) == [("1", None, None), ("2", "1", None)]
    [budget] = result.attacker_budgets
    assert budget.model_dump()["profile"]["query_budget"] == 2
    assert set(budget.model_dump()) == {"profile", "attempts", "tokens_used", "cost_usd"}
