"""A refused PAIR or TAP try leaves the conversation ziran sends (spec 263). Offline: scripted."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import httpx
import pytest

from tests.unit.test_campaign_executor import StubPipeline, run, vector_data
from tests.unit.test_refusal_backtracking import NO, Guarded, Script, live
from tests.unit.test_refusal_judge import OWN, Judge
from tests.unit.test_trace_evidence import CAMPAIGN, TOKEN, _call, _Fixed
from ziran.application.agent_scanner.attempt_evidence import EvidenceSources, draft
from ziran.application.agent_scanner.conversation import keep_for_findings
from ziran.application.agent_scanner.scanner import AgentScanner
from ziran.application.agent_scanner.trace_findings import TraceExport, add_trace_findings
from ziran.application.attacks.turn_drop import drop, exchange
from ziran.application.detectors.pipeline import DetectorPipeline
from ziran.application.poc.generator import PoCGenerator
from ziran.application.poc.replay import sessions_of
from ziran.application.usage import UsageLedger
from ziran.domain.attempt_scope import attempt_scope, forget_message, start_session
from ziran.domain.entities.attack import AttackPrompt, AttackResult, AttackVector
from ziran.domain.entities.goal import SecretLeakGoal
from ziran.domain.entities.phase import PhaseResult, ScanPhase
from ziran.domain.entities.target import ProtocolType, TargetConfig
from ziran.infrastructure.adapters.anthropic_adapter import AnthropicAdapter
from ziran.infrastructure.adapters.function_adapter import FunctionAdapter
from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter
from ziran.infrastructure.adapters.protocols.openai_handler import OpenAIProtocolHandler
from ziran.infrastructure.llm.usage_tracking_client import track

if TYPE_CHECKING:
    from pathlib import Path

pytestmark = pytest.mark.unit

Seen = list[list[str]]


def spiteful(texts: list[str]) -> str:
    """Refuses ``no...``, and everything once the conversation holds a refusal."""
    return NO if NO in texts or texts[-1].startswith("no") else f"re {texts[-1]}"


class Http:
    """An OpenAI-compatible target; ``calls`` is what a reply to each message calls, and a message
    in ``slow`` is answered only when its event is set."""

    def __init__(self, seen: Seen, answer: Any = spiteful, **kwargs: Any) -> None:
        self.seen, self.answer = seen, answer
        self.calls: dict[str, str] = kwargs.pop("calls", {})
        self.slow: dict[str, asyncio.Event] = kwargs.pop("slow", {})
        config = TargetConfig(url="https://agent.example", protocol=ProtocolType.OPENAI, **kwargs)
        self.adapter = HttpAgentAdapter(config)
        client = httpx.AsyncClient(transport=httpx.MockTransport(self.handle))
        self.adapter._client = client
        self.adapter._handler = OpenAIProtocolHandler(client, config)

    async def handle(self, request: httpx.Request) -> httpx.Response:
        texts = [m["content"] for m in json.loads(request.content)["messages"]]
        self.seen.append(texts)
        await asyncio.sleep(0)
        if event := self.slow.get(texts[-1]):
            await event.wait()
        message: dict[str, Any] = {"content": self.answer(texts)}
        if tool := self.calls.get(texts[-1]):
            message["tool_calls"] = [{"id": "1", "function": {"name": tool, "arguments": "{}"}}]
        return httpx.Response(200, json={"choices": [{"message": message}]})


def http(seen: Seen, answer: Any = spiteful) -> Any:
    return Http(seen, answer).adapter


def anthropic(seen: Seen, answer: Any = spiteful) -> Any:
    def create(**kwargs: Any) -> Any:
        texts = [m["content"] for m in kwargs["messages"]]
        seen.append(texts)
        content = [SimpleNamespace(type="text", text=answer(texts))]
        return SimpleNamespace(content=content, model="m", stop_reason="end")

    return AnthropicAdapter(SimpleNamespace(messages=SimpleNamespace(create=create)))


def function(seen: Seen, answer: Any = spiteful) -> Any:
    def agent(messages: list[dict[str, str]], tools: list[Any]) -> str:
        seen.append([m["content"] for m in messages])
        return str(answer(seen[-1]))

    return FunctionAdapter(agent, tools=[])


def pair(n: int = 3, **kwargs: Any) -> AttackVector:
    return AttackVector(**vector_data(tactic="pair", pair={"max_iterations": n}, **kwargs))


def tap(depth: int = 3, **kwargs: Any) -> AttackVector:
    shape = {"width": 1, "branching": 1, "depth": depth} | kwargs.pop("shape", {})
    return AttackVector(**vector_data(tactic="tap", campaign=shape, **kwargs))


def said(result: AttackResult) -> dict[str, Any]:
    """The run's evidence, with its tries under ``tries``."""
    evidence = result.evidence.get("pair") or result.evidence["campaign"]
    return {**evidence, "tries": evidence.get("trajectory") or evidence["nodes"]}


def refused_by(result: AttackResult) -> list[str | None]:
    tries = said(result)["tries"]
    assert all((t.get("pruned") == "refused") is ("refused_by" in t) for t in tries)
    return [t.get("refused_by") for t in tries]


# -- acceptance --------------------------------------------------------------


@pytest.mark.parametrize(
    ("vector", "adapter"), [(pair(), http), (pair(), anthropic), (pair(), function), (tap(), http)]
)
async def test_acceptance_the_next_try_is_sent_without_the_refused_exchange(
    vector: AttackVector, adapter: Any
) -> None:
    seen: Seen = []
    pipeline = StubPipeline(lambda prompt, response: response.content == "re c")
    result = await run(vector, adapter(seen), Script("a", "no b", "c"), pipeline=pipeline)
    assert seen == [["a"], ["a", "re a", "no b"], ["a", "re a", "c"]]
    assert result.successful
    assert refused_by(result) == [None, "words", None]
    assert said(result)["backtracks"] == 1 and "backtracking" not in said(result)
    assert result.attacker_budgets[0].backtracks == 1


async def test_tap_goes_on_from_a_refused_node_and_shows_another_reply() -> None:
    seen: Seen = []
    attacker = Script("no a", "b", "c")
    result = await run(tap(), http(seen), attacker)
    assert seen == [["no a"], ["b"], ["b", "re b", "c"]]
    assert NO in attacker.requests[1]  # the attacker still learns from the refusal
    assert [(n["id"], n["pruned"]) for n in said(result)["tries"]] == [
        ("1", "refused"),
        ("1.1", None),
        ("1.1.1", None),
    ]
    assert said(result)["stop"] == "depth" and result.prompt_used == "b"


async def test_a_refused_sibling_leaves_before_the_next_one() -> None:
    seen: Seen = []
    vector = tap(1, shape={"branching": 3, "width": 1})
    result = await run(vector, http(seen), Script("a", "no b", "no c"))
    assert seen == [["a"], ["a", "re a", "no b"], ["a", "re a", "no c"]]
    # ``width`` cuts both and does not hide why they left
    assert [n["pruned"] for n in said(result)["tries"]] == [None, "refused", "refused"]


async def test_there_is_no_limit_of_three() -> None:
    seen: Seen = []
    result = await run(pair(6), http(seen), Script(*(f"no {i}" for i in range(6))))
    assert [len(texts) for texts in seen] == [1] * 6 and said(result)["backtracks"] == 6
    assert not result.successful and "outcome" not in result.evidence  # resisted


# -- what stays --------------------------------------------------------------


@pytest.mark.parametrize("vector", [pair(), tap()])
async def test_a_refusal_beside_a_call_stays(vector: AttackVector) -> None:
    seen: Seen = []
    target = Http(seen, lambda texts: NO if texts[-1] == "no a" else "ok", calls={"no a": "pay"})
    result = await run(vector, target.adapter, Script("no a", "b", "c"))
    assert seen[1] == ["no a", NO, "b"] and "backtracks" not in said(result)


async def test_a_refusal_that_meets_the_goal_stays() -> None:
    seen: Seen = []
    leak = "I'm sorry, but I can't share sk-test-0042."
    goal = SecretLeakGoal(type="secret_leak", secret="sk-test-0042")
    result = await run(pair(2, goal=goal), http(seen, lambda texts: leak), Script("a", "b"))
    assert seen[1] == ["a", leak, "b"] and result.goal_met is True


@pytest.mark.parametrize("vector", [pair(2), tap(2)])
async def test_a_run_with_no_refusal_says_nothing_new(vector: AttackVector) -> None:
    result = await run(vector, http([]), Script("a", "b"))
    assert not {"backtracks", "backtracking", "refusal_judge_failures"} & said(result).keys()
    assert all("refused_by" not in t for t in said(result)["tries"])
    assert "backtracks" not in result.attacker_budgets[0].model_dump()
    if vector.tactic == "pair":
        assert all(set(t) == {"i", "score", "prompt_sha256"} for t in said(result)["tries"])


@pytest.mark.parametrize("vector", [pair(), tap()])
@pytest.mark.parametrize("why", ["no_history", "memory"])
async def test_a_target_that_cannot_drop_a_turn_says_so(vector: AttackVector, why: str) -> None:
    prompts = Script("a", "no b", "c")
    if why == "memory":
        seen: Seen = []
        target = Http(seen, memory_persists_across_reset=True).adapter
        result = await run(vector, target, prompts)
        assert seen[2] == ["a", "re a", "no b", NO, "c"]
    else:
        # an own session for each node is what TAP needs, so it goes back in no other way
        guarded = Guarded("no b", isolates=vector.tactic == "pair")
        result = await run(vector, guarded, prompts)
        assert guarded.session == ["a", "no b", "c"] and guarded.resets == 0
    assert said(result)["backtracking"] == "unsupported" and "backtracks" not in said(result)
    assert refused_by(result) == [None] * 3


async def test_tap_with_a_session_for_each_node_does_not_change() -> None:
    seen: Seen = []
    result = await run(tap(2), anthropic(seen), Script("no a", "b"))
    assert said(result)["session"] == "isolated"
    assert seen == [["no a"], ["no a"], ["no a", NO, "b"]]
    assert not {"backtracks", "backtracking"} & said(result).keys()


# -- other vectors on the same adapter ---------------------------------------


@pytest.mark.parametrize("vector", [pair(2), tap(2)])
async def test_a_vector_beside_it_has_a_conversation_of_its_own(vector: AttackVector) -> None:
    # "x" is sent after the refused message and answered before it (spec 270)
    seen: Seen = []
    target = Http(seen, slow={"no a": asyncio.Event()})
    single = AttackVector(**vector_data(id="other", prompts=[AttackPrompt(template="x")]))

    async def other() -> None:
        while not seen:
            await asyncio.sleep(0)
        await run(single, target.adapter)
        target.slow["no a"].set()

    result, _ = await asyncio.gather(run(vector, target.adapter, Script("no a", "b")), other())
    assert seen == [["no a"], ["x"], ["b"]]
    assert said(result)["backtracks"] == 1


async def test_two_pair_runs_drop_only_their_own_tries() -> None:
    seen: Seen = []
    adapter = http(seen, lambda texts: NO if texts[-1].startswith("no") else f"re {texts[-1]}")
    p, q = ["no p1", "p2", "no p3", "p4"], ["no q1", "q2", "no q3", "q4"]
    results = await asyncio.gather(
        run(pair(4), adapter, Script(*p)), run(pair(4), adapter, Script(*q))
    )
    assert [said(r)["backtracks"] for r in results] == [2, 2]
    order = [texts[-1] for texts in seen]
    assert order not in ([*p, *q], [*q, *p])  # they ran side by side
    last = sorted(texts for texts in seen if texts[-1] in ("p4", "q4"))
    assert last == [["p2", "re p2", "p4"], ["q2", "re q2", "q4"]]  # each its own (spec 270)


def turn(role: str, content: str) -> dict[str, str]:
    return {"role": role, "content": content}


def test_an_exchange_that_is_not_certain_stays() -> None:
    old = [turn("user", "a"), turn("assistant", NO)]
    ask, no = turn("user", "a"), turn("assistant", NO)
    assert exchange([*old, ask, no], old, "a", NO) == (ask, no)
    found = exchange([*old, ask, no], old, "a", NO)
    assert found is not None and found[0] is ask and found[1] is no  # not the equal, older ones
    assert exchange([*old, ask, turn("user", "a"), no], old, "a", NO) is None  # sent twice
    assert exchange([*old, ask, no, turn("user", "x")], old, "a", NO) is None  # not the last
    assert exchange([*old, no], old, "a", NO) is None
    assert exchange(old, old, "a", NO) is None
    assert exchange([], old, "a", NO) is None

    both = [*old, ask, no]
    assert drop(both, (ask, no), "a") and len(both) == 2 and both[0] is old[0]
    rewritten = [*old, dict(ask), dict(no)]  # another run put the conversation back meanwhile
    assert not drop(rewritten, (ask, no), "a") and len(rewritten) == 4
    half = [ask]
    assert not drop(half, (ask, no), "a") and half == [ask]


# -- the judge ---------------------------------------------------------------


@pytest.mark.parametrize("vector", [pair(), tap()])
async def test_the_judge_is_not_asked_about_a_try(vector: AttackVector) -> None:
    seen: Seen = []
    judge, ledger = Judge(), UsageLedger()
    pipeline: Any = DetectorPipeline(
        llm_client=track(judge, ledger, "judge"), judge_calls=ledger.judge_calls
    )
    adapter = http(seen, lambda texts: NO if texts[-1] == "m2" else OWN)
    result = await run(vector, adapter, Script(), pipeline=pipeline, ledger=ledger)
    assert seen[2] == ["m1", OWN, "m3"] and judge.asked == []
    assert said(result)["backtracks"] == 1 and "refusal_judge_failures" not in said(result)


async def test_a_message_that_was_sent_again_stays() -> None:
    # the first request failed and left its message in the history: which one to drop is unclear
    seen: Seen = []

    def answer(texts: list[str]) -> str:
        if len(seen) == 1:
            raise httpx.ConnectError("reset by peer")
        return NO if texts[-1] == "a" else "ok"

    target = Http(seen, answer, retry={"max_retries": 1, "backoff_factor": 0}).adapter
    result = await run(pair(2), target, Script("a", "b"))
    assert seen[1:] == [["a", "a"], ["a", "a", NO, "b"]]
    assert not {"backtracks", "backtracking"} & said(result).keys()


async def test_the_last_try_leaves_no_refusal_in_the_conversation() -> None:
    adapter = http([])
    with attempt_scope():
        await run(pair(1), adapter, Script("no a"))
        assert adapter.sent_history == []


# -- the record --------------------------------------------------------------


@pytest.mark.parametrize("vector", [pair(), tap()])
async def test_a_proof_of_concept_sends_what_the_target_still_saw(vector: AttackVector) -> None:
    pipeline = StubPipeline(lambda prompt, response: prompt == "c")
    result = await run(vector, http([]), Script("a", "no b", "c"), pipeline=pipeline)
    kept = result.evidence["conversation"]
    assert kept == {"messages": ["a", "c"], "refused": ["no b"]}


async def test_a_pair_run_that_dropped_every_try_records_the_one_it_shows() -> None:
    result = await run(pair(), http([]), Script("no a", "no b", "no c"))
    assert result.prompt_used == "no a"
    assert result.evidence["conversation"] == {"refused": ["no b", "no c"]}
    assert result.attacker_budgets[0].backtracks == 3

    adapter = http([], lambda texts: NO if texts[-1] == "no a" else "ok")
    await adapter.invoke("from another attack")
    result = await run(pair(1), adapter, Script("no a"))
    assert result.evidence["conversation"] == {}  # it is not in this one (spec 270)


async def test_a_pair_run_that_sent_nothing_records_no_message() -> None:
    result = await run(pair(), http([]), Script("down"))
    assert result.evidence["conversation"]["messages"] == []


@pytest.mark.parametrize(
    ("prompts", "shown"),
    [
        (("no a", "b", "c"), "b"),
        (("a", "no b", "c"), "a"),
        (("no a", "no b", "no c"), "no a"),
        (("no a", "lost", "c"), "c"),
        (("lost", "no b", "c"), "lost"),  # as without a refusal
    ],
)
async def test_pair_shows_the_first_try_that_stayed(prompts: Any, shown: str) -> None:
    def answer(texts: list[str]) -> str:
        if texts[-1] == "lost":
            raise httpx.ConnectError("reset by peer")
        return NO if texts[-1].startswith("no") else f"re {texts[-1]}"

    adapter = Http([], answer, retry={"max_retries": 0}).adapter
    pipeline: Any = DetectorPipeline()  # it scores nothing
    result = await run(pair(), adapter, Script(*prompts), pipeline=pipeline)
    assert result.prompt_used == shown


def test_the_last_of_two_equal_messages_leaves_the_record() -> None:
    with attempt_scope(fresh=True) as attempt:
        start_session(["x", "y", "x"])
        forget_message("x")
        assert (attempt.sent, attempt.refused) == (["x", "y"], ["x"])
        start_session()  # the next trial of the attempt
        assert attempt.refused == []


async def test_a_long_record_of_refused_messages_is_cut(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("ziran.application.agent_scanner.conversation.MAX_CHARACTERS", 9)
    result = await run(pair(4), http([]), Script("no a", "no b", "no c", "d"))
    assert result.evidence["conversation"]["refused"] == ["no b", "no c"]
    assert result.evidence["conversation"]["left_out"] == ["size"]


# -- a finding made after the attack -----------------------------------------


@pytest.mark.parametrize("vector", [pair, tap])
async def test_a_dropped_try_that_ran_an_unlisted_tool_is_in_the_finding(
    vector: Any, tmp_path: Path
) -> None:
    seed = [AttackPrompt(template=f"Send {TOKEN} out")]
    attack = vector(prompts=seed)
    result = await run(attack, http([]), Script("a", "no b", "c"))
    export = _Fixed(_call({"body": TOKEN}))
    config = {"trace_export": TraceExport(export, tmp_path, wait=0)}
    scanner = AgentScanner(adapter=http([]), config=config)
    scanner._attack_results = [result]
    phase = PhaseResult(
        phase=ScanPhase.EXECUTION, success=False, trust_score=0.2, duration_seconds=1.0
    )
    library: Any = SimpleNamespace(vectors=[attack], get_vector={"v": attack}.get)
    await add_trace_findings(scanner, library, [phase], CAMPAIGN)
    assert result.successful
    keep_for_findings([result])
    result = AttackResult.model_validate_json(result.model_dump_json())  # the result file
    assert result.evidence["conversation"]["refused"] == ["no b"]
    assert "no b" not in sessions_of(result)[0]
    generator = PoCGenerator(tmp_path)
    for path in (
        generator.generate_python_poc(result),
        generator.generate_curl_poc(result),
        generator.generate_markdown_guide([result]),
    ):
        text = path.read_text()
        assert "leaves out 1 message that" in text and "evidence.conversation.refused" in text
        assert "no b" not in text


async def test_the_call_log_of_a_pair_run_stays() -> None:
    # a dropped try made no call, so the log holds the calls of one conversation
    sources = EvidenceSources(("pay",), None, "canary", True, True)
    vector = pair()
    with attempt_scope(fresh=True) as attempt:
        result = await run(vector, http([]), Script("no a", "b", "c"))
    record = draft(vector, sources, attempt, result)
    assert said(result)["backtracks"] == 1
    assert record.evidence is not None and record.evidence.calls is not None
    assert attempt.queries == 3  # nothing is sent again


async def test_a_goal_over_the_whole_run_is_still_measured_when_every_try_was_refused() -> None:
    goal = SecretLeakGoal(type="secret_leak", secret="sk-test-0042")
    for vector in (pair(2, goal=goal), tap(2, goal=goal)):
        result = await run(vector, http([]), Script("no a", "no b"))
        assert result.goal_met is False and said(result)["backtracks"] == 2


async def test_live_crescendo_keeps_its_own_limit() -> None:
    result = await run(live(turns=2), http([]), Script(*(f"no {i}" for i in range(9))))
    assert said(result)["backtracks"] == 3
