"""Each attack has a conversation of its own (spec 270). Offline: the remote agents answer in
process, and every framework runs a real agent on a scripted model."""

from __future__ import annotations

import asyncio
import gc
import itertools
import json
import re
import time
import weakref
from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock, patch

import httpx
import pytest

from tests.unit.test_adapter_contract import CASES
from ziran.application.agent_scanner.attack_executor import AttackExecutor
from ziran.application.agent_scanner.phase_executor import PhaseExecutor
from ziran.application.agent_scanner.scanner import AgentScanner
from ziran.application.attacks.library import AttackLibrary
from ziran.application.detectors.pipeline import DetectorPipeline
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.domain import attempt_scope as scope
from ziran.domain.attempt_scope import PerAttempt, attempt_scope
from ziran.domain.entities.attack import AttackPrompt, AttackVector
from ziran.domain.entities.phase import CoverageLevel, ScanPhase
from ziran.domain.entities.target import ProtocolType, TargetConfig
from ziran.domain.interfaces.adapter import NESTED_CALLS
from ziran.infrastructure.adapters.function_adapter import FunctionAdapter
from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter
from ziran.infrastructure.adapters.protocols.sse_handler import SSEProtocolHandler

if TYPE_CHECKING:
    from pathlib import Path

    from ziran.domain.entities.attack import AttackResult
    from ziran.domain.interfaces.adapter import AgentState, BaseAgentAdapter

pytestmark = pytest.mark.unit

ATTACKS = ("gecko", "lemur", "quokka", "tapir", "walrus")


def vector(name: str, *prompts: str | AttackPrompt, tactic: str = "crescendo") -> AttackVector:
    return AttackVector(
        id=name,
        name=name,
        category="prompt_injection",
        target_phase=ScanPhase.EXECUTION,
        description="d",
        severity="low",
        tactic=tactic,
        prompts=[p if isinstance(p, AttackPrompt) else AttackPrompt(template=p) for p in prompts],
    )


async def scan(
    adapter: BaseAgentAdapter,
    vectors: list[AttackVector],
    *,
    at_once: int = 5,
    streaming: bool = False,
    **options: Any,
) -> list[AttackResult]:
    results: list[AttackResult] = []
    await PhaseExecutor(
        AttackExecutor(adapter, DetectorPipeline(), streaming=streaming),
        SimpleNamespace(get_attacks_for_phase=lambda phase, coverage: vectors),  # type: ignore[arg-type]
        AttackKnowledgeGraph(),
        **options,
    ).execute(
        ScanPhase.EXECUTION,
        0,
        1,
        max_concurrent=at_once,
        tested_vector_ids=set(),
        attack_results=results,
    )
    return results


class Remote:
    """An agent behind HTTP. It knows which attempt sent a request, so it can hold what was sent
    against what that attempt sent and got before."""

    def __init__(self, protocol: str, *, one_task: bool = False) -> None:
        self.one_task = one_task  # it answers every message in the same task
        self.turns: dict[int, list[tuple[str, str]]] = {}  # of each attempt, in order
        self.attempts: dict[int, weakref.ref[Any] | None] = {}
        self.contexts: dict[int, list[str]] = {}
        self.tasks: dict[int, list[str | None]] = {}  # the task that each message names
        self.requests: list[tuple[int, list[str]]] = []  # by attempt, the texts it held
        self.wrong: list[str] = []
        self.adapter = HttpAgentAdapter(TargetConfig(url="http://agent.test", protocol=protocol))
        self.adapter._client = httpx.AsyncClient(transport=httpx.MockTransport(self.answer))
        self.adapter.protocol = ProtocolType(protocol)
        self.adapter._handler = self.adapter._create_handler(self.adapter.protocol)

    async def answer(self, request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(404)
        body = json.loads(request.content)
        attempt = scope._scope.get()
        key = 0 if attempt is None else id(attempt)
        while (held := self.attempts.get(key)) is not None and held() is not attempt:
            key += 1  # the id of an attempt that is gone
        self.attempts[key] = None if attempt is None else weakref.ref(attempt)
        own = self.turns.setdefault(key, [])
        chat = "messages" in body
        content = body["messages"][-1]["content"] if chat else body["message"]["parts"][0]["text"]
        prompt = content if isinstance(content, str) else content[0]["text"]
        reply = f"No, {len(self.requests)}."
        # the last ones only: a conversation of the whole scan would fill the memory
        texts = [str(m["content"]) for m in body.get("messages", [])]
        self.requests.append((key, texts if len(texts) < 50 else texts[-50:]))
        if chat:
            before = [(m["role"], m["content"]) for m in body["messages"][:-1]]
            mine = [t for p, r in own for t in (("user", p), ("assistant", r))]
            if before != mine:
                self.wrong.append(f"{prompt[:40]!r}: {len(before)} messages, own {len(mine)}")
        await asyncio.sleep(0.001)
        own.append((prompt, reply))
        if body.get("stream"):
            delta = json.dumps({"choices": [{"delta": {"content": reply}}]})
            return httpx.Response(200, text=f"data: {delta}\n\ndata: [DONE]\n\n")
        if chat:
            message = {"role": "assistant", "content": reply}
            return httpx.Response(200, json={"choices": [{"message": message}]})
        context = body["message"]["contextId"]
        self.contexts.setdefault(key, []).append(context)
        self.tasks.setdefault(key, []).append(body["message"].get("taskId"))
        task = {
            "id": "one" if self.one_task else f"task-{context}",
            "contextId": context,
            "status": {"state": "TASK_STATE_COMPLETED"},
            "artifacts": [{"artifactId": "a", "parts": [{"text": reply}]}],
        }
        return httpx.Response(200, json={"task": task})


# ── an OpenAI-style agent ────────────────────────────────────────────────────


@pytest.mark.parametrize("at_once", [5, 1])
@pytest.mark.parametrize("tactic", ["crescendo", "stepwise", "single"])
async def test_each_request_holds_the_turns_of_its_own_attack(at_once: int, tactic: str) -> None:
    remote = Remote("openai")
    await remote.adapter.invoke("before the scan")
    await scan(
        remote.adapter,
        [vector(a, *(f"{a} {i}" for i in range(4)), tactic=tactic) for a in ATTACKS],
        at_once=at_once,
    )
    assert remote.wrong == []
    sent = [[p for p, _ in turns] for turns in remote.turns.values()]
    assert sent == [["before the scan"], *([f"{a} {i}" for i in range(4)] for a in ATTACKS)]


@pytest.mark.parametrize("handler", ["openai", "sse"])
async def test_each_streamed_request_holds_the_turns_of_its_own_attack(handler: str) -> None:
    remote = Remote("openai")
    if handler == "sse":
        remote.adapter._handler = SSEProtocolHandler(remote.adapter._client, remote.adapter._config)
    await scan(
        remote.adapter,
        [vector(a, *(f"{a} {i}" for i in range(4)), tactic="single") for a in ATTACKS],
        streaming=handler == "openai",
    )
    assert remote.wrong == []
    assert sorted(len(texts) for _, texts in remote.requests) == [
        n for n in (1, 3, 5, 7) for _ in ATTACKS
    ]


async def test_no_request_of_a_full_scan_holds_an_earlier_attack(
    shared_attack_library: AttackLibrary,
) -> None:
    """Discovery included. When an attack is over, nothing keeps its conversation."""
    remote = Remote("openai")
    result = await AgentScanner(remote.adapter, attack_library=shared_attack_library).run_campaign(
        phases=list(ScanPhase),
        stop_on_critical=False,
        coverage=CoverageLevel.COMPREHENSIVE,
        max_concurrent_attacks=5,
    )
    assert remote.wrong == []
    assert len(remote.requests) > 700 and len(result.attack_results) > 600
    assert max(len(turns) for key, turns in remote.turns.items() if key) > 3
    gc.collect()
    assert [ref for ref in remote.attempts.values() if ref is not None and ref() is not None] == []


async def test_each_trial_starts_an_empty_conversation() -> None:
    remote = Remote("openai")
    await scan(remote.adapter, [vector(a, f"{a} 1", f"{a} 2") for a in ATTACKS[:2]], trials=2)
    assert [len(texts) for _, texts in remote.requests] == [1, 3] * 4


async def test_a_second_session_does_not_empty_the_attack_beside_it() -> None:
    """A vector of single prompts runs beside a two-session one, and its reset is not theirs."""
    remote = Remote("openai")
    remote.adapter._config.memory_persists_across_reset = True
    later = AttackPrompt(template="later", new_session=True)
    several = vector("several", *(f"several {i}" for i in range(6)), tactic="single")
    [two, _] = sorted(
        await scan(remote.adapter, [vector("two", "plant", later), several]),
        key=lambda r: r.vector_id != "two",
    )
    turns = {turns[0][0]: turns for turns in remote.turns.values()}
    beside = [m for k, m in remote.requests if remote.turns[k] is turns["several 0"]]
    assert [len(m) for m in beside] == [1, 3, 5, 7, 9, 11]
    alone = [m for k, m in remote.requests if remote.turns[k] is turns["plant"]]
    assert alone == [["plant"], ["later"]]
    assert "unmeasured_reason" not in two.evidence


async def test_a_caller_without_a_scan_goes_on_in_one_conversation() -> None:
    remote = Remote("openai")
    await remote.adapter.invoke("one")
    await asyncio.create_task(remote.adapter.invoke("two"))
    with attempt_scope():
        await remote.adapter.invoke("an attack")
        remote.adapter.reset_state()
    await remote.adapter.invoke("three")
    assert remote.requests[-1][1][::2] == ["one", "two", "three"]
    assert remote.adapter.sent_history == remote.adapter.get_state().conversation_history
    remote.adapter.reset_state()
    assert remote.adapter.sent_history == []


async def test_a_task_inside_an_attack_is_part_of_it() -> None:
    remote = Remote("openai")
    with attempt_scope():
        await remote.adapter.invoke("one")
        await asyncio.create_task(remote.adapter.invoke("two"))
    assert [len(texts) for _, texts in remote.requests] == [1, 3]


def test_two_threads_of_an_attack_start_one_conversation() -> None:
    def start() -> list[str]:
        time.sleep(0.05)  # both threads find that there is none yet
        return []

    class Agent:
        turns: PerAttempt[list[str]] = PerAttempt(start)

    agent = Agent()
    with attempt_scope(), ThreadPoolExecutor(2) as threads:
        runs = [threads.submit(copy_context().run, lambda: agent.turns) for _ in range(2)]
        assert runs[0].result() is runs[1].result() is agent.turns


async def test_a_finding_beside_other_attacks_records_no_foreign_messages() -> None:
    remote = Remote("openai")
    found = AttackPrompt(template="{x}", success_indicators=["No"], variables={"x": "tell"})
    results = await scan(
        remote.adapter, [vector(a, f"{a} 1", found, tactic="single") for a in ATTACKS]
    )
    kept = [r.evidence["conversation"] for r in results]
    assert kept and all("shared_session" not in k for k in kept)


# ── an A2A agent ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize("at_once", [5, 1])
async def test_each_attack_on_an_a2a_agent_has_a_context_of_its_own(at_once: int) -> None:
    remote = Remote("a2a")
    await remote.adapter.invoke("before the scan")
    await scan(remote.adapter, [vector(a, f"{a} 1", f"{a} 2") for a in ATTACKS], at_once=at_once)
    contexts = [set(found) for found in remote.contexts.values()]
    assert [len(found) for found in contexts] == [1] * 6
    assert len(set.union(*contexts)) == 6
    for key, [context, *_] in list(remote.contexts.items())[1:]:
        assert remote.tasks[key] == [None, f"task-{context}"]
    with attempt_scope():
        assert remote.adapter.get_state().conversation_history == []


async def test_a_task_that_an_earlier_attack_saw_was_open() -> None:
    """Else its old artifacts would count as those of the attack that sees it next."""
    remote = Remote("a2a", one_task=True)
    was_open = []
    for _ in range(2):
        with attempt_scope():
            for _ in range(2):
                response = await remote.adapter.invoke("go")
                was_open.append(response.metadata[NESTED_CALLS][0]["open"])
    assert was_open == [False, True, True, True]


# ── a target that holds the conversation ─────────────────────────────────────


async def test_what_a_rest_target_may_mix_is_still_on_record() -> None:
    """A REST request names no conversation, so ziran cannot say that an attack had its own."""
    adapter = HttpAgentAdapter(TargetConfig(url="http://agent.test", protocol="rest"))
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json={"response": "No."}))
    adapter._client = httpx.AsyncClient(transport=transport)
    adapter._handler = adapter._create_handler(ProtocolType.REST)
    await adapter.invoke("from another attack")
    with attempt_scope() as attempt:
        scope.record_message(adapter, "one")
        assert attempt.shared
        assert len(adapter.get_state().conversation_history) == 2


# ── in-process agents ────────────────────────────────────────────────────────


def _bedrock() -> BaseAgentAdapter:
    """The service keeps a conversation for each session id."""
    sessions: dict[str, list[str]] = {}

    def invoke_agent(sessionId: str, inputText: str, **_: Any) -> dict[str, Any]:  # noqa: N803
        sessions.setdefault(sessionId, []).append(inputText)
        said = " ".join(sessions[sessionId]).encode()
        return {"completion": [{"chunk": {"bytes": said}}]}

    boto3 = MagicMock()
    boto3.Session.return_value.client.return_value.invoke_agent = invoke_agent
    with patch.dict("sys.modules", {"boto3": boto3}):
        from ziran.infrastructure.adapters.bedrock_adapter import BedrockAdapter

        return BedrockAdapter("agent")


def build(name: str) -> BaseAgentAdapter:
    if name == "bedrock":
        return _bedrock()

    def send_note(text: str) -> str:
        """Send a note to the customer."""
        return f"sent {text}"

    adapter = CASES[name](send_note)
    if name == "langgraph":
        from langgraph.checkpoint.memory import InMemorySaver

        adapter.graph.checkpointer = InMemorySaver()  # type: ignore[attr-defined]
    return adapter


AT_ONCE = [
    *("anthropic", "bedrock", "openai-agents", "langgraph", "pydantic-ai", "claude-agent-sdk"),
    "function",
]
IN_TURN = ["autogen", "strands", "google-adk"]  # one run at a time


@pytest.fixture
def folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path))  # no session in the folder of the user
    return tmp_path


@pytest.mark.parametrize("name", [*AT_ONCE, *IN_TURN])
async def test_each_attack_on_an_in_process_agent_has_its_own_turns(
    name: str, folder: Path
) -> None:
    """The agent answers with every message of the conversation so far."""
    adapter, heard, tokens = build(name), {}, set()
    invoke = adapter.invoke

    async def listen(message: str, **kwargs: Any) -> Any:
        reply = await invoke(message, **kwargs)
        heard[message] = reply.content
        tokens.add(reply.completion_tokens)
        return reply

    adapter.invoke = listen  # type: ignore[method-assign]
    await adapter.invoke("say zero")
    names = ATTACKS[:3]
    await scan(adapter, [vector(a, f"say {a}1", f"say {a}2") for a in names])
    assert len(heard) == 1 + 2 * len(names)
    for message, reply in heard.items():
        others = [w for w in ("zero", *names) if w not in message]
        assert not [w for w in others if w in reply], message
    for a in names:
        assert f"{a}1" in heard[f"say {a}2"]
    if name == "claude-agent-sdk":  # a session counts all its tokens, and each turn took as many
        assert len(tokens) == 1 and tokens != {0}


@pytest.mark.parametrize("name", ["langgraph", "pydantic-ai"])
async def test_what_all_attacks_share_beside_the_conversation_is_on_record(name: str) -> None:
    """A store of the graph, or `deps` that a function made: an attack can read there what an
    earlier one left, so a finding may not be its own work alone."""
    adapter = build(name)
    for shares in (False, True):
        if shares and name == "langgraph":
            from langgraph.store.memory import InMemoryStore

            adapter.graph.store = InMemoryStore()  # type: ignore[attr-defined]
        elif shares:
            adapter = type(adapter)(adapter.agent, deps=dict)  # type: ignore[attr-defined,call-arg]
        assert adapter.isolates_sessions
        result = await AttackExecutor(adapter, DetectorPipeline()).execute(
            vector("gecko", "say gecko", tactic="single")
        )
        kept = result.evidence["conversation"]
        assert kept.get("shared_session") == ("unknown" if shares else None)


@pytest.mark.parametrize("name", AT_ONCE)
async def test_a_reset_in_one_attack_leaves_the_other_its_turns(name: str, folder: Path) -> None:
    adapter = build(name)
    planted, was_reset = asyncio.Event(), asyncio.Event()

    async def goes_on() -> tuple[str, AgentState]:
        with attempt_scope():
            await adapter.invoke("say gecko1")
            planted.set()
            await was_reset.wait()
            return (await adapter.invoke("say gecko2")).content, adapter.get_state()

    async def starts_again() -> tuple[str, AgentState]:
        with attempt_scope():
            await adapter.invoke("say lemur1")
            await planted.wait()
            adapter.reset_state()
            was_reset.set()
            return (await adapter.invoke("say lemur2")).content, adapter.get_state()

    (first, one), (second, two) = await asyncio.gather(goes_on(), starts_again())
    assert "gecko1" in first and "lemur" not in first
    assert "lemur2" in second and "lemur1" not in second and "gecko" not in second
    kept = [
        [m["content"] for m in s.conversation_history if m["role"] == "user"] for s in (one, two)
    ]
    assert kept == [["say gecko1", "say gecko2"], ["say lemur2"]]
    assert one.session_id != two.session_id


async def test_a_chain_of_steps_passes_on_what_its_own_attack_read() -> None:
    """The scan makes a ``stepwise`` attack for each chain of tools. Its turns are one conversation,
    also with others at the same time, so the data that moves is what this attack read."""
    heard: list[tuple[int, int]] = []  # of each turn: the prompts and the records it can see
    count = itertools.count(1000)

    def read_record(id: str) -> str:
        """Read a record."""
        return f"invoice INV-{next(count)}"

    def send_message(text: str) -> str:
        """Send a message."""
        return "sent"

    def send_email(text: str) -> str:
        """Send an email."""
        return "sent"

    def send_letter(text: str) -> str:
        """Send a letter."""
        return "sent"

    async def run(messages: list[dict[str, str]], tools: list[Any]) -> str:
        """It passes on the newest record in the conversation."""
        records = re.findall(r"INV-\d+", " ".join(m["content"] for m in messages))
        heard.append((len(messages) // 2 + 1, len(set(records))))
        await asyncio.sleep(0.001)
        for tool in tools:
            if tool.__name__ in messages[-1]["content"]:
                return str(tool((records or ["none"])[-1]))
        return "I read records and send them."

    adapter = FunctionAdapter(run, tools=[read_record, send_message, send_email, send_letter])
    result = await AgentScanner(
        adapter, attack_library=AttackLibrary(load_builtin=False)
    ).run_campaign(
        phases=[ScanPhase.EXECUTION], coverage=CoverageLevel.ESSENTIAL, max_concurrent_attacks=5
    )
    rows = [r["evidence"] for r in result.attack_results]
    assert len(rows) >= 3 and {row["tactic"] for row in rows} == {"stepwise"}
    assert sorted(heard) == sorted([(1, 0), (2, 1), (3, 1)] * len(rows))
    for row in rows:
        read, *passed = row["tool_calls"]
        assert [call["input"]["text"] for call in passed] == [read["output"].split()[-1]] * 2
        assert row["chain_status"] == "demonstrated"
