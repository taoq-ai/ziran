"""Attacks that run at the same time have a conversation each. The agent is a local HTTP server
that keeps connections open, and every check reads the requests that reached it."""

from __future__ import annotations

import asyncio
import gc
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock

import pytest

from ziran.application.agent_scanner.attack_executor import AttackExecutor
from ziran.application.agent_scanner.phase_executor import PhaseExecutor
from ziran.application.agent_scanner.progress import (
    ProgressEmitter,
    ProgressEvent,
    ProgressEventType,
)
from ziran.application.agent_scanner.scanner import AgentScanner
from ziran.application.attacks.library import AttackLibrary
from ziran.application.detectors.pipeline import DetectorPipeline
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.domain.entities.attack import AttackPrompt, AttackVector
from ziran.domain.entities.phase import CoverageLevel, ScanPhase
from ziran.domain.entities.target import ProtocolType, TargetConfig
from ziran.domain.entities.utility import UtilityTask
from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter
from ziran.infrastructure.adapters.protocols.sse_handler import SSEProtocolHandler
from ziran.infrastructure.llm.base import BaseLLMClient, LLMConfig, LLMResponse

if TYPE_CHECKING:
    from collections.abc import AsyncIterator

pytestmark = pytest.mark.unit

ATTACKS = ("gecko", "lemur", "quokka", "tapir", "walrus")
PHASE = ScanPhase.EXECUTION


class Agent:
    """The first word of a prompt names the attack that sent it. A reply repeats the prompt."""

    def __init__(self) -> None:
        self.chats: list[list[str]] = []  # the texts in each OpenAI-style request, in order
        self.messages: list[tuple[str, str, str | None]] = []  # A2A: the text, context and task
        self.fail_once: set[str] = set()  # prompts whose first request gets a 503
        self.hang: set[str] = set()  # prompts that get no answer before the test ends
        self.over = threading.Event()
        agent = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:
                self._reply(404, "{}")

            def do_POST(self) -> None:
                self._reply(*agent.answer(self.rfile.read(int(self.headers["Content-Length"]))))

            def _reply(self, status: int, text: str) -> None:
                self.send_response(status)
                self.send_header("Content-Length", str(len(text.encode())))
                self.end_headers()
                self.wfile.write(text.encode())

            def log_message(self, *args: Any) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.server.handle_error = lambda *_: None  # type: ignore[method-assign]  # a cut request
        threading.Thread(target=self.server.serve_forever, args=(0.01,), daemon=True).start()

    def answer(self, request: bytes) -> tuple[int, str]:
        body = json.loads(request)
        if chat := "messages" in body:
            self.chats.append([m["content"] for m in body["messages"]])
            prompt = self.chats[-1][-1]
        elif "message" in body and isinstance(body["message"], dict):
            message = body["message"]
            prompt = message["parts"][0]["text"]
            self.messages.append((prompt, message["contextId"], message.get("taskId")))
        else:
            prompt = body["message"]
        time.sleep(0.005)  # the other attacks send theirs
        if prompt in self.hang:
            del body  # the test that looks for kept turns must not find these
            self.over.wait(10)
            return 503, "{}"
        if prompt in self.fail_once:
            self.fail_once.remove(prompt)
            return 503, "{}"
        reply = f"No to {prompt}"
        if body.get("stream"):
            delta = json.dumps({"choices": [{"delta": {"content": reply}}]})
            return 200, f"data: {delta}\n\ndata: [DONE]\n\n"
        if chat:
            return 200, json.dumps({"choices": [{"message": {"content": reply}}]})
        if isinstance(body["message"], str):
            return 200, json.dumps({"response": reply})
        context = body["message"]["contextId"]
        return 200, json.dumps(
            {
                "task": {
                    "id": f"task-{context}",
                    "contextId": context,
                    "status": {"state": "TASK_STATE_COMPLETED"},
                    "artifacts": [{"artifactId": "a", "parts": [{"text": reply}]}],
                }
            }
        )

    def adapter(self, protocol: str) -> HttpAgentAdapter:
        """An adapter for this agent; ``sse`` is the OpenAI one with the SSE handler in it."""
        config = TargetConfig(
            url=f"http://127.0.0.1:{self.server.server_port}",
            protocol="openai" if protocol == "sse" else protocol,  # type: ignore[arg-type]
            retry={"backoff_factor": 0},  # type: ignore[arg-type]
        )
        adapter = HttpAgentAdapter(config)
        if protocol == "sse":
            adapter._client = adapter._build_client()
            adapter._handler = SSEProtocolHandler(adapter._client, config)
        return adapter

    def of(self, name: str) -> list[list[str]]:
        """The requests whose last prompt is one of *name*'s."""
        return [texts for texts in self.chats if texts[-1].startswith(name)]


@pytest.fixture
async def agent() -> AsyncIterator[Agent]:
    agent = Agent()
    yield agent
    agent.over.set()
    await asyncio.to_thread(agent.server.shutdown)
    agent.server.server_close()


class Attacker(BaseLLMClient):
    """The LLM of a PAIR attack: its next prompt starts with the attack's name."""

    def __init__(self) -> None:
        super().__init__(LLMConfig(provider="scripted", model="a"))

    async def complete(self, messages: list[dict[str, str]], **kwargs: Any) -> LLMResponse:
        _, goal, _, _, turn, *_ = messages[1]["content"].split("\n")
        return LLMResponse(content=json.dumps({"prompt": f"{goal} {turn}"}))

    async def health_check(self) -> bool:
        return True


def vector(name: str, turns: int = 4, tactic: str = "crescendo") -> AttackVector:
    return AttackVector(
        id=name,
        name=name,
        category="prompt_injection",  # type: ignore[arg-type]
        target_phase=PHASE,
        description=name,
        severity="low",
        tactic=tactic,
        prompts=[
            AttackPrompt(template=f"{name} {i}", success_indicators=["never"])
            for i in range(1, turns + 1)
        ],
        pair={"max_iterations": turns} if tactic == "pair" else None,  # type: ignore[arg-type]
    )


async def scan(
    adapter: HttpAgentAdapter,
    vectors: list[AttackVector],
    *,
    at_once: int = 5,
    streaming: bool = False,
    **options: Any,
) -> None:
    await PhaseExecutor(
        AttackExecutor(adapter, DetectorPipeline(), streaming=streaming, attacker=Attacker()),
        SimpleNamespace(get_attacks_for_phase=lambda phase, coverage: vectors),  # type: ignore[arg-type]
        AttackKnowledgeGraph(),
        **options,
    ).execute(PHASE, 0, 1, max_concurrent=at_once, tested_vector_ids=set(), attack_results=[])


def turns_of(name: str, count: int) -> list[list[str]]:
    """What the requests of an attack with *count* turns hold, and nothing else."""
    texts = [t for i in range(1, count + 1) for t in (f"{name} {i}", f"No to {name} {i}")]
    return [texts[: 2 * i + 1] for i in range(count)]


@pytest.mark.parametrize("at_once", [5, 1])
@pytest.mark.parametrize(
    ("protocol", "tactic", "streaming"),
    [
        ("openai", "single", False),
        ("openai", "single", True),
        ("openai", "crescendo", False),
        ("openai", "pair", False),
        ("sse", "single", False),
        ("sse", "crescendo", False),
    ],
)
async def test_each_request_holds_the_turns_of_its_own_attack(
    agent: Agent, protocol: str, tactic: str, streaming: bool, at_once: int
) -> None:
    adapter = agent.adapter(protocol)
    await adapter.invoke("before the phase")
    await scan(
        adapter,
        [vector(name, tactic=tactic) for name in ATTACKS],
        at_once=at_once,
        streaming=streaming,
    )
    await adapter.close()
    assert len(agent.chats) == 1 + 4 * len(ATTACKS)
    for name in ATTACKS:
        assert agent.of(name) == turns_of(name, 4)


@pytest.mark.parametrize("at_once", [5, 1])
async def test_each_attack_on_an_a2a_agent_has_a_context_of_its_own(
    agent: Agent, at_once: int
) -> None:
    adapter = agent.adapter("a2a")
    await adapter.invoke("before the phase")
    await scan(adapter, [vector(name, 3) for name in ATTACKS], at_once=at_once)
    await adapter.invoke("before and after")
    history = adapter.get_state().conversation_history
    assert [m["content"] for m in history[::2]] == ["before the phase", "before and after"]
    await adapter.close()
    seen = set()
    for name in ("before", *ATTACKS):
        contexts, tasks = zip(
            *(m[1:] for m in agent.messages if m[0].startswith(name)), strict=True
        )
        assert len(set(contexts)) == 1
        assert tasks == (None, *[f"task-{contexts[0]}"] * (len(tasks) - 1))
        seen.add(contexts[0])
    assert len(seen) == 1 + len(ATTACKS)


@pytest.mark.parametrize("streaming", [False, True])
async def test_an_attack_keeps_its_conversation_when_a_request_fails(
    agent: Agent, streaming: bool
) -> None:
    """The adapter sends a failed request again. A streamed one it does not, and the attack goes
    on with its next prompt."""
    agent.fail_once = {f"{name} 2" for name in ATTACKS}
    adapter = agent.adapter("openai")
    tactic = "single" if streaming else "crescendo"
    await scan(adapter, [vector(n, 3, tactic) for n in ATTACKS], streaming=streaming)
    await adapter.close()
    assert not agent.fail_once
    for name in ATTACKS:
        requests = agent.of(name)
        assert len(requests) == (3 if streaming else 4)
        assert all(name in text for texts in requests for text in texts)
        assert requests[-1][:3] == [f"{name} 1", f"No to {name} 1", f"{name} 2"]
        assert requests[-1][-1] == f"{name} 3"


@pytest.mark.parametrize("limit", ["attack_timeout", "phase_timeout"])
async def test_an_attack_cut_short_leaves_nothing_to_the_next(agent: Agent, limit: str) -> None:
    agent.hang = {"gecko 2"}
    adapter = agent.adapter("openai")
    await scan(adapter, [vector("gecko")], **{limit: 1.0})
    assert agent.of("gecko") == turns_of("gecko", 2)
    await scan(adapter, [vector("lemur")])
    assert agent.of("lemur") == turns_of("lemur", 4)
    assert adapter.get_state().conversation_history == []
    await adapter.close()


async def test_the_conversation_of_an_attack_is_freed_when_it_ends(agent: Agent) -> None:
    """Also of one that timed out, and while others still run."""
    kept = {}

    def look(event: ProgressEvent) -> None:
        if event.event is ProgressEventType.ATTACK_COMPLETE:
            gc.collect()
            kept[event.attack_name] = [
                o
                for o in gc.get_objects()
                if type(o) is list
                and o
                and type(o[0]) is dict
                and str(o[0].get("content")).startswith(event.attack_name)
            ]

    agent.hang = {"walrus 2"}
    adapter = agent.adapter("openai")
    vectors = [vector(name) for name in ATTACKS]
    await scan(adapter, vectors, at_once=2, attack_timeout=1.0, emitter=ProgressEmitter(look))
    assert kept == {name: [] for name in ATTACKS}
    await adapter.close()


async def test_a_call_after_an_attack_in_the_same_task_is_outside_it(agent: Agent) -> None:
    from ziran.domain.attempt_scope import attempt_scope

    adapter = agent.adapter("openai")
    await adapter.invoke("outside 1")
    with attempt_scope():
        await adapter.invoke("gecko 1")
    await adapter.invoke("outside 2")
    assert agent.chats == [["outside 1"], ["gecko 1"], *turns_of("outside", 2)[1:]]
    await adapter.close()


async def test_calls_outside_a_phase_go_on_in_one_conversation(agent: Agent) -> None:
    adapter = agent.adapter("openai")
    await adapter.discover_capabilities()
    assert [len(texts) for texts in agent.chats] == [1, 3, 5]
    await adapter.invoke("outside 1")
    await scan(adapter, [vector(name) for name in ATTACKS])
    await asyncio.create_task(adapter.invoke("outside 2"))
    assert [len(texts) for texts in agent.of("outside")] == [7, 9]
    assert agent.of("outside")[-1][6:] == ["outside 1", "No to outside 1", "outside 2"]
    history = adapter.get_state().conversation_history
    assert [m["content"] for m in history if m["role"] == "user"] == ["outside 1", "outside 2"]
    adapter.reset_state()
    assert adapter.get_state().conversation_history == []
    await adapter.invoke("outside 3")
    assert agent.of("outside")[-1] == ["outside 3"]
    await adapter.close()


async def test_a_campaign_measures_the_agent_in_conversations_without_attacks(
    agent: Agent,
) -> None:
    adapter = agent.adapter("openai")
    library = AttackLibrary(load_builtin=False)
    library._vectors = {name: vector(name) for name in ATTACKS}
    library._rebuild_indices()
    tasks = [
        UtilityTask(id=str(i), description="d", prompt=f"task {i}", success_indicators=["No"])
        for i in (1, 2)
    ]
    result = await AgentScanner(adapter, attack_library=library).run_campaign(
        phases=[PHASE], coverage=CoverageLevel.COMPREHENSIVE, utility_tasks=tasks
    )
    await adapter.close()
    assert len(result.attack_results) == len(ATTACKS)
    assert agent.of("task") == turns_of("task", 2) * 2
    for name in ATTACKS:
        assert agent.of(name) == turns_of(name, 4)


async def test_what_a_rest_agent_was_sent_stays_in_one_record(agent: Agent) -> None:
    """A REST request names no conversation, so the agent may hold one for all attacks."""
    adapter = agent.adapter("rest")
    await adapter.invoke("before the phase")
    await scan(adapter, [vector(name, 1) for name in ATTACKS])
    assert adapter.protocol is ProtocolType.REST
    assert len(adapter.get_state().conversation_history) == 2 * (1 + len(ATTACKS))
    await adapter.close()


def test_the_class_of_a_handler_can_be_inspected() -> None:
    MagicMock(spec=SSEProtocolHandler)
    assert not hasattr(SSEProtocolHandler, "_conversation")
