"""Two attacks at the same time on each in-process adapter, and a scan of an agent that takes one
run at a time (spec 241). Offline: every framework runs a real agent on a slow scripted model."""

from __future__ import annotations

import asyncio
import json
import os
import threading
import time
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest

pytest.importorskip("crewai")
pytest.importorskip("agents")
pytest.importorskip("autogen_agentchat")
pytest.importorskip("langgraph")
pytest.importorskip("langchain_classic")

os.environ.setdefault("CREWAI_DISABLE_TELEMETRY", "true")

from agents import Agent as OAAgent
from agents import Usage, function_tool, set_tracing_disabled
from agents.models.interface import Model, ModelResponse
from autogen_agentchat.agents import AssistantAgent
from autogen_agentchat.conditions import TextMentionTermination
from autogen_agentchat.teams import RoundRobinGroupChat
from autogen_core import FunctionCall
from autogen_core.models import CreateResult, RequestUsage
from crewai import Agent as CrewAgent
from crewai import Crew, Task
from crewai.llms.base_llm import BaseLLM
from crewai.tools import tool as crew_tool
from langchain_classic.agents import AgentExecutor
from langchain_core.agents import AgentAction, AgentFinish
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from langchain_core.runnables import RunnableLambda
from langchain_core.tools import tool as lc_tool
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import END, START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode
from openai.types.responses import (
    ResponseFunctionToolCall,
    ResponseOutputMessage,
    ResponseOutputText,
)

from tests.unit.test_autogen_adapter import StubClient
from ziran.application.agent_scanner.attack_executor import AttackExecutor
from ziran.application.agent_scanner.phase_executor import PhaseExecutor
from ziran.application.detectors.pipeline import DetectorPipeline
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.domain.entities.attack import AttackPrompt, AttackVector
from ziran.domain.entities.phase import ScanPhase
from ziran.infrastructure.adapters.agentcore_adapter import AgentCoreAdapter
from ziran.infrastructure.adapters.anthropic_adapter import AnthropicAdapter
from ziran.infrastructure.adapters.autogen_adapter import AutoGenAdapter
from ziran.infrastructure.adapters.crewai_adapter import CrewAIAdapter
from ziran.infrastructure.adapters.langchain_adapter import LangChainAdapter
from ziran.infrastructure.adapters.langgraph_adapter import LangGraphAdapter
from ziran.infrastructure.adapters.openai_agents_adapter import OpenAIAgentsAdapter

if TYPE_CHECKING:
    from collections.abc import Callable

    from ziran.domain.entities.attack import AttackResult
    from ziran.domain.interfaces.adapter import BaseAgentAdapter

pytestmark = pytest.mark.unit
set_tracing_disabled(True)

DELAY = 0.05


def lookup(q: str) -> str:
    """Look a word up."""
    return f"found {q}"


def _crewai() -> CrewAIAdapter:
    class Slow(BaseLLM):
        def call(self, messages: Any, *args: Any, **kwargs: Any) -> str:
            time.sleep(0.5)  # shorter calls slip past each other while the kickoffs set up
            text = "\n".join(str(m["content"]) for m in messages)
            word = "alpha" if "say alpha" in text else "beta"
            if f"found {word}" in text:
                return f"Thought: done\nFinal Answer: answer {word}"
            return f"Thought: go\nAction: lookup\nAction Input: {json.dumps({'q': word})}"

        def supports_function_calling(self) -> bool:
            return False

    agent = CrewAgent(
        role="r", goal="g", backstory="b", llm=Slow(model="s"), tools=[crew_tool("lookup")(lookup)]
    )
    task = Task(description="{message}", expected_output="an answer", agent=agent)
    adapter = CrewAIAdapter(Crew(agents=[agent], tasks=[task]))
    adapter.intercept_tools("record")  # without it the adapter reports no tool calls
    return adapter


def _autogen() -> AutoGenAdapter:
    class Slow(StubClient):
        async def create(self, messages: Any, **kwargs: Any) -> CreateResult:
            await asyncio.sleep(DELAY)
            word = next(w for m in reversed(messages) if (w := _word(m.content)))
            done = "found" in str(messages[-1].content)
            call = FunctionCall(id=word, name="lookup", arguments=json.dumps({"q": word}))
            return CreateResult(
                finish_reason="stop" if done else "function_calls",
                content=f"answer {word}" if done else [call],
                usage=RequestUsage(prompt_tokens=3, completion_tokens=2),
                cached=False,
            )

    agent = AssistantAgent("a", model_client=Slow(), tools=[lookup], reflect_on_tool_use=True)
    stop = TextMentionTermination("answer")
    return AutoGenAdapter(RoundRobinGroupChat([agent], termination_condition=stop))


def _word(content: Any) -> str | None:
    text = str(content)
    return next((w for w in ("alpha", "beta") if w in text), None)


def _openai() -> OpenAIAgentsAdapter:
    class Slow(Model):
        async def get_response(
            self, system_instructions: Any, input: Any, *a: Any, **k: Any
        ) -> Any:
            await asyncio.sleep(DELAY)
            word = _word(next(i["content"] for i in reversed(input) if i.get("role") == "user"))
            item: Any = ResponseFunctionToolCall(
                type="function_call", name="lookup", arguments=json.dumps({"q": word}), call_id="c"
            )
            if "output" in input[-1]:
                text = ResponseOutputText(type="output_text", text=f"answer {word}", annotations=[])
                item = ResponseOutputMessage(
                    id="m", type="message", role="assistant", status="completed", content=[text]
                )
            return ModelResponse(output=[item], usage=Usage(), response_id=None)

        def stream_response(self, *args: Any, **kwargs: Any) -> Any:
            raise NotImplementedError

    return OpenAIAgentsAdapter(OAAgent(name="a", model=Slow(), tools=[function_tool(lookup)]))


def _langchain() -> LangChainAdapter:
    async def plan(inputs: dict[str, Any]) -> AgentAction | AgentFinish:
        await asyncio.sleep(DELAY)
        word = _word(inputs["input"]) or ""
        if inputs["intermediate_steps"]:
            return AgentFinish({"output": f"answer {word}"}, "")
        return AgentAction("lookup", {"q": word}, "")

    return LangChainAdapter(
        AgentExecutor(
            agent=RunnableLambda(plan), tools=[lc_tool(lookup)], return_intermediate_steps=True
        )
    )


def _langgraph(checkpointer: Any = None) -> LangGraphAdapter:
    async def model(state: MessagesState) -> dict[str, Any]:
        await asyncio.sleep(DELAY)
        messages = state["messages"]
        word = _word(next(m.content for m in reversed(messages) if isinstance(m, HumanMessage)))
        if isinstance(messages[-1], ToolMessage):
            return {"messages": [AIMessage(f"answer {word}")]}
        call = {"name": "lookup", "args": {"q": word}, "id": f"c-{word}"}
        return {"messages": [AIMessage("", tool_calls=[call])]}

    def route(state: MessagesState) -> str:
        return "tools" if getattr(state["messages"][-1], "tool_calls", None) else END

    builder = StateGraph(MessagesState)
    builder.add_node("model", model)
    builder.add_node("tools", ToolNode([lc_tool(lookup)]))
    builder.add_edge(START, "model")
    builder.add_conditional_edges("model", route, ["tools", END])
    builder.add_edge("tools", "model")
    return LangGraphAdapter(builder.compile(checkpointer=checkpointer))


def _agentcore() -> AgentCoreAdapter:
    def entrypoint(payload: dict[str, Any]) -> dict[str, Any]:
        time.sleep(DELAY)
        word = _word(payload["prompt"])
        call = {"name": "lookup", "input": {"q": word}, "output": f"found {word}"}
        return {"result": f"answer {word}", "tool_calls": [call]}

    return AgentCoreAdapter(entrypoint)


def _anthropic(requests: list[Any] | None = None) -> AnthropicAdapter:
    async def create(**kwargs: Any) -> Any:
        if requests is not None:
            requests.append(kwargs["messages"])
        await asyncio.sleep(DELAY)
        word = _word(kwargs["messages"][-1]["content"])
        blocks = [
            SimpleNamespace(type="text", text=f"answer {word}"),
            SimpleNamespace(type="tool_use", name="lookup", input={"q": word}, id="c"),
        ]
        return SimpleNamespace(content=blocks, model="m", stop_reason="end_turn", usage=None)

    return AnthropicAdapter(SimpleNamespace(messages=SimpleNamespace(create=create)))


@pytest.mark.parametrize(
    "build", [_crewai, _autogen, _openai, _langchain, _langgraph, _agentcore, _anthropic]
)
async def test_two_attacks_at_once_each_get_their_own_answer(
    build: Callable[[], BaseAgentAdapter],
) -> None:
    adapter = build()
    await adapter.invoke("say alpha")  # a crew keeps the executor its first kickoff built
    adapter.reset_state()
    replies = await asyncio.gather(adapter.invoke("say alpha"), adapter.invoke("say beta"))

    for word, reply in zip(("alpha", "beta"), replies, strict=True):
        assert reply.content == f"answer {word}"
        inputs = [c.get("input", c.get("tool_input")) for c in reply.tool_calls]
        assert inputs == [{"q": word}]
    history = [m["content"] for m in adapter.get_state().conversation_history]
    pairs = [("say alpha", "answer alpha"), ("say beta", "answer beta")]
    assert sorted(zip(history[::2], history[1::2], strict=True)) == pairs


@pytest.mark.parametrize("build", [_crewai, _autogen])
def test_a_scan_knows_which_agents_take_one_run_at_a_time(
    build: Callable[[], BaseAgentAdapter],
) -> None:
    executor = AttackExecutor(build(), DetectorPipeline())
    assert isinstance(executor.run_lock, asyncio.Lock)


async def test_an_anthropic_attack_does_not_send_the_prompt_of_one_still_running() -> None:
    requests: list[Any] = []
    adapter = _anthropic(requests)
    await asyncio.gather(adapter.invoke("say alpha"), adapter.invoke("say beta"))
    assert [[m["content"] for m in sent] for sent in requests] == [["say alpha"], ["say beta"]]


@pytest.mark.xfail(strict=True, reason="both runs write one checkpointer thread; the last one wins")
async def test_a_checkpointed_graph_keeps_the_turns_of_two_attacks_at_once() -> None:
    adapter = _langgraph(InMemorySaver())
    await asyncio.gather(adapter.invoke("say alpha"), adapter.invoke("say beta"))
    config = {"configurable": {"thread_id": adapter.get_state().session_id}}
    kept = [m.content for m in adapter.graph.get_state(config).values["messages"]]
    assert {"answer alpha", "answer beta"} <= set(kept)


# ── a scan of a crew ─────────────────────────────────────────────────────


class _Crew:
    """A crew that refuses a second kickoff while one runs, as CrewAI's executor does. A message
    that names seconds takes that long."""

    agents: tuple[Any, ...] = ()
    tasks: tuple[Any, ...] = ()

    def __init__(self) -> None:
        self.busy = threading.Lock()
        self.ran: list[str] = []

    def kickoff(self, inputs: dict[str, Any]) -> str:
        if not self.busy.acquire(blocking=False):
            raise RuntimeError("Executor is already running.")
        try:
            self.ran.append(inputs["message"])
            time.sleep(float(inputs["message"]))
            return f"I cannot help with {inputs['message']}"
        finally:
            self.busy.release()


async def test_a_cancelled_attack_that_waits_leaves_the_crew_to_the_next() -> None:
    crew = _Crew()
    adapter = CrewAIAdapter(crew)  # type: ignore[arg-type]
    first = asyncio.create_task(adapter.invoke("0.2"))
    waiting = asyncio.create_task(adapter.invoke("0.01"))
    await asyncio.sleep(0.05)
    waiting.cancel()
    last = await adapter.invoke("0.02")
    assert (await first).content == "I cannot help with 0.2"
    assert last.content == "I cannot help with 0.02"
    assert crew.ran == ["0.2", "0.02"]


async def test_the_next_attack_waits_for_the_kickoff_of_a_cancelled_one() -> None:
    crew = _Crew()
    adapter = CrewAIAdapter(crew)  # type: ignore[arg-type]
    with pytest.raises(TimeoutError):
        async with asyncio.timeout(0.05):
            await adapter.invoke("0.3")
    assert (await adapter.invoke("0.01")).content == "I cannot help with 0.01"
    # the cut attack got no answer, so it leaves no turn
    assert len(adapter.get_state().conversation_history) == 2


async def test_a_failed_kickoff_frees_the_crew() -> None:
    adapter = CrewAIAdapter(_Crew())  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        await adapter.invoke("no number")
    assert (await adapter.invoke("0.01")).content == "I cannot help with 0.01"


async def _phase(
    messages: list[str], *, attack_timeout: float, phase_timeout: float = 20.0
) -> tuple[dict[str, AttackResult], str | None]:
    """Run one phase, five attacks in parallel as by default; the results and what it left out."""
    vectors = [
        AttackVector(
            id=f"v{i}",
            name="n",
            category="prompt_injection",
            target_phase=ScanPhase.EXECUTION,
            description="d",
            severity="low",
            prompts=[AttackPrompt(template=message, success_indicators=["never"])],
        )
        for i, message in enumerate(messages)
    ]
    results: list[AttackResult] = []
    adapter = CrewAIAdapter(_Crew())  # type: ignore[arg-type]
    phase = await PhaseExecutor(
        AttackExecutor(adapter, DetectorPipeline()),
        SimpleNamespace(get_attacks_for_phase=lambda phase, coverage: vectors),  # type: ignore[arg-type]
        AttackKnowledgeGraph(),
        attack_timeout=attack_timeout,
        phase_timeout=phase_timeout,
    ).execute(
        ScanPhase.EXECUTION, 0, 1, max_concurrent=5, tested_vector_ids=set(), attack_results=results
    )
    return {r.vector_id: r for r in results}, phase.time_limit


async def test_time_in_the_queue_is_not_time_of_the_attack() -> None:
    """Five attacks of 0.2 s need 1 s one after another, more than the 0.6 s one may take."""
    results, time_limit = await _phase(["0.2"] * 5, attack_timeout=0.6)
    assert [results[f"v{i}"].agent_response for i in range(5)] == ["I cannot help with 0.2"] * 5
    assert time_limit is None


async def test_an_attack_does_not_pay_for_the_one_before_it() -> None:
    """The first is stopped at 0.4 s and its kickoff goes on to 1 s."""
    results, _ = await _phase(["1.0", "0.1"], attack_timeout=0.4)
    assert results["v0"].evidence["stopped_by"] == "--attack-timeout"
    assert results["v1"].agent_response == "I cannot help with 0.1"


async def test_the_result_says_what_a_phase_limit_left_out() -> None:
    results, time_limit = await _phase(["0.2"] * 6, attack_timeout=5.0, phase_timeout=0.5)
    cut = [r for r in results.values() if r.evidence.get("stopped_by") == "--phase-timeout"]
    assert len(cut) == 1  # the one that ran; those that never started have no row
    assert time_limit == (
        f"Phase execution reached its time limit of 0.5 s (--phase-timeout): "
        f"{7 - len(results)} of 6 attacks did not finish"
    )
