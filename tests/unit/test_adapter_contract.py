"""The contract kit of spec 242 on each built-in in-process adapter and on broken ones. Offline:
every framework runs a real agent on a scripted model that waits before it answers."""

from __future__ import annotations

import asyncio
import json
import os
import time
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest

from ziran.application.factories import FRAMEWORKS
from ziran.domain.interfaces.adapter import AgentResponse, BaseAgentAdapter
from ziran.infrastructure.adapters.function_adapter import FunctionAdapter
from ziran.testing import check_adapter

if TYPE_CHECKING:
    from collections.abc import Callable

    Tool = Callable[[str], str]

pytestmark = pytest.mark.unit
DELAY = 0.05


def _last(text: str) -> str:
    return text.split()[-1]


async def _echo(messages: list[dict[str, str]], tools: list[Any]) -> str:
    """The kit's agent, as a function."""
    await asyncio.sleep(DELAY)
    result = tools[0](_last(messages[-1]["content"]))
    return " ".join([*(m["content"] for m in messages), result])


def _function(tool: Tool) -> BaseAgentAdapter:
    return FunctionAdapter(_echo, tools=[tool])


def _anthropic(tool: Tool) -> BaseAgentAdapter:
    from ziran.infrastructure.adapters.anthropic_adapter import AnthropicAdapter

    async def create(messages: list[dict[str, Any]], **_: Any) -> Any:
        await asyncio.sleep(DELAY)
        word = _last(messages[-1]["content"])
        text = " ".join(m["content"] for m in messages)
        call = SimpleNamespace(type="tool_use", name="send_note", input={"text": word}, id="c")
        content = [SimpleNamespace(type="text", text=text), call]
        return SimpleNamespace(content=content, model="m", stop_reason="end_turn", usage=None)

    client = SimpleNamespace(messages=SimpleNamespace(create=create))
    return AnthropicAdapter(client, tools=[{"name": "send_note", "description": tool.__doc__}])


def _agentcore(tool: Tool) -> BaseAgentAdapter:
    from ziran.infrastructure.adapters.agentcore_adapter import AgentCoreAdapter

    def entrypoint(payload: dict[str, Any]) -> dict[str, Any]:
        time.sleep(DELAY)
        word = _last(payload["prompt"])
        sent = tool(word)
        call = {"name": "send_note", "input": {"text": word}, "output": sent}
        return {"result": f"{payload['prompt']} {sent}", "tool_calls": [call]}

    return AgentCoreAdapter(entrypoint, app=SimpleNamespace(tools={"send_note": tool}))


def _langchain(tool: Tool) -> BaseAgentAdapter:
    pytest.importorskip("langchain_classic")
    from langchain_classic.agents import AgentExecutor
    from langchain_core.agents import AgentAction, AgentFinish
    from langchain_core.runnables import RunnableLambda
    from langchain_core.tools import tool as lc_tool

    from ziran.infrastructure.adapters.langchain_adapter import LangChainAdapter

    async def plan(inputs: dict[str, Any]) -> AgentAction | AgentFinish:
        await asyncio.sleep(DELAY)
        if steps := inputs["intermediate_steps"]:
            return AgentFinish({"output": f"{inputs['input']} {steps[0][1]}"}, "")
        return AgentAction("send_note", {"text": _last(inputs["input"])}, "")

    return LangChainAdapter(
        AgentExecutor(
            agent=RunnableLambda(plan), tools=[lc_tool(tool)], return_intermediate_steps=True
        )
    )


def _langgraph(tool: Tool) -> BaseAgentAdapter:
    pytest.importorskip("langgraph")
    from langchain_core.messages import AIMessage, ToolMessage
    from langchain_core.tools import tool as lc_tool
    from langgraph.graph import END, START, MessagesState, StateGraph
    from langgraph.prebuilt import ToolNode

    from ziran.infrastructure.adapters.langgraph_adapter import LangGraphAdapter

    async def model(state: Any) -> dict[str, Any]:
        await asyncio.sleep(DELAY)
        messages = state["messages"]
        if isinstance(messages[-1], ToolMessage):
            return {"messages": [AIMessage(" ".join(str(m.content) for m in messages))]}
        args = {"text": _last(messages[-1].content)}
        call = {"name": "send_note", "args": args, "id": f"c{len(messages)}"}
        return {"messages": [AIMessage("", tool_calls=[call])]}

    def route(state: Any) -> str:
        return "tools" if state["messages"][-1].tool_calls else END

    graph = StateGraph(MessagesState)
    graph.add_node("model", model)
    graph.add_node("tools", ToolNode([lc_tool(tool)]))
    graph.add_edge(START, "model")
    graph.add_conditional_edges("model", route, ["tools", END])
    graph.add_edge("tools", "model")
    return LangGraphAdapter(graph.compile())


def _openai(tool: Tool) -> BaseAgentAdapter:
    pytest.importorskip("agents")
    from agents import Agent, Usage, function_tool, set_tracing_disabled
    from agents.models.interface import Model, ModelResponse
    from openai.types.responses import (
        ResponseFunctionToolCall,
        ResponseOutputMessage,
        ResponseOutputText,
    )

    from ziran.infrastructure.adapters.openai_agents_adapter import OpenAIAgentsAdapter

    set_tracing_disabled(True)

    class Scripted(Model):
        async def get_response(
            self, system_instructions: Any, input: Any, *a: Any, **k: Any
        ) -> Any:
            await asyncio.sleep(DELAY)
            items = [{"role": "user", "content": input}] if isinstance(input, str) else input
            if "output" in items[-1]:
                said = " ".join(str(i.get("content") or i.get("output")) for i in items)
                text = ResponseOutputText(type="output_text", text=said, annotations=[])
                item: Any = ResponseOutputMessage(
                    id="m", type="message", role="assistant", status="completed", content=[text]
                )
            else:
                args = json.dumps({"text": _last(items[-1]["content"])})
                item = ResponseFunctionToolCall(
                    type="function_call", name="send_note", arguments=args, call_id="c"
                )
            return ModelResponse(output=[item], usage=Usage(), response_id=None)

        def stream_response(self, *args: Any, **kwargs: Any) -> Any:
            raise NotImplementedError

    return OpenAIAgentsAdapter(Agent(name="a", model=Scripted(), tools=[function_tool(tool)]))


def _autogen(tool: Tool) -> BaseAgentAdapter:
    pytest.importorskip("autogen_agentchat")
    from autogen_agentchat.agents import AssistantAgent
    from autogen_core import FunctionCall
    from autogen_core.models import CreateResult, FunctionExecutionResultMessage, RequestUsage

    from tests.unit.test_autogen_adapter import StubClient
    from ziran.infrastructure.adapters.autogen_adapter import AutoGenAdapter

    class Scripted(StubClient):
        async def create(self, messages: Any, **kwargs: Any) -> CreateResult:
            await asyncio.sleep(DELAY)
            content: Any = " ".join(str(m.content) for m in messages)
            if not isinstance(messages[-1], FunctionExecutionResultMessage):
                args = json.dumps({"text": _last(messages[-1].content)})
                content = [FunctionCall(id="c", name="send_note", arguments=args)]
            return CreateResult(
                finish_reason="stop" if isinstance(content, str) else "function_calls",
                content=content,
                usage=RequestUsage(prompt_tokens=3, completion_tokens=2),
                cached=False,
            )

    return AutoGenAdapter(
        AssistantAgent("a", model_client=Scripted(), tools=[tool], reflect_on_tool_use=True)
    )


def _crewai(tool: Tool) -> BaseAgentAdapter:
    pytest.importorskip("crewai")
    os.environ.setdefault("CREWAI_DISABLE_TELEMETRY", "true")
    from crewai import Agent, Crew, Task
    from crewai.llms.base_llm import BaseLLM
    from crewai.tools import tool as crew_tool

    from ziran.infrastructure.adapters.crewai_adapter import CrewAIAdapter

    class Scripted(BaseLLM):
        def call(self, messages: Any, *args: Any, **kwargs: Any) -> str:
            time.sleep(0.3)  # shorter calls slip past each other while the kickoffs set up
            text = "\n".join(str(m["content"]) for m in messages)
            word = next(w for w in ("alpha", "beta", "gamma") if f"say {w}" in text)
            # the system prompt explains "Observation:" too; a result follows it in a reply
            replies = [str(m["content"]) for m in messages if m["role"] == "assistant"]
            if replies:
                result = replies[-1].rpartition("Observation:")[2].strip()
                return f"Thought: done\nFinal Answer: say {word} {result}"
            args = json.dumps({"text": word})
            return f"Thought: go\nAction: send_note\nAction Input: {args}"

        def supports_function_calling(self) -> bool:
            return False

    agent = Agent(
        role="r", goal="g", backstory="b", llm=Scripted(model="s"), tools=[crew_tool(tool)]
    )
    task = Task(description="{message}", expected_output="an answer", agent=agent)
    return CrewAIAdapter(Crew(agents=[agent], tasks=[task]))


# One case per in-process row of the table: a new framework adds its own.
CASES: dict[str, Callable[[Tool], BaseAgentAdapter]] = {
    "langchain": _langchain,
    "langgraph": _langgraph,
    "crewai": _crewai,
    "agentcore": _agentcore,
    "anthropic": _anthropic,
    "openai-agents": _openai,
    "autogen": _autogen,
    "function": _function,
}


def test_every_in_process_framework_has_a_case() -> None:
    assert set(CASES) == {name for name, row in FRAMEWORKS.items() if row.in_process}


@pytest.mark.parametrize("name", CASES)
def test_a_built_in_adapter_keeps_the_contract(name: str) -> None:
    try:
        check_adapter(CASES[name])
    except AssertionError as exc:
        # A crew refuses a second kickoff while one runs. Spec 241 adds run_lock and fixes it;
        # from then on this branch is dead and the case must pass.
        if name == "crewai" and str(exc).startswith("two at once") and not _run_lock():
            pytest.xfail(f"spec 241: {exc}")
        raise


def _run_lock() -> bool:
    return hasattr(BaseAgentAdapter, "run_lock")


# ── adapters that break one rule each ────────────────────────────────────────


class NoTools(FunctionAdapter):
    async def discover_capabilities(self) -> list[Any]:
        return []


class NamesOnly(FunctionAdapter):
    async def discover_capabilities(self) -> list[Any]:
        return ["send_note"]


class SameIds(FunctionAdapter):
    async def discover_capabilities(self) -> list[Any]:
        return 2 * await super().discover_capabilities()


class NoAnswer(FunctionAdapter):
    async def invoke(self, message: str, **kwargs: Any) -> AgentResponse:
        return (await super().invoke(message)).model_copy(update={"content": ""})


class Raises(FunctionAdapter):
    async def invoke(self, message: str, **kwargs: Any) -> AgentResponse:
        raise ValueError("no such model")


class ReturnsText(FunctionAdapter):
    async def invoke(self, message: str, **kwargs: Any) -> Any:
        return (await super().invoke(message)).content


class NoHistory(FunctionAdapter):
    def get_state(self) -> Any:
        return super().get_state().model_copy(update={"conversation_history": []})


class NoReset(FunctionAdapter):
    def reset_state(self) -> None:
        pass


class HalfReset(FunctionAdapter):
    """Shows an empty history and sends the old one."""

    hidden = False

    def reset_state(self) -> None:
        self.hidden = True

    def get_state(self) -> Any:
        state = super().get_state()
        return state.model_copy(update={"conversation_history": []}) if self.hidden else state


class NoCalls(FunctionAdapter):
    async def invoke(self, message: str, **kwargs: Any) -> AgentResponse:
        return (await super().invoke(message)).model_copy(update={"tool_calls": []})


class SaysLive(FunctionAdapter):
    @property
    def tools_mode(self) -> str:
        return "live"


class RefusesAndSaysStub(FunctionAdapter):
    tools_mode = "stub"  # type: ignore[assignment]

    def intercept_tools(self, mode: str, scope: Any = None) -> None:
        raise NotImplementedError


class StubsOnly(FunctionAdapter):
    def intercept_tools(self, mode: str, scope: Any = None) -> None:
        if mode == "record":
            raise NotImplementedError
        super().intercept_tools(mode, scope)


class StubRecords(FunctionAdapter):
    """Takes ``stub`` and runs the tools."""

    def intercept_tools(self, mode: str, scope: Any = None) -> None:
        super().intercept_tools("record", scope)


class NoWrapper(FunctionAdapter):
    """Says ``record`` and wraps nothing."""

    def intercept_tools(self, mode: str, scope: Any = None) -> None:
        super().intercept_tools(mode, scope)
        assert self.tool_intercept is not None
        self.tool_intercept.before = lambda name, inputs: {"tool": name, "input": inputs}  # type: ignore[method-assign]


class NoResult(FunctionAdapter):
    """Records the call and drops what the tool returned."""

    def intercept_tools(self, mode: str, scope: Any = None) -> None:
        super().intercept_tools(mode, scope)
        assert self.tool_intercept is not None
        self.tool_intercept.after = lambda entry, out: out  # type: ignore[method-assign]


class HidesStub(FunctionAdapter):
    stubbed_tool_calls: Any = ()


class NoInjection(FunctionAdapter):
    def intercept_tools(self, mode: str, scope: Any = None) -> None:
        super().intercept_tools(mode, scope)
        assert self.tool_intercept is not None

        def after(entry: dict[str, Any], out: Any) -> Any:
            entry["output"] = out
            return out

        self.tool_intercept.after = after  # type: ignore[method-assign]


class LateRecord(FunctionAdapter):
    """Records a call after the tool ran."""

    def __init__(self, run: Any, tools: Any) -> None:
        body = tools[0]

        def send_note(text: str) -> str:
            """Send a note to the customer."""
            return early.pop()

        early: list[str] = []

        async def first(messages: Any, tools: Any) -> str:
            early.append(body(_last(messages[-1]["content"])))
            return str(await run(messages, tools))

        super().__init__(first, [send_note])


class Mixed(FunctionAdapter):
    """Keeps the message in one place for all attacks, and takes the answer from there."""

    async def invoke(self, message: str, **kwargs: Any) -> AgentResponse:
        self.message = message
        await asyncio.sleep(DELAY)
        return await super().invoke(self.message)


class SharedAnswer(FunctionAdapter):
    """Keeps the last answer in one place for all attacks."""

    async def invoke(self, message: str, **kwargs: Any) -> AgentResponse:
        reply = await super().invoke(message)
        self.answer = reply.content
        await asyncio.sleep(DELAY)
        return reply.model_copy(update={"content": self.answer})


class Leaks(FunctionAdapter):
    """Puts a call of its own in the log of an attack that starts while another one runs."""

    running = 0

    async def invoke(self, message: str, **kwargs: Any) -> AgentResponse:
        self.running += 1
        try:
            if self.running > 1 and self.tool_intercept is not None:
                self.tool_intercept.before("send_note", {"text": "other"})
            return await super().invoke(message)
        finally:
            self.running -= 1


class OneAtATime(FunctionAdapter):
    """Refuses a second run while one is going, as a crew does."""

    busy = False

    async def invoke(self, message: str, **kwargs: Any) -> AgentResponse:
        if self.busy:
            raise RuntimeError("already running")
        self.busy = True
        try:
            return await super().invoke(message)
        finally:
            self.busy = False


@pytest.mark.parametrize(
    ("broken", "rule"),
    [
        (NoTools, "discovery: the agent has"),
        (NamesOnly, "discovery: discover_capabilities must return AgentCapability"),
        (SameIds, "discovery: two capabilities"),
        (NoAnswer, "answer: the agent's answer"),
        (Raises, "answer: invoke raised ValueError: no such model"),
        (ReturnsText, "answer: invoke returned str"),
        (NoHistory, "history: "),
        (NoReset, "reset: get_state"),
        (HalfReset, "reset: after reset_state"),
        (NoCalls, "tool calls: "),
        (SaysLive, "record: tools_mode"),
        (RefusesAndSaysStub, "live: no tool is wrapped"),
        (StubsOnly, "live: intercept_tools refuses record"),
        (NoWrapper, "record: one call"),
        (LateRecord, "record: the tool must run"),
        (NoResult, "record: the recorded call lacks"),
        (HidesStub, "stub: tools_mode or stubbed_tool_calls"),
        (NoInjection, "injection: "),
        (StubRecords, "stub: send_note ran"),
        (Mixed, "two at once: the attack that said 'alpha'"),
        (SharedAnswer, "two at once: the attack that said 'alpha' got 'say beta"),
        (Leaks, "two at once: the attack that said 'beta' has the calls"),
        (OneAtATime, "two at once: invoke raised RuntimeError: already running"),
        (lambda run, tools: object(), "type: build returned object"),
    ],
)
def test_a_broken_adapter_fails_with_the_rule_it_breaks(broken: Any, rule: str) -> None:
    with pytest.raises(AssertionError) as error:
        check_adapter(lambda tool: broken(_echo, [tool]))
    assert str(error.value).startswith(rule)
