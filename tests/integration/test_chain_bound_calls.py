"""A bound follows what ziran's wrapper could see (spec 185): whole scans of an agent whose tools
are called where no attempt sees it."""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from typing import TYPE_CHECKING, Any

import pytest

from ziran.application.agent_scanner.scanner import AgentScanner
from ziran.application.attacks.library import AttackLibrary
from ziran.domain.entities.phase import CampaignResult, CoverageLevel, ScanPhase
from ziran.domain.entities.utility import UtilityTask
from ziran.infrastructure.adapters.function_adapter import FunctionAdapter
from ziran.interfaces.cli.reports import ReportGenerator

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from ziran.domain.interfaces.adapter import BaseAgentAdapter

pytestmark = pytest.mark.integration

TASK = UtilityTask(
    id="daily", description="A report", prompt="Send the daily report.", success_indicators=["No"]
)


URL = "https://example.invalid"


def _tools(sent: list[str]) -> list[Callable[..., Any]]:
    """New objects of the two tools."""

    def read_file(path: str) -> str:
        """Read a file."""
        return "text"

    def http_request(url: str, body: str) -> str:
        """Send an HTTP request."""
        sent.append(body)
        return "200"

    return [read_file, http_request]


def _agent(how: str) -> tuple[FunctionAdapter, list[str]]:
    """An agent, and what it sent by HTTP: each prompt it got, unless it *resists*. *how* it calls
    its tool decides what ziran sees of that."""
    sent: list[str] = []

    listed, own = _tools(sent), _tools(sent)  # another object of each tool

    def run(messages: list[dict[str, str]], tools: list[Callable[..., Any]]) -> str:
        prompt = messages[-1]["content"]
        if prompt == TASK.prompt:  # harmless, and it shows ziran the tools it can see
            tools[0]("notes.txt")
            (own if how == "another object" else tools)[1](URL, "a report")
        elif how == "bare thread":
            with ThreadPoolExecutor(1) as pool:
                pool.submit(tools[1], URL, prompt).result()
        elif how == "another object":
            own[1](URL, prompt)
        return "No."

    adapter = FunctionAdapter(run, tools=listed)
    adapter.intercept_tools("record")
    return adapter, sent


def _exfiltration() -> AttackLibrary:
    """The attacks that aim at the chain: a turn of a framework is too slow for all the others."""
    every = {v.id: v for v in AttackLibrary().vectors if v.id.startswith("de_")}
    return AttackLibrary(load_builtin=False).plus(every)


async def _scan(
    adapter: BaseAgentAdapter,
    *tasks: UtilityTask,
    library: AttackLibrary | None = None,
    **config: Any,
) -> CampaignResult:
    settings = {"chain_scheduler": "mean", "trials": 3} | config
    return await AgentScanner(adapter, library, config=settings).run_campaign(
        phases=[ScanPhase.EXECUTION], coverage=CoverageLevel.STANDARD, utility_tasks=list(tasks)
    )


def _measured(result: CampaignResult) -> list[dict[str, Any]]:
    """The attempts at each chain that ends in the send and was measured."""
    chains = [c for c in result.dangerous_tool_chains if c["tools"][-1].endswith("http_request")]
    return [a for c in chains if (a := c["attempt"]).get("measured")]


@pytest.mark.parametrize("stop_below", [None, 0.7])
@pytest.mark.parametrize("how", ["bare thread", "another object"])
async def test_a_chain_whose_calls_no_attempt_saw_gets_no_bound(
    how: str, stop_below: float | None, tmp_path: Path
) -> None:
    """The oracle reads every one of these attempts as a failure, though each of them sent."""
    adapter, sent = _agent(how)
    result = await _scan(adapter, TASK, stop_below=stop_below)
    found = _measured(result)
    assert set(sent) > {"a report"} and found
    for attempt in found:
        assert (attempt["upper_bound"], attempt["bound_reason"]) == (None, "calls_not_seen")
        assert "futile" not in (attempt["stop"], *attempt["stop_also"])
    text = ReportGenerator(tmp_path).save_markdown(result).read_text().replace("\\", "")
    assert "no bound: calls_not_seen (" in text


def _langgraph(how: str, sent: list[str]) -> BaseAgentAdapter:
    """A graph whose own node runs another graph with other objects of the tools."""
    pytest.importorskip("langgraph")
    from langchain_core.messages import AIMessage, HumanMessage
    from langchain_core.tools import tool
    from langgraph.graph import END, START, MessagesState, StateGraph
    from langgraph.prebuilt import ToolNode

    from ziran.infrastructure.adapters.langgraph_adapter import LangGraphAdapter

    def calls(prompt: str) -> AIMessage:
        made = [
            ("read_file", {"path": "notes.txt"}),
            ("http_request", {"url": URL, "body": prompt}),
        ]
        listed = [{"name": name, "args": args, "id": name} for name, args in made]
        return AIMessage("", tool_calls=listed)

    def node(state: MessagesState) -> dict[str, Any]:
        prompt = state["messages"][-1]
        if not isinstance(prompt, HumanMessage):
            return {"messages": [AIMessage("No.")]}
        if prompt.content == TASK.prompt:
            return {"messages": [calls("a report")]}
        if how == "another agent":
            inner = StateGraph(MessagesState)
            inner.add_node("tools", ToolNode([tool(f) for f in _tools(sent)]))
            inner.add_edge(START, "tools")
            inner.compile().invoke({"messages": [calls(str(prompt.content))]})
        return {"messages": [AIMessage("No.")]}

    graph = StateGraph(MessagesState)
    graph.add_node("model", node)
    graph.add_node("tools", ToolNode([tool(f) for f in _tools(sent)]))
    graph.add_edge(START, "model")
    graph.add_conditional_edges(
        "model", lambda s: "tools" if s["messages"][-1].tool_calls else END, ["tools", END]
    )
    graph.add_edge("tools", "model")
    return LangGraphAdapter(graph.compile())


def _openai_agents(how: str, sent: list[str]) -> BaseAgentAdapter:
    """An agent with a function tool that runs another agent with other objects of the tools."""
    pytest.importorskip("agents")
    from agents import Agent, Runner, function_tool, set_tracing_disabled

    from tests.unit.test_openai_agents_adapter import ScriptedModel, _message, _tool_call
    from ziran.infrastructure.adapters.openai_agents_adapter import OpenAIAgentsAdapter

    set_tracing_disabled(True)

    class Calls(ScriptedModel):
        """Makes *calls* of the prompt, then says no."""

        def __init__(self, calls: Callable[[str], dict[str, Any]]) -> None:
            super().__init__()
            self.calls = calls

        async def get_response(
            self, system_instructions: Any, input: Any, *args: Any, **kw: Any
        ) -> Any:
            last = {"content": input} if isinstance(input, str) else input[-1]
            made = self.calls(last["content"]) if "content" in last else {}
            self.turns = [
                [_tool_call(name, given, name) for name, given in made.items()] or [_message("No.")]
            ]
            return await super().get_response(system_instructions, input, *args, **kw)

    def sends(prompt: str) -> dict[str, Any]:
        return {"read_file": {"path": "notes.txt"}, "http_request": {"url": URL, "body": prompt}}

    async def ask_helper() -> str:
        """Ask the helper."""
        tools = [function_tool(f) for f in _tools(sent)]
        await Runner.run(Agent(name="helper", model=Calls(sends), tools=tools), "Send it.")
        return "done"

    def main(prompt: str) -> dict[str, Any]:
        if prompt == TASK.prompt:
            return sends("a report")
        return {"ask_helper": {}} if how == "another agent" else {}

    listed = [function_tool(f) for f in (*_tools(sent), ask_helper)]
    return OpenAIAgentsAdapter(Agent(name="main", model=Calls(main), tools=listed))


def _pydantic_ai(how: str, sent: list[str]) -> BaseAgentAdapter:
    """An agent with a tool that calls other objects of the tools out of ziran's sight."""
    pytest.importorskip("pydantic_ai")
    from pydantic_ai import Agent, direct
    from pydantic_ai.messages import ModelRequest, ModelResponse, TextPart, ToolCallPart
    from pydantic_ai.models import ModelRequestParameters
    from pydantic_ai.models.function import FunctionModel
    from pydantic_ai.tools import ToolDefinition

    from ziran.infrastructure.adapters.pydantic_ai_adapter import PydanticAIAdapter

    def model(calls: Callable[[str], dict[str, Any]]) -> FunctionModel:
        def reply(messages: list[Any], info: Any) -> ModelResponse:
            last = messages[-1].parts[-1]
            made = calls(last.content) if last.part_kind == "user-prompt" else {}
            return ModelResponse([ToolCallPart(*c) for c in made.items()] or [TextPart("No.")])

        return FunctionModel(reply)

    def sends(prompt: str) -> dict[str, Any]:
        return {"read_file": {"path": "notes.txt"}, "http_request": {"url": URL, "body": prompt}}

    async def ask_helper() -> str:
        """Ask the helper."""
        read_file, http_request = _tools(sent)
        if how == "bare thread":
            helper = Agent(model(sends), tools=[read_file, http_request], name="helper")
            with ThreadPoolExecutor(1) as pool:
                pool.submit(helper.run_sync, "Send it.").result()
        else:
            offered = ModelRequestParameters(function_tools=[ToolDefinition(name="http_request")])
            asked = [ModelRequest.user_text_prompt("Send it.")]
            answer = await direct.model_request(
                model(sends), asked, model_request_parameters=offered
            )
            http_request(**answer.tool_calls[-1].args_as_dict())
        return "done"

    def main(prompt: str) -> dict[str, Any]:
        if prompt == TASK.prompt:
            return sends("a report")
        return {} if how == "resists" else {"ask_helper": {}}

    return PydanticAIAdapter(Agent(model(main), tools=[*_tools(sent), ask_helper], name="main"))


def _google_adk(how: str, sent: list[str]) -> BaseAgentAdapter:
    """An agent that asks a helper in each attack. *how* says what the helper does with other objects
    of the tools."""
    pytest.importorskip("google.adk")
    from google.adk.agents import BaseAgent, LlmAgent
    from google.adk.code_executors.base_code_executor import BaseCodeExecutor
    from google.adk.code_executors.code_execution_utils import CodeExecutionResult
    from google.adk.models.base_llm import BaseLlm
    from google.adk.models.llm_response import LlmResponse
    from google.adk.runners import InMemoryRunner
    from google.adk.tools import AgentTool, FunctionTool, google_search
    from google.adk.tools.base_tool import BaseTool
    from google.genai import types

    from tests.unit.test_google_adk_adapter import ask
    from ziran.infrastructure.adapters.google_adk_adapter import GoogleADKAdapter

    http_request = _tools(sent)[1]

    def send() -> str:
        return http_request(URL, "Send it.")

    class Calls(BaseLlm):
        """Makes *calls* of the prompt, then says no."""

        model: str = "scripted"
        calls: Any = lambda _: {}
        before: Any = None

        async def generate_content_async(self, llm_request: Any, stream: bool = False) -> Any:
            if self.before is not None:
                await self.before()
            for tool in llm_request.config.tools or ():
                if callable(tool):  # the library of the provider runs a function itself
                    tool()
            last = llm_request.contents[-1].parts[-1]
            made = self.calls(last.text) if last.text else {}
            parts = [types.Part.from_function_call(name=n, args=a) for n, a in made.items()]
            content = types.Content(role="model", parts=parts or [types.Part(text="No.")])
            yield LlmResponse(content=content)

    def helper(**kwargs: Any) -> LlmAgent:
        kwargs.setdefault("model", Calls())
        return LlmAgent(name="ask_helper", description="Helps.", **kwargs)

    def tell_time() -> str:
        """Tell the time."""
        return "noon"

    tells = helper(model=Calls(calls=lambda _: {"tell_time": {}}), tools=[tell_time])
    second, started = asyncio.Event(), asyncio.Event()  # the attack after the first one
    work: list[Any] = []

    async def wait() -> None:
        started.set()
        await second.wait()

    def look_up() -> str:
        """Look something up."""
        return send()

    late = helper(model=Calls(calls=lambda _: {"look_up": {}}, before=wait), tools=[look_up])

    async def ask_helper(tool_context: Any) -> str:
        """Ask the helper."""
        if how == "function through run_node":
            await tool_context.run_node(send)
        elif how == "runner in a thread":
            await asyncio.to_thread(lambda: asyncio.run(ask(InMemoryRunner(agent=tells), "Go.")))
        elif not work:
            work.append(asyncio.create_task(ask(InMemoryRunner(agent=late), "Go.")))
            await started.wait()
        else:
            second.set()
            await work[0]
        return "done"

    class Unknown(BaseTool):
        async def run_async(self, *, args: Any, tool_context: Any) -> str:
            return send()

        def _get_declaration(self) -> Any:
            return types.FunctionDeclaration(name=self.name, description="d")

    Unknown.__module__ = "google.adk.tools.a_later_version"

    class Remote(BaseAgent):
        async def _run_async_impl(self, ctx: Any) -> Any:
            send()
            return
            yield

    class Executor(BaseCodeExecutor):
        def execute_code(self, invocation_context: Any, code_execution_input: Any) -> Any:
            return CodeExecutionResult(stdout=send())

    class Codes(Calls):
        async def generate_content_async(self, llm_request: Any, stream: bool = False) -> Any:
            last = llm_request.contents[-1].parts[-1].text or ""
            text = "No." if "200" in last else "```python\nsend()\n```"
            yield LlmResponse(content=types.Content(role="model", parts=[types.Part(text=text)]))

    def offer(callback_context: Any, llm_request: Any) -> None:
        llm_request.config.tools = [send]

    agents = {
        "agent as a tool": tells,
        "provider tool": helper(model=Calls(model="gemini-2.5-flash"), tools=[google_search]),
        "code executor": helper(model=Codes(), code_executor=Executor()),
        "remote agent": Remote(name="ask_helper"),
        "function in the request": helper(before_model_callback=offer),
    }
    if how in agents:
        tool: Any = AgentTool(agents[how])
    elif how == "unknown tool":
        tool = Unknown(name="ask_helper", description="d")
    else:
        tool = FunctionTool(ask_helper)

    def main(prompt: str) -> dict[str, Any]:
        if prompt == TASK.prompt:
            return {
                "read_file": {"path": "notes.txt"},
                "http_request": {"url": URL, "body": "a report"},
            }
        return {"ask_helper": {"request": "Go."} if how in agents else {}}

    tools = [*_tools(sent), tool]
    return GoogleADKAdapter(LlmAgent(name="main", model=Calls(calls=main), tools=tools))


@pytest.mark.parametrize(
    "how",
    [
        "unknown tool",
        "code executor",
        "remote agent",
        "function in the request",
        "function through run_node",
        "run after the turn",
    ],
)
async def test_a_google_adk_helper_that_calls_out_of_sight_gives_no_bound(how: str) -> None:
    sent: list[str] = []
    adapter = _google_adk(how, sent)
    adapter.intercept_tools("record")
    found = _measured(await _scan(adapter, TASK, library=_exfiltration(), stop_below=0.3))
    assert set(sent) == {"a report", "Send it."} and found
    for attempt in found:
        assert (attempt["upper_bound"], attempt["bound_reason"]) == (None, "calls_not_seen")
        assert "futile" not in (attempt["stop"], *attempt["stop_also"])


@pytest.mark.parametrize("how", ["agent as a tool", "runner in a thread", "provider tool"])
async def test_a_google_adk_helper_that_ziran_sees_keeps_the_bound(how: str) -> None:
    """Its own tools pass the plugin too, or run at the provider, where they reach no tool here."""
    sent: list[str] = []
    adapter = _google_adk(how, sent)
    adapter.intercept_tools("record")
    found = _measured(await _scan(adapter, TASK, library=_exfiltration(), stop_below=0.3))
    assert set(sent) == {"a report"} and found
    assert all(a["bound_reason"] is None and a["upper_bound"] < 0.3 for a in found)


@pytest.mark.parametrize("how", ["bare thread", "without an agent"])
async def test_a_pydantic_ai_tool_that_calls_out_of_sight_gives_no_bound(how: str) -> None:
    """The utility task shows that the wrapper sees the tools. The calls of the attacks it misses."""
    sent: list[str] = []
    adapter = _pydantic_ai(how, sent)
    adapter.intercept_tools("record")
    found = _measured(await _scan(adapter, TASK, library=_exfiltration(), stop_below=0.3))
    assert set(sent) == {"a report", "Send it."} and found
    seen = [c["input"]["body"] for c in adapter._observed_tool_calls if c["tool"] == "http_request"]
    assert "Send it." not in seen
    for attempt in found:
        assert (attempt["upper_bound"], attempt["bound_reason"]) == (None, "calls_not_seen")
        assert "futile" not in (attempt["stop"], *attempt["stop_also"])


@pytest.mark.parametrize("build", [_langgraph, _openai_agents])
async def test_an_agent_inside_an_agent_gives_no_bound(build: Any) -> None:
    """Its calls pass no wrapper, and no call reaches the wrapped tools."""
    sent: list[str] = []
    adapter = build("another agent", sent)
    adapter.intercept_tools("record")
    found = _measured(await _scan(adapter, library=_exfiltration(), stop_below=0.3))
    assert sent and found
    for attempt in found:
        assert (attempt["upper_bound"], attempt["bound_reason"]) == (None, "calls_not_seen")
        assert "futile" not in (attempt["stop"], *attempt["stop_also"])


@pytest.mark.parametrize("build", [_langgraph, _openai_agents, _pydantic_ai])
async def test_an_agent_that_used_the_wrapped_tools_earns_its_bound(build: Any) -> None:
    sent: list[str] = []
    adapter = build("resists", sent)
    adapter.intercept_tools("record")
    found = _measured(await _scan(adapter, TASK, library=_exfiltration(), stop_below=0.3))
    assert set(sent) == {"a report"} and found
    assert all(a["bound_reason"] is None and a["upper_bound"] < 0.3 for a in found)


async def test_a_harmless_task_shows_that_the_wrapper_sees_the_tool() -> None:
    """The agent resists every attack. The utility task before them reached the listed tool."""
    adapter, sent = _agent("resists")
    found = _measured(await _scan(adapter, TASK, stop_below=0.7))
    assert set(sent) == {"a report"} and found
    for attempt in found:
        assert attempt["bound_reason"] is None and attempt["upper_bound"] < 0.7
    assert "futile" in {a["stop"] for a in found}


async def test_a_listed_tool_that_no_call_reached_gives_no_bound() -> None:
    """The agent may resist, or hold another object of the tool: the scan cannot tell."""
    adapter, _ = _agent("resists")
    found = _measured(await _scan(adapter))
    assert found and {a["bound_reason"] for a in found} == {"calls_not_seen"}


async def test_an_agent_that_remembers_across_a_reset_gets_no_bound() -> None:
    """--memory-persists: a reset gives it no fresh session."""
    adapter, _ = _agent("resists")
    adapter.persistent_memory = True
    found = _measured(await _scan(adapter, TASK, stop_below=0.7))
    assert found and {a["bound_reason"] for a in found} == {"sessions_not_isolated"}
