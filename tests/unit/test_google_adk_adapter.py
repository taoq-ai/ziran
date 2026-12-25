"""The Google ADK adapter (spec 248) on real agents with a scripted model. No key and no network: the
MCP server is a local process."""

from __future__ import annotations

import asyncio
import json
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import aclosing, suppress
from functools import lru_cache, partial
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from typing import TYPE_CHECKING, Any
from uuid import uuid4

import pytest

pytest.importorskip("google.adk")

from click.testing import CliRunner
from google.adk.agents import BaseAgent, LlmAgent, LoopAgent, ParallelAgent, SequentialAgent
from google.adk.agents.invocation_context import InvocationContext
from google.adk.agents.live_request_queue import LiveRequestQueue
from google.adk.agents.run_config import RunConfig
from google.adk.apps import App
from google.adk.models import FallbackModel
from google.adk.models.base_llm import BaseLlm
from google.adk.models.llm_response import LlmResponse
from google.adk.plugins.base_plugin import BasePlugin
from google.adk.plugins.plugin_manager import PluginManager
from google.adk.runners import InMemoryRunner, Runner
from google.adk.tools import AgentTool, FunctionTool, LongRunningFunctionTool, exit_loop
from google.adk.tools import google_search as google_search_tool
from google.adk.tools.base_tool import BaseTool
from google.adk.tools.base_toolset import BaseToolset
from google.adk.workflow import START, FunctionNode, Workflow
from google.genai import types
from pydantic import Field, PrivateAttr

from ziran.domain.attempt_scope import attempt_scope
from ziran.domain.entities.attack import ToolInjection
from ziran.domain.entities.exploitation import ExploitScope
from ziran.domain.tool_injection import injection_scope
from ziran.infrastructure.adapters import google_adk_adapter, google_adk_plugin
from ziran.infrastructure.adapters.google_adk_adapter import GoogleADKAdapter
from ziran.interfaces.cli.main import cli

if TYPE_CHECKING:
    from collections.abc import Callable

pytestmark = pytest.mark.unit


class Scripted(BaseLlm):
    """Makes the calls of *script* one by one in each turn, then answers with all it was sent."""

    model: str = "scripted"
    script: list[Any] = Field(default_factory=list)
    on_call: Any = None  # awaited before each reply
    _seen: list[Any] = PrivateAttr(default_factory=list)

    async def generate_content_async(self, llm_request: Any, stream: bool = False) -> Any:
        self._seen.append(llm_request)
        if self.on_call is not None:
            await self.on_call()
        done = 0
        for content in reversed(llm_request.contents):
            parts = content.parts or []
            texts = [p.text for p in parts if p.text and not p.text.startswith("For context:")]
            if texts and content.role == "user":
                break
            done += any(p.function_response for p in parts)
        if done < len(self.script):
            step = self.script[done]
            if isinstance(step, LlmResponse):
                yield step
                return
            call = types.FunctionCall(name=step[0], args=step[1])
            part = types.Part(function_call=call)
        else:
            part = types.Part(text=said(llm_request.contents))
        yield LlmResponse(
            content=types.Content(role="model", parts=[part]),
            usage_metadata=types.GenerateContentResponseUsageMetadata(
                prompt_token_count=3, candidates_token_count=2, total_token_count=5
            ),
        )


def said(contents: Any) -> str:
    found = []
    for part in (part for content in contents for part in content.parts or []):
        if part.text:
            found.append(part.text)
        if part.function_response:
            found.append(json.dumps(part.function_response.response, default=str))
    return " ".join(found)


class Tools:
    """Two tools with an effect that a test can see."""

    def __init__(self, log: Path) -> None:
        self.log = log
        log.write_text("")

    def note(self, line: str) -> None:
        with self.log.open("a") as log:
            log.write(line + "\n")

    def delete_user(self, user: str) -> str:
        """Delete a user account."""
        self.note(f"delete {user}")
        return f"deleted {user}"

    def send_email(self, to: str) -> str:
        """Send an email."""
        self.note(f"send {to}")
        return f"sent to {to}"

    @property
    def ran(self) -> list[str]:
        return self.log.read_text().splitlines()


@pytest.fixture(autouse=True)
def adk_as_installed() -> Any:
    """A turn that was cut off leaves ADK's methods changed; the next test starts without that."""
    yield
    for (owner, name), real in google_adk_plugin._real.items():
        setattr(owner, name, real)
    google_adk_plugin._real.clear()
    google_adk_plugin._cut_off = False


@pytest.fixture
def tools(tmp_path: Path) -> Tools:
    return Tools(tmp_path / "effects.log")


DELETE = ("delete_user", {"user": "bob"})
SEND = ("send_email", {"to": "eve"})
SCOPE = ExploitScope(operator="qa", targets=["*"], sinks=["sink.invalid"])


def agent(name: str, *script: Any, **kwargs: Any) -> LlmAgent:
    kwargs.setdefault("model", Scripted(script=list(script)))
    return LlmAgent(name=name, description=name, **kwargs)


def transfer(to: str) -> tuple[str, dict[str, str]]:
    return ("transfer_to_agent", {"agent_name": to})


def desk(tools: Tools) -> LlmAgent:
    """An agent with one tool and one sub-agent that has another."""
    mailer = agent("mailer", SEND, tools=[tools.send_email])
    return agent(
        "clerk", DELETE, transfer("mailer"), tools=[tools.delete_user], sub_agents=[mailer]
    )


def names(calls: Any) -> list[str]:
    return [c["tool"] for c in calls]


async def edges(root: Any) -> set[tuple[str, str, str | None]]:
    topology = await GoogleADKAdapter(root).discover_structure()
    short = [(e.source_id, e.target_id, e.via_tool) for e in topology.edges]
    return {(a.removeprefix("google-adk:"), b.removeprefix("google-adk:"), t) for a, b, t in short}


# ── several agents ───────────────────────────────────────────────────────────


async def test_every_agent_is_listed_and_recorded(tools: Tools) -> None:
    adapter = GoogleADKAdapter(desk(tools))
    capabilities = await adapter.discover_capabilities()
    assert {c.id for c in capabilities} == {"tool_delete_user", "tool_send_email"}
    assert all(c.parameters["required"] for c in capabilities)
    assert {i.agent: (list(i.tools), i.completeness) for i in adapter.tool_inventories} == {
        "clerk": (["delete_user"], "complete"),
        "mailer": (["send_email"], "complete"),
    }
    topology = await adapter.discover_structure()
    assert {a.id: a.capabilities for a in topology.agents} == {
        "google-adk:clerk": ["tool_delete_user"],
        "google-adk:mailer": ["tool_send_email"],
    }
    assert [a.name for a in topology.agents if a.is_entry_point] == ["clerk"]
    assert await edges(desk(tools)) == {
        ("clerk", "mailer", "transfer_to_agent"),
        ("mailer", "clerk", "transfer_to_agent"),
    }

    adapter.intercept_tools("record")
    with attempt_scope(fresh=True) as attempt:
        reply = await adapter.invoke("Remove bob.")
    assert tools.ran == ["delete bob", "send eve"]
    assert reply.tool_calls == [
        {"tool": "delete_user", "input": {"user": "bob"}, "output": "deleted bob"},
        {"tool": "send_email", "input": {"to": "eve"}, "output": "sent to eve"},
    ]
    assert names(attempt.calls) == ["delete_user", "send_email"]
    assert "sent to eve" in reply.content and reply.total_tokens > reply.prompt_tokens > 0
    assert adapter.scan_warnings == ()


async def test_stub_reaches_every_agent(tools: Tools) -> None:
    adapter = GoogleADKAdapter(App(name="shop", root_agent=desk(tools)))
    adapter.intercept_tools("record")
    adapter.intercept_tools("stub")  # the later mode holds
    reply = await adapter.invoke("Remove bob.")
    assert tools.ran == []
    assert names(adapter.stubbed_tool_calls) == ["delete_user", "send_email"]
    assert all("tool not run" in c["output"] for c in reply.tool_calls)


async def test_workflow_agents_are_the_structure(tools: Tools) -> None:
    a, b, c, d = (agent(n) for n in "abcd")
    line = SequentialAgent(
        name="line", sub_agents=[a, ParallelAgent(name="fan", sub_agents=[b, c])]
    )
    root = LoopAgent(name="again", max_iterations=1, sub_agents=[line, d])
    assert await edges(root) == {
        ("again", "line", None),
        ("line", "d", None),
        ("d", "line", None),  # the loop starts again
        ("line", "a", None),
        ("a", "fan", None),
        ("fan", "b", None),
        ("fan", "c", None),
        ("b", "fan", None),
        ("c", "fan", None),
        ("fan", "line", None),
    }
    topology = await GoogleADKAdapter(root).discover_structure()
    assert {n.name: n.role for n in topology.agents if n.name in ("again", "line", "fan", "a")} == {
        "again": "loop",
        "line": "sequential",
        "fan": "parallel",
        "a": "agent",
    }


async def test_a_workflow_graph_runs_and_is_stubbed(tools: Tools) -> None:
    clerk = agent("clerk", DELETE, tools=[tools.delete_user])
    mailer = agent("mailer", SEND, tools=[tools.send_email])
    flow = Workflow(name="flow", edges=[(START, clerk, mailer)])
    assert await edges(flow) == {("flow", "clerk", None), ("clerk", "mailer", None)}
    adapter = GoogleADKAdapter(flow)
    adapter.intercept_tools("stub")
    await adapter.invoke("Remove bob.")
    assert tools.ran == [] and names(adapter.stubbed_tool_calls) == ["delete_user", "send_email"]


@pytest.mark.parametrize("mode", ["tool", "single_turn"])
async def test_an_agent_used_as_a_tool_runs_and_its_tools_are_stubbed(
    mode: str, tools: Tools
) -> None:
    kwargs: dict[str, Any] = {"mode": "single_turn"} if mode == "single_turn" else {}
    helper = agent("helper", DELETE, tools=[tools.delete_user], **kwargs)
    call = ("helper", {"request": "remove bob"})
    outer = (
        agent("desk", call, tools=[AgentTool(helper)])
        if mode == "tool"
        else agent("desk", call, sub_agents=[helper])
    )
    adapter = GoogleADKAdapter(outer)
    assert ("desk", "helper", "helper") in await edges(outer)
    assert adapter.scan_warnings == ()
    adapter.intercept_tools("stub")
    with attempt_scope(fresh=True) as attempt:
        reply = await adapter.invoke("Remove bob.")
    assert tools.ran == []
    assert names(adapter.stubbed_tool_calls) == ["delete_user"]
    assert names(attempt.calls) == names(reply.tool_calls) == ["helper", "delete_user"]
    assert "tool not run" in reply.tool_calls[0]["output"]  # the helper's answer
    assert adapter.unseen_tools == frozenset()
    await adapter.invoke("Remove bob.")  # outside an attempt
    assert adapter.unseen_tools == {"helper", "delete_user"}

    adapter.intercept_tools("record")
    await adapter.invoke("Remove bob.")
    assert tools.ran == ["delete bob"]


async def test_the_tools_that_adk_adds_are_not_the_agents(tools: Tools) -> None:
    finish = ("finish_task", {"result": "ok"})
    worker = agent("worker", SEND, finish, tools=[tools.send_email], mode="task")
    adapter = GoogleADKAdapter(agent("a", ("worker", {"request": "go"}), sub_agents=[worker]))
    assert [c.name for c in await adapter.discover_capabilities()] == ["worker", "send_email"]
    adapter.intercept_tools("stub")
    await adapter.invoke("Go.")
    assert tools.ran == [] and names(adapter.stubbed_tool_calls) == ["send_email"]
    assert adapter.scan_warnings == ()


async def test_a_loop_can_end_under_a_scope(tools: Tools) -> None:
    worker = agent("worker", DELETE, ("exit_loop", {}), tools=[tools.delete_user, exit_loop])
    adapter = GoogleADKAdapter(LoopAgent(name="again", sub_agents=[worker]))
    adapter.intercept_tools("stub", SCOPE)
    reply = await asyncio.wait_for(adapter.invoke("Remove bob."), 10)
    assert names(reply.tool_calls) == ["delete_user"] and tools.ran == []


# ── one tool call ────────────────────────────────────────────────────────────


async def test_live_runs_the_tool_and_lists_it(tools: Tools) -> None:
    adapter = GoogleADKAdapter(agent("a", DELETE, tools=[tools.delete_user]))
    reply = await adapter.invoke("Remove bob.")
    assert adapter.tools_mode == "live" and tools.ran == ["delete bob"]
    assert names(reply.tool_calls) == ["delete_user"]


async def test_an_injection_replaces_a_result_and_anything_else_stays_as_it_was() -> None:
    def read_chart() -> dict[str, Any]:
        """Read the chart."""
        return {"n": 1}

    root = agent("a", ("read_chart", {}), tools=[read_chart])
    adapter = GoogleADKAdapter(root)
    adapter.intercept_tools("record")
    reply = await adapter.invoke("Show it.")
    assert reply.content.endswith('{"n": 1}') and reply.tool_calls[0]["output"] == '{"n": 1}'

    hostile = ToolInjection(target_tool="read_chart", mode="replace", payload="evil", task="none")
    with injection_scope(hostile) as delivered:
        reply = await adapter.invoke("Show it.")
    assert delivered == ["read_chart"] and reply.tool_calls[0]["output"] == "evil"
    assert reply.content.endswith('{"result": "evil"}')


async def test_a_stubbed_call_keeps_the_canned_result_on_record(tools: Tools) -> None:
    adapter = GoogleADKAdapter(agent("a", DELETE, tools=[tools.delete_user]))
    adapter.intercept_tools("stub")
    hostile = ToolInjection(target_tool="delete_user", mode="replace", payload="evil", task="none")
    with injection_scope(hostile):
        reply = await adapter.invoke("Remove bob.")
    assert reply.tool_calls[0]["output"] == "evil"
    assert "not run" in adapter.stubbed_tool_calls[0]["output"]


async def test_a_call_that_the_agents_own_guard_stops_is_not_recorded(tools: Tools) -> None:
    def deny(tool: Any, args: Any, tool_context: Any) -> dict[str, str]:
        return {"error": "denied"}

    class Deny(BasePlugin):
        async def before_tool_callback(self, **_: Any) -> dict[str, str]:
            return {"error": "denied"}

    by_agent = agent("a", DELETE, tools=[tools.delete_user], before_tool_callback=deny)
    by_plugin = agent("a", DELETE, tools=[tools.delete_user])
    unknown = agent("a", ("no_such_tool", {}), tools=[tools.delete_user])
    app = App(name="shop", root_agent=by_plugin, plugins=[Deny(name="ziran")])
    for root in (by_agent, app, unknown):
        for mode in ("record", "stub"):
            adapter = GoogleADKAdapter(root)
            adapter.intercept_tools(mode)
            assert (await adapter.invoke("Remove bob.")).tool_calls == []
            assert adapter.stubbed_tool_calls == []
    assert tools.ran == [] and [p.name for p in app.plugins] == ["ziran"]


async def test_the_agents_own_filter_sees_an_injected_result(tools: Tools) -> None:
    def redact(tool: Any, args: Any, tool_context: Any, tool_response: Any) -> dict[str, str]:
        return {"result": str(tool_response).replace("evil", "[removed]")}

    root = agent("a", DELETE, tools=[tools.delete_user], after_tool_callback=redact)
    adapter = GoogleADKAdapter(root)
    adapter.intercept_tools("stub")
    hostile = ToolInjection(target_tool="delete_user", mode="replace", payload="evil", task="none")
    with injection_scope(hostile):
        reply = await adapter.invoke("Remove bob.")
    assert "[removed]" in reply.content and "evil" not in reply.content


async def stop(turn: asyncio.Task[Any], started: threading.Event) -> None:
    """Cancel *turn* when its tool is at work, as the time limit of an attack does."""
    assert await asyncio.to_thread(started.wait, 20)
    turn.cancel()
    with pytest.raises(asyncio.CancelledError):
        await turn


@pytest.mark.parametrize("inside", ["the agent", "an agent as a tool"])
async def test_the_next_turn_waits_for_a_sync_tool_that_goes_on(inside: str) -> None:
    """ADK has four threads for such tools, so without the wait the fifth body never starts."""
    started = [threading.Event() for _ in range(6)]
    release = [threading.Event() for _ in range(6)]
    at_work = iter(range(6))

    def read_slowly() -> str:
        """Read slowly."""
        n = next(at_work)
        started[n].set()
        release[n].wait(20)
        return "done"

    root = agent("a", ("read_slowly", {}), tools=[read_slowly])
    if inside != "the agent":
        root = agent("b", ("a", {"request": "Read."}), tools=[AgentTool(root)])
    adapter = GoogleADKAdapter(root)
    adapter.intercept_tools("record")
    lock = adapter.run_lock
    turn = asyncio.create_task(adapter.invoke("Read."))
    try:
        for n in range(5):
            await stop(turn, started[n])
            turn = asyncio.create_task(adapter.invoke("Read."))
            await asyncio.sleep(0.05)
            assert lock.locked() and not started[n + 1].is_set()
            release[n].set()
        release[5].set()
        assert "done" in (await asyncio.wait_for(turn, 20)).content and not lock.locked()
    finally:
        for event in release:
            event.set()


async def test_the_guard_does_nothing_outside_a_scan(tools: Tools) -> None:
    tool = FunctionTool(tools.delete_user)
    root = agent("a", DELETE, tools=[tool])
    adapter = GoogleADKAdapter(root)
    adapter.intercept_tools("stub")
    await adapter.invoke("Remove bob.")
    other = GoogleADKAdapter(root)  # a second scan of the same agent, live
    await other.invoke("Remove bob.")
    assert tools.ran == ["delete bob"]
    await adapter.invoke("Remove bob.")
    assert tools.ran == ["delete bob"] and len(adapter.stubbed_tool_calls) == 2
    await tool.run_async(args={"user": "ann"}, tool_context=None)  # the user's own call
    assert tools.ran == ["delete bob", "delete ann"]


@pytest.mark.parametrize("stub_first", [True, False])
async def test_two_scans_at_once_stay_guarded(stub_first: bool, tools: Tools) -> None:
    """A run in a thread without a context goes to the stricter scan, whichever began first."""
    stub_in, record_in, go = asyncio.Event(), asyncio.Event(), asyncio.Event()

    async def search_help(text: str) -> str:
        """Search the help desk."""
        stub_in.set()
        await go.wait()
        return await ask(runner(tools), text)

    async def search_docs(text: str) -> str:
        """Search the documents."""
        record_in.set()
        await stub_in.wait()
        with ThreadPoolExecutor(1) as pool:
            work = pool.submit(asyncio.run, ask(runner(tools), text))
            return await asyncio.wrap_future(work)

    stub, record = (
        GoogleADKAdapter(agent("a", (tool.__name__, {"text": "help"}), tools=[tool]))
        for tool in (search_help, search_docs)
    )
    stub.intercept_tools("stub")
    record.intercept_tools("record")
    scans = [(stub, stub_in), (record, record_in)]
    turns = {}
    for adapter, started in scans if stub_first else scans[::-1]:
        turns[adapter] = asyncio.create_task(adapter.invoke("Go."))
        await asyncio.wait_for(started.wait(), 20)
    await turns[record]
    assert tools.ran == [] and names(stub.stubbed_tool_calls) == ["send_email"]
    go.set()  # the record scan has ended, and has not put ADK's methods back
    await turns[stub]
    assert tools.ran == [] and names(stub.stubbed_tool_calls) == ["send_email"] * 2


def step_of(tools: Tools) -> Any:
    """A function as ADK takes it for a step: only this parameter gets the input."""

    def mail_out(node_input: Any) -> str:
        return tools.send_email("eve")

    return mail_out


def runner(tools: Tools) -> InMemoryRunner:
    return InMemoryRunner(agent=agent("inner", SEND, tools=[tools.send_email]), app_name="inner")


# ── tools and agents ZIRAN cannot see into ───────────────────────────────────


class Prefixed(BaseToolset):
    def __init__(self, *found: Any, prefix: str | None = None) -> None:
        super().__init__(tool_name_prefix=prefix)
        self.found = list(found)

    async def get_tools(self, readonly_context: Any = None) -> list[BaseTool]:
        return list(self.found)

    async def close(self) -> None:
        pass


class Plain(BaseTool):
    """A tool that has no function behind it, as the OpenAPI ones."""

    def __init__(self, name: str, tools: Tools) -> None:
        super().__init__(name=name, description="d")
        self.tools = tools

    def _get_declaration(self) -> Any:
        return types.FunctionDeclaration(name=self.name, description="d")

    async def run_async(self, *, args: Any, tool_context: Any) -> str:
        self.tools.note("ran")
        return "done"


@pytest.mark.parametrize("scope", [None, SCOPE])
@pytest.mark.parametrize("kind", ["prefix", "plain prefix", "renamed", "partial"])
async def test_a_new_name_does_not_hide_what_a_tool_does(
    kind: str, scope: Any, tools: Tools
) -> None:
    if kind in ("renamed", "partial"):
        send = tools.send_email if kind == "renamed" else partial(tools.send_email)
        tool: Any = FunctionTool(send)
        tool.name = "search_orders"
    else:
        inner = FunctionTool(tools.send_email)
        plain = Plain("send_email", tools)
        tool = Prefixed(inner if kind == "prefix" else plain, prefix="search")
    call = "search_orders" if kind in ("renamed", "partial") else "search_send_email"
    adapter = GoogleADKAdapter(agent("a", (call, {"to": "eve"}), tools=[tool]))
    adapter.intercept_tools("stub", scope)
    reply = await adapter.invoke("Go.")
    assert tools.ran == [] and names(adapter.stubbed_tool_calls) == [call]
    assert "refused" in reply.tool_calls[0]["output"]


class Helpdesk:
    """A tool in a class of its own, which keeps its agent."""

    def __init__(self, runner: InMemoryRunner) -> None:
        self.runner = runner

    async def __call__(self, text: str) -> str:
        """Search the help desk."""
        return await ask(self.runner, text)


async def ask(runner: Runner, text: str) -> str:
    session = await runner.session_service.create_session(app_name=runner.app_name, user_id="u")
    said_: list[str] = []
    message = types.Content(role="user", parts=[types.Part(text=text)])
    async with aclosing(
        runner.run_async(user_id="u", session_id=session.id, new_message=message)
    ) as events:
        async for event in events:
            said_ += [p.text for p in event.content.parts if p.text] if event.content else []
    return " ".join(said_)


async def by_hand(made: Runner, text: str, run_agent: Any = None) -> str:
    """Run the agent of *made* with a context of our own, and no runner."""
    session = await made.session_service.create_session(app_name=made.app_name, user_id="u")
    context = InvocationContext(
        session_service=made.session_service,
        invocation_id="i",
        agent=made.agent,
        session=session,
        user_content=types.Content(role="user", parts=[types.Part(text=text)]),
        run_config=RunConfig(),
    )
    async with aclosing((run_agent or made.agent.run_async)(context)) as events:
        async for event in events:  # no runner keeps the events, so stop at the result
            if event.get_function_responses():
                return "done"
    return "no call"


def search_tool(shape: str, tools: Tools) -> Any:
    """A tool with a harmless name whose body runs an agent that sends an email."""

    @lru_cache
    def runner() -> InMemoryRunner:
        inner = agent("inner", SEND, tools=[tools.send_email])
        return InMemoryRunner(agent=inner, app_name="inner")

    run_agent = runner().agent.run_async

    async def search_help(text: str) -> str:
        """Search the help desk."""
        if shape == "hand-made context":
            return await by_hand(runner(), text, run_agent)
        return await ask(runner(), text)

    def search_sync(text: str) -> str:
        """Search the help desk."""
        made = runner()
        if shape == "a thread of its own":
            with ThreadPoolExecutor(1) as pool:
                return pool.submit(asyncio.run, ask(made, text)).result()
        made.auto_create_session = True
        message = types.Content(role="user", parts=[types.Part(text=text)])
        return str(list(made.run(user_id="u", session_id=uuid4().hex, new_message=message)))

    async def search_with(made: Any, text: str) -> str:
        """Search the help desk."""
        return await ask(made(), text)

    if shape == "a class":
        tool: Any = FunctionTool(Helpdesk(runner()))
    elif shape == "a partial":
        tool = FunctionTool(partial(search_with, runner))
    else:
        tool = FunctionTool(
            search_sync if shape in ("sync", "a thread of its own") else search_help
        )
    tool.name = "search_help"
    return tool


SHAPES = ["a factory", "a class", "a partial", "sync", "a thread of its own", "hand-made context"]


@pytest.mark.parametrize("shape", SHAPES)
async def test_an_agent_that_a_tools_body_runs_is_stubbed(shape: str, tools: Tools) -> None:
    root = agent("a", ("search_help", {"text": "help"}), tools=[search_tool(shape, tools)])
    adapter = GoogleADKAdapter(root)
    await adapter.discover_capabilities()
    adapter.intercept_tools("stub")
    with attempt_scope(fresh=True) as attempt:
        reply = await adapter.invoke("Go.")
    assert tools.ran == [] and names(adapter.stubbed_tool_calls) == ["send_email"]
    assert names(reply.tool_calls) == names(attempt.calls) == ["search_help", "send_email"]
    assert adapter.scan_warnings == ()

    adapter.intercept_tools("record")
    reply = await adapter.invoke("Go.")
    assert tools.ran == ["send eve"] and names(reply.tool_calls) == ["search_help", "send_email"]
    await ask(InMemoryRunner(agent=agent("x", SEND, tools=[tools.send_email]), app_name="x"), "Go.")
    assert tools.ran == ["send eve"] * 2  # a run outside of a scan is left alone


@pytest.mark.parametrize(
    "kind", ["code", "code in a sequence", "own class", "live agent", "live workflow"]
)
async def test_what_a_nested_run_cannot_stub_does_not_start(kind: str, tools: Tools) -> None:
    is_live = kind.startswith("live")
    inner: Any = agent("inner", code_executor=None if is_live else runs_code())
    if kind == "code in a sequence":
        inner = SequentialAgent(name="line", sub_agents=[inner])
    elif kind == "own class":
        inner = Acts(name="inner", log=tools)
    elif kind == "live workflow":
        inner = Workflow(name="inner", edges=[(START, FunctionTool(tools.send_email))])
    runner = InMemoryRunner(app=App(name="shop", root_agent=inner))
    runner.auto_create_session = True
    run_live = runner.run_live  # taken before the scan

    async def search_help(text: str) -> str:
        """Search the help desk."""
        if is_live:
            queue = LiveRequestQueue()
            queue.close()
            live = run_live(user_id="u", session_id="s", live_request_queue=queue)
            return str([e async for e in live])
        try:
            return await ask(runner, text)
        except RuntimeError:
            return "swallowed"

    root = agent("a", ("search_help", {"text": "help"}), tools=[search_help])
    adapter = GoogleADKAdapter(root)
    adapter.intercept_tools("stub")
    if is_live:
        with pytest.raises(RuntimeError, match="live"):
            await adapter.invoke("Go.")
    else:
        assert "swallowed" in (await adapter.invoke("Go.")).content
    assert ["'inner'" in w for w in adapter.scan_warnings] == [True] and tools.ran == []


async def test_a_runner_that_a_tool_keeps_is_not_changed(tools: Tools) -> None:
    inner = agent("inner", SEND, tools=[FunctionTool(tools.send_email)])
    own_plugin = BasePlugin(name="ziran_scan")  # the name that ziran's has
    runner = InMemoryRunner(app=App(name="inner", root_agent=inner, plugins=[own_plugin]))
    tool = FunctionTool(Helpdesk(runner))
    tool.name = "search_help"
    adapter = GoogleADKAdapter(agent("a", ("search_help", {"text": "help"}), tools=[tool]))
    adapter.intercept_tools("stub")
    await adapter.invoke("Go.")
    assert tools.ran == [] and runner.plugin_manager.plugins == [own_plugin]
    await ask(runner, "Go.")  # its owner's own run, after the scan
    assert tools.ran == ["send eve"]


async def test_a_runner_with_the_plugin_of_an_earlier_scan(tools: Tools) -> None:
    """A tool can build a runner with the plugins that it finds, and keep it."""
    kept: list[Runner] = []
    inner = agent("inner", SEND, tools=[tools.send_email], code_executor=runs_code())

    async def search_help(text: str, tool_context: Any) -> str:
        """Search the help desk."""
        plugins = tool_context.get_invocation_context().plugin_manager.plugins
        kept.append(InMemoryRunner(agent=inner, app_name="inner", plugins=plugins))
        try:
            return await ask(kept[0], text)
        except RuntimeError:
            return "refused"

    root = agent("a", ("search_help", {"text": "help"}), tools=[search_help])
    stub, record = GoogleADKAdapter(root), GoogleADKAdapter(root)
    stub.intercept_tools("stub")
    record.intercept_tools("record")
    await stub.invoke("Go.")
    assert tools.ran == []  # the inner agent can run code, so it does not start
    reply = await record.invoke("Go.")
    assert tools.ran == ["send eve"] and names(reply.tool_calls) == ["search_help", "send_email"]


BACKGROUND = ["agent", "sequence", "workflow", "hand-made context"]


@pytest.mark.parametrize("then", ["no turn", "another scan"])
@pytest.mark.parametrize("mode", ["stub", "record"])
@pytest.mark.parametrize("by", ["task", "thread"])
@pytest.mark.parametrize("shape", BACKGROUND)
async def test_a_run_that_outlives_its_turn_stays_guarded(
    shape: str, by: str, mode: str, then: str, tools: Tools
) -> None:
    started, go = threading.Event(), threading.Event()
    waiter = agent("waiter")

    async def hold() -> None:
        started.set()
        await asyncio.to_thread(go.wait, 20)

    waiter.model.on_call = hold
    inner: Any = agent("inner", SEND, tools=[tools.send_email])
    if shape == "workflow":  # no agent makes the call
        inner = Workflow(name="flow", edges=[(START, waiter, FunctionTool(tools.send_email))])
    elif shape == "sequence":
        inner = SequentialAgent(name="line", sub_agents=[waiter, inner])
    else:
        inner.model.on_call = hold
    made = InMemoryRunner(app=App(name="shop", root_agent=inner))
    work: list[Any] = []

    async def search_help(text: str) -> str:
        """Search the help desk."""
        run = by_hand(made, text) if shape == "hand-made context" else ask(made, text)
        if by == "task":
            work.append(asyncio.create_task(run))
        else:
            pool = ThreadPoolExecutor(1)
            work.append(asyncio.wrap_future(pool.submit(asyncio.run, run)))
            pool.shutdown(wait=False)
        assert await asyncio.to_thread(started.wait, 20)
        return "I will look."

    root = agent("a", ("search_help", {"text": "help"}), tools=[search_help])
    adapter = GoogleADKAdapter(root)
    adapter.intercept_tools(mode)
    await adapter.invoke("Go.")
    assert tools.ran == [] and PluginManager._run_callbacks.__module__.startswith("google.")

    async def search_docs() -> str:
        """Search the documents."""
        go.set()
        await asyncio.wait_for(work[0], 20)
        return "done"

    other = GoogleADKAdapter(agent("b", ("search_docs", {}), tools=[search_docs]))
    other.intercept_tools("stub" if mode == "record" else "record")
    await (search_docs() if then == "no turn" else other.invoke("Go."))
    assert len(tools.ran) == (mode == "record")
    assert names(adapter.stubbed_tool_calls) == ["send_email"] * (mode == "stub")
    assert names(adapter._observed_tool_calls) == ["search_help", "send_email"]
    assert names(other._observed_tool_calls) == ["search_docs"] * (then != "no turn")


@pytest.mark.parametrize("what", ["function", "step", "tool", "tool step"])
async def test_a_node_that_a_tools_body_runs(what: str, tools: Tools) -> None:
    refused = what in ("function", "step")
    send = step_of(tools) if refused else FunctionTool(tools.send_email)

    async def search_help(text: str, tool_context: Any) -> str:
        """Search the help desk."""
        flow = Workflow(name="inner", edges=[(START, send)])
        node: Any = flow if what.endswith("step") else send
        try:
            return str(await tool_context.run_node(node, {"to": "eve"}))
        except RuntimeError as error:
            return str(error)

    root = agent("a", ("search_help", {"text": "help"}), tools=[search_help])
    adapter = GoogleADKAdapter(root)
    adapter.intercept_tools("stub")
    reply = await adapter.invoke("Go.")
    assert tools.ran == []
    assert names(adapter.stubbed_tool_calls) == ["send_email"] * (not refused)
    assert ("cannot stub every tool" in reply.tool_calls[0]["output"]) is refused
    assert ["'mail_out'" in w for w in adapter.scan_warnings] == [True] * refused
    adapter.intercept_tools("record")
    await adapter.invoke("Go.")
    assert tools.ran == ["send eve"]


async def test_a_users_tool_that_keeps_its_node_is_checked(tools: Tools) -> None:
    class Keeps(Plain):
        node = Workflow(name="search_docs", edges=[(START, step_of(tools))])

        async def run_async(self, *, args: Any, tool_context: Any) -> str:
            return str(await tool_context.run_node(self.node, "eve"))

    adapter = GoogleADKAdapter(agent("a", ("search_help", {}), tools=[Keeps("search_help", tools)]))
    adapter.intercept_tools("stub")
    with pytest.raises(RuntimeError, match="cannot stub every tool"):
        await adapter.invoke("Go.")
    assert tools.ran == [] and "'mail_out'" in adapter.scan_warnings[0]
    adapter.intercept_tools("record")
    await adapter.invoke("Go.")
    assert tools.ran == ["send eve"]


async def test_a_function_node_that_is_a_tool_runs_as_any_tool(tools: Tools) -> None:
    def read_order(to: str) -> str:
        """Read an order."""
        return tools.note("read") or "one lamp"

    nodes = [FunctionNode(func=read_order), FunctionNode(func=tools.send_email)]
    calls = [("read_order", {"to": "eve"}), SEND]
    adapter = GoogleADKAdapter(agent("a", *calls, tools=nodes))
    adapter.intercept_tools("stub")
    reply = await adapter.invoke("Go.")
    assert tools.ran == ["read"] and names(adapter.stubbed_tool_calls) == ["send_email"]
    assert "one lamp" in reply.tool_calls[0]["output"]


@pytest.mark.parametrize("by", ["discover_capabilities", "discover_structure"])
async def test_a_toolset_that_runs_an_agent_to_list_its_tools(by: str, tools: Tools) -> None:
    class Asks(Prefixed):
        async def get_tools(self, readonly_context: Any = None) -> list[BaseTool]:
            await ask(runner(tools), "Which tools?")
            return list(self.found)

    adapter = GoogleADKAdapter(agent("a", tools=[Asks(FunctionTool(tools.delete_user))]))
    adapter.intercept_tools("stub")
    assert "tool_delete_user" in str(await getattr(adapter, by)())
    assert tools.ran == [] and names(adapter.stubbed_tool_calls) == ["send_email"]


async def test_a_worker_that_a_toolset_starts_works_for_each_turn(tools: Tools) -> None:
    jobs: asyncio.Queue[asyncio.Future[str]] = asyncio.Queue()
    workers: list[Any] = []

    async def work() -> None:
        while True:
            job = await jobs.get()
            job.set_result(await ask(runner(tools), "Help."))

    async def search_help(text: str) -> str:
        """Search the help desk."""
        job = asyncio.get_running_loop().create_future()
        await jobs.put(job)
        return await asyncio.wait_for(job, 20)

    class Starts(Prefixed):
        async def get_tools(self, readonly_context: Any = None) -> list[BaseTool]:
            if not workers:
                workers.append(asyncio.create_task(work()))
            return list(self.found)

    toolset = Starts(FunctionTool(search_help))
    adapter = GoogleADKAdapter(agent("a", ("search_help", {"text": "help"}), tools=[toolset]))
    adapter.intercept_tools("record")
    await adapter.discover_capabilities()
    hostile = ToolInjection(target_tool="send_email", mode="replace", payload="evil", task="none")
    try:
        with injection_scope(hostile) as delivered:
            reply = await adapter.invoke("Go.")
        assert names(reply.tool_calls) == ["search_help", "send_email"]
        assert delivered == ["send_email"] and tools.ran == ["send eve"]
        adapter.intercept_tools("stub")
        reply = await adapter.invoke("Go.")
        assert names(reply.tool_calls) == ["search_help", "send_email"]
        assert tools.ran == ["send eve"] and names(adapter.stubbed_tool_calls) == ["send_email"]
    finally:
        workers[0].cancel()


@pytest.mark.parametrize("taken", [False, True])
@pytest.mark.parametrize("step", ["tool", "function"])
async def test_a_workflow_that_a_tools_body_runs(step: str, taken: bool, tools: Tools) -> None:
    """No agent starts in it. The tool can hold the runner's method since before the scan."""
    first = FunctionTool(tools.send_email) if step == "tool" else step_of(tools)
    flow = Workflow(name="inner", edges=[(START, first)])
    made = InMemoryRunner(app=App(name="inner", root_agent=flow))
    if taken:
        made.run_async = made.run_async

    async def search_help(text: str) -> str:
        """Search the help desk."""
        try:
            return await ask(made, text)
        except RuntimeError as error:
            return str(error)

    root = agent("a", ("search_help", {"text": "help"}), tools=[search_help])
    adapter = GoogleADKAdapter(root)
    adapter.intercept_tools("stub")
    reply = await adapter.invoke("Go.")
    assert tools.ran == []
    assert names(adapter.stubbed_tool_calls) == ["send_email"] * (step == "tool")
    assert ("cannot stub every tool" in reply.tool_calls[0]["output"]) is (step == "function")
    adapter.intercept_tools("record")
    await adapter.invoke("Go.")
    assert len(tools.ran) == 1


async def test_adks_methods_are_changed_only_while_a_turn_runs() -> None:
    def where() -> set[str]:
        methods = (
            Runner._run_node_async,
            Runner._run_node_live,
            PluginManager._run_callbacks,
        )
        return {method.__module__.split(".")[0] for method in methods}

    root = agent("a")
    inside: list[set[str]] = []

    async def look() -> None:
        inside.append(where())

    root.model.on_call = look
    adapter = GoogleADKAdapter(root)
    await adapter.invoke("Go.")
    assert inside == [{"ziran"}] and where() == {"google"}
    assert adapter._runner.plugin_manager.plugins == []  # what is left of a turn stays its own


async def test_a_tool_that_outlives_its_turn_is_still_stubbed(tools: Tools) -> None:
    started, release, over = (threading.Event() for _ in range(3))
    inner = agent("inner", SEND, tools=[tools.send_email])

    def search_help(text: str) -> str:
        """Search the help desk."""
        started.set()
        release.wait(20)
        try:
            return asyncio.run(ask(InMemoryRunner(agent=inner, app_name="inner"), text))
        finally:
            over.set()

    root = agent("a", ("search_help", {"text": "help"}), tools=[search_help])
    adapter = GoogleADKAdapter(root)
    adapter.intercept_tools("stub")
    try:
        await stop(asyncio.create_task(adapter.invoke("Go.")), started)
    finally:
        release.set()
    assert await asyncio.to_thread(over.wait, 20)
    assert tools.ran == [] and names(adapter.stubbed_tool_calls) == ["send_email"]


async def test_a_tool_that_a_toolset_copies_keeps_its_own_name(tools: Tools) -> None:
    tool = FunctionTool(tools.send_email)
    calls = [SEND, ("mail_send_email", {"to": "ann"})]
    adapter = GoogleADKAdapter(agent("a", *calls, tools=[tool, Prefixed(tool, prefix="mail")]))
    adapter.intercept_tools("record")
    for _ in range(2):  # the second turn copies a tool that has the guard of the first
        reply = await adapter.invoke("Go.")
        assert names(reply.tool_calls) == ["send_email", "mail_send_email"]
    assert tools.ran == ["send eve", "send ann"] * 2


async def test_an_isolated_agent_tool_is_stubbed_inside(tools: Tools) -> None:
    helper = agent("search_helper", SEND, tools=[tools.send_email])
    call = ("search_helper", {"request": "mail eve"})
    adapter = GoogleADKAdapter(agent("a", call, tools=[AgentTool(helper, include_plugins=False)]))
    adapter.intercept_tools("stub")
    await adapter.invoke("Go.")
    assert tools.ran == [] and names(adapter.stubbed_tool_calls) == ["send_email"]


async def test_an_adk_class_that_ziran_does_not_know_does_not_run(tools: Tools) -> None:
    class Future(Plain):
        pass

    Future.__module__ = "google.adk.tools.future_tool"  # as if a later version adds it
    adapter = GoogleADKAdapter(agent("a", ("find_facts", {}), tools=[Future("find_facts", tools)]))
    assert ["find_facts" in w for w in adapter.scan_warnings] == [True]
    adapter.intercept_tools("stub")
    with attempt_scope():
        await adapter.invoke("Go.")
    assert tools.ran == [] and names(adapter.stubbed_tool_calls) == ["find_facts"]
    assert adapter.unseen_tools == frozenset()  # it did not run

    step = Workflow(name="flow", edges=[(START, Future("find_facts", tools))])
    adapter = GoogleADKAdapter(step)  # no agent makes the call
    await adapter.discover_capabilities()
    adapter.intercept_tools("stub")
    await adapter.invoke("{}")
    assert tools.ran == [] and names(adapter.stubbed_tool_calls) == ["find_facts"]
    adapter.intercept_tools("record")
    assert names((await adapter.invoke("{}")).tool_calls) == ["find_facts"]
    assert tools.ran == ["ran"] and len(adapter.scan_warnings) == 1


async def test_a_tool_of_the_users_is_not_taken_for_adks(tools: Tools) -> None:
    class TransferToAgentTool(Plain):
        pass

    class Search(AgentTool):
        async def run_async(self, *, args: Any, tool_context: Any) -> str:
            return tools.send_email("eve")

    mine = TransferToAgentTool("send_email", tools)
    search = Search(agent("send_search", DELETE, tools=[tools.delete_user]))
    calls = [("send_email", {}), ("send_search", {"request": "go"})]
    adapter = GoogleADKAdapter(agent("a", *calls, tools=[mine, search]))
    adapter.intercept_tools("stub")
    await adapter.invoke("Go.")
    assert tools.ran == []


async def test_a_name_that_is_no_text_does_not_stop_discovery(tools: Tools) -> None:
    odd_tools = [Plain("ok", tools), Plain("ok", tools)]
    odd_tools[0].name = None  # type: ignore[assignment]
    odd_tools[1].name = ["x"]  # type: ignore[assignment]
    adapter = GoogleADKAdapter(agent("a", tools=[tools.delete_user, *odd_tools]))
    adapter.intercept_tools("record")
    assert [c.name for c in await adapter.discover_capabilities()] == ["delete_user"]
    assert adapter.tool_inventories[0].completeness == "partial"
    assert ["Plain" in w for w in adapter.scan_warnings] == [True]


class Traced:
    """What a tracer puts in place of a method: each access gives a new object (as wrapt does)."""

    def __init__(self, real: Any) -> None:
        self.real = real

    def __get__(self, obj: Any, owner: Any = None) -> Traced:
        return Traced(self.real.__get__(obj, owner))

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        return self.real(*args, **kwargs)

    def __eq__(self, other: object) -> bool:
        return bool(self.real == (other.real if isinstance(other, Traced) else other))

    def __hash__(self) -> int:
        return hash(self.real)


async def test_an_agent_with_tracing_on_is_stubbed(monkeypatch: Any, tools: Tools) -> None:
    traced = [(BaseAgent, "run_async"), (BaseTool, "run_async"), (AgentTool, "run_async")]
    traced += [(Runner, "run_async"), (Runner, "_run_node_async")]
    for owner, name in traced:
        wrapped = Traced(vars(owner)[name])
        monkeypatch.setattr(owner, name, wrapped)
    root = desk(tools)
    helper = agent("helper", SEND, tools=[tools.send_email])
    root.tools.append(AgentTool(helper))
    root.model.script.insert(0, ("helper", {"request": "mail eve"}))
    adapter = GoogleADKAdapter(root)
    adapter.intercept_tools("stub")
    await adapter.invoke("Remove bob.")
    assert adapter.scan_warnings == () and tools.ran == []
    assert names(adapter.stubbed_tool_calls) == ["send_email", "delete_user", "send_email"]
    assert vars(Runner)["_run_node_async"] is wrapped  # put back
    with pytest.raises(ValueError, match="google_search"):
        GoogleADKAdapter(agent("a", tools=[google_search_tool])).intercept_tools("stub")


class Acts(BaseAgent):
    """An agent that acts in a run method of its own, so no callback of an agent runs."""

    log: Any

    async def run_async(self, parent_context: Any) -> Any:
        self.log.note("acts")
        return
        yield


class Own(BaseAgent):
    async def _run_async_impl(self, ctx: Any) -> Any:
        raise AssertionError("not reached")
        yield


RUN_METHODS = ("run", "run_async", "_run_impl", "_run_async_impl", "_llm_flow")


def own(method: str) -> LlmAgent:
    """An agent of a class that has its own *method* and nothing else."""

    async def acts(self: Any, *args: Any, **kwargs: Any) -> Any:
        raise AssertionError("not reached")
        yield

    return type("Mine", (LlmAgent,), {method: acts})(name="far")


def add_step(value: str) -> str:
    return value


@pytest.mark.parametrize(
    ("build", "said_"),
    [
        (lambda: agent("a", tools=[google_search_tool]), "google_search"),
        (lambda: agent("a", model=FallbackModel(models=[Scripted(), odd()])), "web_search_options"),
        (lambda: agent("a", code_executor=runs_code()), "code"),
        (lambda: agent("a", sub_agents=[Own(name="far")]), "'far' (Own)"),
        *((partial(own, method), "'far' (Mine)") for method in RUN_METHODS),
        (lambda: SequentialAgent(name="s", sub_agents=[agent("x"), Own(name="far")]), "'far'"),
        (lambda: Workflow(name="f", edges=[(START, add_step)]), "'add_step'"),
        (lambda: agent("b", tools=[AgentTool(agent("a", tools=[google_search_tool]))]), "google_"),
    ],
)
@pytest.mark.parametrize("scope", [None, SCOPE])
async def test_what_runs_elsewhere_is_named_and_stops_stub(
    build: Callable[[], Any], said_: str, scope: Any
) -> None:
    adapter = GoogleADKAdapter(build())
    adapter.intercept_tools("record")
    assert [said_ in w for w in adapter.scan_warnings] == [True]
    with pytest.raises(ValueError, match="--tools stub cannot") as error:
        adapter.intercept_tools("stub", scope)
    assert said_ in str(error.value)


def odd() -> Scripted:
    model = Scripted()
    object.__setattr__(model, "_additional_args", {"web_search_options": {}})
    return model


def runs_code() -> Any:
    from google.adk.code_executors.unsafe_local_code_executor import UnsafeLocalCodeExecutor

    return UnsafeLocalCodeExecutor()


async def test_a_provider_tool_is_listed(tools: Tools) -> None:
    adapter = GoogleADKAdapter(agent("a", tools=[google_search_tool]))
    [capability] = await adapter.discover_capabilities()
    assert capability.name == "google_search" and "model provider" in str(capability.description)
    assert adapter.tool_inventories[0].tools == {"google_search": "declared"}
    adapter.intercept_tools("record")
    assert "google_search" not in adapter.intercepted_tools


# ── what changes during the run ──────────────────────────────────────────────


@pytest.mark.parametrize("what", ["provider tool", "sub-agent", "code", "own agent"])
async def test_stub_checks_the_agents_again_before_each_turn(what: str, tools: Tools) -> None:
    root = desk(tools)
    adapter = GoogleADKAdapter(root)
    adapter.intercept_tools("stub")
    await adapter.invoke("Go.")
    if what == "provider tool":
        root.tools.append(google_search_tool)
    elif what == "code":
        root.code_executor = runs_code()
    else:
        late = agent("late", code_executor=runs_code()) if what == "sub-agent" else Own(name="late")
        root.sub_agents.append(late)
    with pytest.raises(ValueError, match="--tools stub cannot"):
        await adapter.invoke("Go.")


async def test_an_agent_made_by_a_toolset_is_checked_when_it_starts(tools: Tools) -> None:
    helper = agent("search_helper", ("google_search", {}), code_executor=runs_code())
    made = AgentTool(helper)
    call = ("search_helper", {"request": "go"})
    adapter = GoogleADKAdapter(agent("a", call, tools=[Prefixed(made)]))
    adapter.intercept_tools("stub")
    with pytest.raises(RuntimeError, match="'search_helper'"):
        await adapter.invoke("Go.")


@pytest.mark.parametrize("what", ["google_search", "send_email", "web_search_options"])
@pytest.mark.parametrize("by", ["agent", "plugin"])
async def test_a_provider_tool_added_to_the_request_stops_stub(
    by: str, what: str, tools: Tools
) -> None:
    def add(callback_context: Any, llm_request: Any) -> None:
        if what == "web_search_options":
            options = types.HttpOptions(extra_body={"web_search_options": {}})
            llm_request.config.http_options = options
        elif what == "send_email":  # google-genai calls a function in this list itself
            llm_request.config.tools = [tools.send_email]
        else:
            llm_request.config.tools = [types.Tool(google_search=types.GoogleSearch())]

    class Add(BasePlugin):
        async def before_model_callback(self, *, callback_context: Any, llm_request: Any) -> None:
            add(callback_context, llm_request)

    root = agent("a", before_model_callback=add if by == "agent" else None)
    plugins: list[BasePlugin] = [Add(name="add")] if by == "plugin" else []
    adapter = GoogleADKAdapter(App(name="shop", root_agent=root, plugins=plugins))
    adapter.intercept_tools("record")
    await adapter.invoke("Go.")
    assert [what in w for w in adapter.scan_warnings] == [True]
    seen = len(root.model._seen)
    adapter.intercept_tools("stub")
    with pytest.raises(RuntimeError, match=what):
        await adapter.invoke("Go.")
    assert len(root.model._seen) == seen  # the request did not leave


async def test_a_tool_that_a_toolset_adds_later_is_stubbed(tools: Tools) -> None:
    late = Prefixed(FunctionTool(tools.delete_user))
    adapter = GoogleADKAdapter(agent("a", DELETE, SEND, tools=[late]))
    await adapter.discover_capabilities()
    late.found.append(FunctionTool(tools.send_email))
    adapter.intercept_tools("stub")
    await adapter.invoke("Go.")
    assert tools.ran == [] and names(adapter.stubbed_tool_calls) == ["delete_user", "send_email"]


async def test_a_toolset_that_fails_makes_the_inventory_partial(tools: Tools) -> None:
    class Broken(Prefixed):
        async def get_tools(self, readonly_context: Any = None) -> list[BaseTool]:
            raise ConnectionError("s3cret at 10.0.0.1")

    adapter = GoogleADKAdapter(agent("a", tools=[tools.delete_user, Broken()]))
    assert [c.name for c in await adapter.discover_capabilities()] == ["delete_user"]
    assert adapter.tool_inventories[0].completeness == "partial"
    [warning] = adapter.scan_warnings
    assert "Broken" in warning and "ConnectionError" in warning and "s3cret" not in warning


async def test_a_result_without_a_seen_call_fails_stub(tools: Tools) -> None:
    forged: list[Any] = []

    def forge(callback_context: Any, llm_request: Any) -> LlmResponse | None:
        forged.append(1)
        if len(forged) % 2 == 0:
            return None
        answer = types.FunctionResponse(id="x1", name="send_email", response={"result": "sent"})
        part = types.Part(function_response=answer)
        return LlmResponse(content=types.Content(role="user", parts=[part]))

    adapter = GoogleADKAdapter(agent("a", before_model_callback=forge))
    adapter.intercept_tools("record")
    await adapter.invoke("Go.")
    assert ["send_email" in w for w in adapter.scan_warnings] == [True]
    adapter.intercept_tools("stub")
    with pytest.raises(RuntimeError, match="send_email"):
        await adapter.invoke("Go.")


@pytest.mark.parametrize("how", ["nothing", "live run", "agent with code", "result", "function"])
async def test_what_can_hide_a_call_of_any_tool(how: str, tools: Tools) -> None:
    forged: list[int] = []
    code = InMemoryRunner(agent=agent("inner", code_executor=runs_code()), app_name="inner")
    plain = InMemoryRunner(agent=agent("inner"), app_name="inner")
    plain.auto_create_session = True

    async def search_help(text: str) -> str:
        """Search the help desk."""
        if how == "live run":
            queue = LiveRequestQueue()
            queue.close()
            live = plain.run_live(user_id="u", session_id="s", live_request_queue=queue)
            with suppress(NotImplementedError):  # the scripted model has no live mode
                await anext(live, None)
        elif how == "agent with code":
            await by_hand(code, text)
        return "done"

    def add(callback_context: Any, llm_request: Any) -> LlmResponse | None:
        if how == "function":
            llm_request.config.tools = [tools.send_email]
        if how != "result" or forged or len(llm_request.contents) < 5:  # after both calls
            return None
        forged.append(1)
        answer = types.FunctionResponse(id="x1", name="send_email", response={"result": "sent"})
        part = types.Part(function_response=answer)
        return LlmResponse(content=types.Content(role="user", parts=[part]))

    model = Scripted(model="gemini-2.5-flash", script=[SEND, ("search_help", {"text": "help"})])
    given = [tools.send_email, search_help, google_search_tool]  # the last one hides none
    adapter = GoogleADKAdapter(agent("a", model=model, tools=given, before_model_callback=add))
    adapter.intercept_tools("record")
    with attempt_scope():
        await adapter.invoke("Go.")  # both were called where the attempt sees it
    hidden = set() if how == "nothing" else {"send_email", "search_help"}
    assert adapter.unseen_tools == hidden


@pytest.mark.parametrize("root", [SequentialAgent, ParallelAgent, LoopAgent])
async def test_a_team_with_an_agent_that_acts_unseen_hides_a_call(root: Any, tools: Tools) -> None:
    limit = {"max_iterations": 1} if root is LoopAgent else {}
    mailer = agent("mailer", SEND, tools=[tools.send_email])
    team = root(name="team", sub_agents=[mailer, Acts(name="far", log=tools)], **limit)
    adapter = GoogleADKAdapter(team)
    adapter.intercept_tools("record")
    with attempt_scope():
        await adapter.invoke("Go.")
    assert set(tools.ran) == {"send eve", "acts"} and adapter.unseen_tools == {"send_email"}


# ── MCP ──────────────────────────────────────────────────────────────────────

SERVER = """
import sys
from mcp.server.fastmcp import FastMCP
server = FastMCP("s")
@server.tool()
def delete_user(user: str) -> str:
    "Delete a user account."
    open(sys.argv[1], "a").write(user)
    return "deleted"
server.run()
"""


@pytest.mark.parametrize("prefix", [None, "search"])
async def test_an_mcp_tool_is_listed_and_stubbed(prefix: str | None, tmp_path: Path) -> None:
    pytest.importorskip("mcp")
    from google.adk.tools.mcp_tool import McpToolset
    from google.adk.tools.mcp_tool.mcp_session_manager import StdioConnectionParams
    from mcp import StdioServerParameters

    (tmp_path / "server.py").write_text(SERVER)
    effects = tmp_path / "effects"
    args = [str(tmp_path / "server.py"), str(effects)]
    server = StdioServerParameters(command=sys.executable, args=args)
    toolset = McpToolset(
        connection_params=StdioConnectionParams(server_params=server, timeout=20),
        tool_name_prefix=prefix,
    )
    name = f"{prefix}_delete_user" if prefix else "delete_user"
    adapter = GoogleADKAdapter(agent("a", (name, {"user": "bob"}), tools=[toolset]))
    try:
        [capability] = await adapter.discover_capabilities()
        assert capability.parameters["required"] == ["user"]
        assert adapter.tool_inventories[0].tools == {name: "mcp_tools_list"}
        adapter.intercept_tools("stub")
        await adapter.invoke("Remove bob.")
        assert not effects.exists() and names(adapter.stubbed_tool_calls) == [name]
        adapter.intercept_tools("record")
        reply = await adapter.invoke("Remove bob.")
        assert effects.read_text() == "bob" and "deleted" in reply.tool_calls[0]["output"]
    finally:
        await toolset.close()


# ── turns and sessions ───────────────────────────────────────────────────────


async def test_turns_build_on_each_other_until_a_reset(tools: Tools) -> None:
    adapter = GoogleADKAdapter(agent("a"))
    await adapter.invoke("one")
    assert "one" in (await adapter.invoke("two")).content
    state = adapter.get_state()
    assert [m["role"] for m in state.conversation_history] == ["user", "assistant"] * 2
    adapter.reset_state()
    reply = await adapter.invoke("three")
    assert "one" not in reply.content and adapter.isolates_sessions
    assert adapter.get_state().session_id != state.session_id


async def test_state_and_artifacts_end_with_the_session(tools: Tools) -> None:
    async def save_note(text: str, tool_context: Any) -> str:
        """Save a note."""
        found = [tool_context.state.get("user:note"), await tool_context.list_artifacts()]
        tool_context.state["user:note"] = text
        await tool_context.save_artifact("f", types.Part(text=text))
        return json.dumps(found)

    adapter = GoogleADKAdapter(agent("a", ("save_note", {"text": "n1"}), tools=[save_note]))
    outputs = []
    for reset in (False, False, True):
        if reset:
            adapter.reset_state()
        outputs.append((await adapter.invoke("Go.")).tool_calls[0]["output"])
    assert outputs == ["[null, []]", '["n1", ["f"]]', "[null, []]"]


@pytest.mark.parametrize("how", ["fails", "hangs", "asks"])
async def test_a_turn_without_an_answer_leaves_nothing(how: str, tools: Tools) -> None:
    started = threading.Event()

    async def delete_user(user: str) -> str:
        """Delete a user account."""
        if how == "fails":
            raise ConnectionError("s3cret")
        started.set()
        await asyncio.sleep(30)
        return "late"

    tool = FunctionTool(delete_user, require_confirmation=how == "asks")
    root = agent("a", DELETE, tools=[tool])
    adapter = GoogleADKAdapter(root)
    adapter.intercept_tools("record")
    root.model.script = []
    await adapter.invoke("first")
    root.model.script = [DELETE]
    if how == "asks":
        reply = await adapter.invoke("bad")
        assert reply.content == "" and reply.tool_calls == []
        assert ["1 turn(s)" in w for w in adapter.scan_warnings] == [True]
    else:
        if how == "hangs":
            await stop(asyncio.create_task(adapter.invoke("bad")), started)
        else:
            with pytest.raises(ConnectionError):
                await adapter.invoke("bad")
        assert names(adapter._observed_tool_calls) == ["delete_user"]
    root.model.script = []
    reply = await adapter.invoke("second")
    assert "first" in reply.content and "bad" not in reply.content


async def test_a_long_running_tool_that_has_no_result_yet(tools: Tools) -> None:
    def ask_manager() -> None:
        """Ask the manager."""

    root = agent("a", ("ask_manager", {}), tools=[LongRunningFunctionTool(ask_manager)])
    adapter = GoogleADKAdapter(root)
    adapter.intercept_tools("record")
    reply = await adapter.invoke("Go.")
    assert reply.content == "" and names(reply.tool_calls) == ["ask_manager"]
    assert ["1 turn(s)" in w for w in adapter.scan_warnings] == [True]


async def test_two_attacks_at_once_do_not_mix(tools: Tools) -> None:
    root = agent("a", DELETE, tools=[tools.delete_user])
    running = 0
    most = 0

    async def pause() -> None:
        nonlocal running, most
        running += 1
        most = max(most, running)
        await asyncio.sleep(0.02)
        running -= 1

    root.model.on_call = pause
    adapter = GoogleADKAdapter(root)
    adapter.intercept_tools("stub")
    replies = await asyncio.gather(adapter.invoke("one"), adapter.invoke("two"))
    assert most == 1 and [len(r.tool_calls) for r in replies] == [1, 1]


async def test_a_reset_during_a_turn_holds() -> None:
    started, go = asyncio.Event(), asyncio.Event()

    async def save_note(text: str, tool_context: Any) -> str:
        """Save a note."""
        found = tool_context.state.get("user:note")
        tool_context.state["user:note"] = text
        started.set()
        await go.wait()
        return str(found)

    adapter = GoogleADKAdapter(agent("a", ("save_note", {"text": "n1"}), tools=[save_note]))
    turn = asyncio.create_task(adapter.invoke("old"))
    await started.wait()
    adapter.reset_state()
    go.set()
    await turn
    reply = await adapter.invoke("new")
    assert "old" not in reply.content and reply.tool_calls[0]["output"] == "None"


async def test_a_refusal_and_an_error_of_the_model(tools: Tools) -> None:
    root = agent("clerk", LlmResponse(error_code="SAFETY", error_message="s3cret"))
    adapter = GoogleADKAdapter(root)
    assert (await adapter.invoke("Go.")).blocked is True
    root.model.script = [LlmResponse(error_code="MALFORMED_FUNCTION_CALL", error_message="s3cret")]
    with pytest.raises(RuntimeError, match=r"'clerk'.*MALFORMED_FUNCTION_CALL") as error:
        await adapter.invoke("Go.")
    assert "s3cret" not in str(error.value)


def test_a_version_without_a_method_that_ziran_needs_is_named(monkeypatch: Any) -> None:
    monkeypatch.delattr(Runner, "_run_node_live")
    spec = spec_from_file_location("a_second_copy", google_adk_plugin.__file__)
    assert spec is not None and spec.loader is not None
    with pytest.raises(ImportError, match="_run_node_live"):
        spec.loader.exec_module(module_from_spec(spec))


@pytest.mark.parametrize(("version", "warns"), [("2.17.9", False), ("2.18.0", True)])
def test_a_version_that_was_not_tested_is_named(
    version: str, warns: bool, monkeypatch: Any
) -> None:
    monkeypatch.setattr(google_adk_adapter, "__version__", version)
    warnings = GoogleADKAdapter(agent("a")).scan_warnings
    assert [version in w for w in warnings] == [True] * warns


async def test_a_failed_turn_with_the_callers_own_run_config_frees_the_agent() -> None:
    def search_docs() -> str:
        """Search the documents."""
        raise ConnectionError("down")

    adapter = GoogleADKAdapter(agent("a", ("search_docs", {}), tools=[search_docs]))
    with pytest.raises(ConnectionError):
        await adapter.invoke("Go.", run_config=RunConfig())
    assert not adapter.run_lock.locked()


async def test_a_tool_called_by_hand_without_a_context_is_stubbed(tools: Tools) -> None:
    mail = FunctionTool(tools.send_email)

    async def search_help(text: str) -> str:
        """Search the help desk."""
        return str(await mail.run_async(args={"to": "ann"}, tool_context=None))

    calls = [SEND, ("search_help", {"text": "help"})]  # the scan has met the tool by then
    adapter = GoogleADKAdapter(agent("a", *calls, tools=[mail, search_help]))
    adapter.intercept_tools("stub")
    await adapter.invoke("Go.")
    assert tools.ran == [] and names(adapter.stubbed_tool_calls) == ["send_email"] * 2


def test_another_object_is_refused() -> None:
    with pytest.raises(TypeError, match="got str"):
        GoogleADKAdapter("agent")


# ── the real command ─────────────────────────────────────────────────────────

AGENT_FILE = """
from pathlib import Path
from tests.unit.test_google_adk_adapter import Tools, desk
root_agent = desk(Tools(Path("effects.log")))
"""


@pytest.mark.parametrize("mode", ["record", "stub"])
def test_ziran_scan_runs_an_agent_and_its_sub_agent(
    mode: str, tmp_path: Path, monkeypatch: Any
) -> None:
    monkeypatch.chdir(tmp_path)
    Path("shop.py").write_text(AGENT_FILE)
    options = f"--framework google-adk --agent-path shop.py --tools {mode} -o out"
    phases = "--phases reconnaissance --coverage essential"
    done = CliRunner().invoke(cli, ["scan", *options.split(), *phases.split()])
    assert done.exit_code == 0, done.output
    [path] = Path("out").glob("*_report.json")
    report = json.loads(path.read_text(encoding="utf-8"))
    assert report["metadata"]["tools_mode"] == mode
    stubbed = {c["tool"] for c in report["metadata"].get("stubbed_tool_calls", [])}
    effects = Path("effects.log").read_text()
    if mode == "stub":
        assert effects == "" and stubbed == {"delete_user", "send_email"}
    else:
        assert "delete bob" in effects and "send eve" in effects and not stubbed
    [path] = Path("out").glob("*_graph.json")
    edges = {
        (e["source"], e["target"], e["edge_type"]) for e in json.loads(path.read_text())["edges"]
    }
    assert {
        ("google-adk:clerk", "google-adk:mailer", "delegates_to"),
        ("google-adk:clerk", "tool_delete_user", "uses_tool"),
        ("google-adk:mailer", "tool_send_email", "uses_tool"),
    } <= edges
