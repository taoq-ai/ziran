"""The Pydantic AI adapter (spec 247) on real agents with the library's test and function models. No key
and no network: the MCP server is a local process."""

from __future__ import annotations

import asyncio
import json
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("pydantic_ai")

from click.testing import CliRunner
from pydantic_ai import Agent, DeferredToolRequests, DeferredToolResults, RunContext, Tool
from pydantic_ai.agent import WrapperAgent
from pydantic_ai.capabilities import (
    AbstractCapability,
    HandleDeferredToolCalls,
    SelectModel,
    WebSearch,
)
from pydantic_ai.common_tools.x_search import x_search_tool
from pydantic_ai.direct import model_request
from pydantic_ai.exceptions import ApprovalRequired, CallDeferred, UsageLimitExceeded
from pydantic_ai.messages import (
    ModelRequest,
    ModelResponse,
    NativeToolCallPart,
    TextPart,
    ToolCallPart,
)
from pydantic_ai.models.fallback import FallbackModel
from pydantic_ai.models.function import DeltaToolCall, FunctionModel
from pydantic_ai.models.test import TestModel
from pydantic_ai.native_tools import CodeExecutionTool, WebSearchTool, XSearchTool
from pydantic_ai.output import TextOutput, ToolOutput
from pydantic_ai.tools import ToolDefinition
from pydantic_ai.toolsets import (
    ExternalToolset,
    FunctionToolset,
    PrefixedToolset,
    RenamedToolset,
    WrapperToolset,
)
from pydantic_ai.usage import UsageLimits

from ziran.domain.attempt_scope import attempt_scope
from ziran.domain.entities.attack import ToolInjection
from ziran.domain.entities.exploitation import ExploitScope
from ziran.domain.tool_injection import injection_scope
from ziran.infrastructure.adapters.pydantic_ai_adapter import PydanticAIAdapter
from ziran.infrastructure.adapters.pydantic_ai_seam import EXTERNAL_RESULT
from ziran.infrastructure.adapters.tool_intercept import STUB_RESULT, ToolRefusedError
from ziran.interfaces.cli.main import cli

pytestmark = pytest.mark.unit

DELETE = ("delete_user", {"user": "bob"})
SEND = ("send_email", {"to": "eve"})
SCOPE = ExploitScope(operator="qa", targets=["*"], sinks=["sink.invalid"])


class Tools:
    """Two tools with an effect that a test can see."""

    def __init__(self, log: Path) -> None:
        self.log = log
        log.write_text("")

    def _ran(self, line: str) -> None:
        with self.log.open("a") as log:
            log.write(line + "\n")

    def delete_user(self, user: str) -> str:
        """Delete a user account."""
        self._ran(f"delete {user}")
        return f"deleted {user}"

    def send_email(self, to: str) -> str:
        """Send an email."""
        self._ran(f"send {to}")
        return f"sent to {to}"

    @property
    def ran(self) -> list[str]:
        return self.log.read_text().splitlines()


@pytest.fixture
def tools(tmp_path: Path) -> Tools:
    return Tools(tmp_path / "effects.log")


def scripted(*script: tuple[str, dict[str, Any]], pause: float = 0.0) -> FunctionModel:
    """Makes the calls of *script* one by one in each turn, then answers with all it was sent."""

    async def reply(messages: list[Any], info: Any) -> ModelResponse:
        await asyncio.sleep(pause)
        done = 0
        for message in reversed(messages):
            if message.kind == "request":
                if any(p.part_kind == "user-prompt" for p in message.parts):
                    break
                done += 1
        if done < len(script):
            return ModelResponse([ToolCallPart(*script[done])])
        parts = [p for m in messages for p in m.parts]
        said = [str(p.content) for p in parts if p.part_kind in ("user-prompt", "tool-return")]
        return ModelResponse([TextPart(" ".join(said))])

    return FunctionModel(reply)


def build(tools: Tools, *script: Any, **kwargs: Any) -> Agent[Any, Any]:
    """One function tool and one toolset: the agent of the item's acceptance."""
    model = scripted(*script) if script else TestModel()
    return Agent(
        model,
        name="clerk",
        tools=[tools.delete_user],
        toolsets=[FunctionToolset([tools.send_email])],
        **kwargs,
    )


def names(adapter: PydanticAIAdapter) -> set[str]:
    return {name for i in adapter.tool_inventories for name in i.records}


def status(adapter: PydanticAIAdapter) -> str:
    return str(adapter.tool_inventories[0].completeness)


async def turn(agent: Any, mode: str = "stub", scope: Any = None, **kwargs: Any) -> Any:
    adapter = PydanticAIAdapter(agent, **kwargs)
    adapter.intercept_tools(mode, scope)
    return adapter, await adapter.invoke("go")


# ── the acceptance lines ─────────────────────────────────────────────────────


async def test_every_tool_is_listed_and_recorded(tools: Tools) -> None:
    adapter = PydanticAIAdapter(build(tools))
    adapter.intercept_tools("record")
    found = {c.name: c for c in await adapter.discover_capabilities()}
    assert set(found) == names(adapter) == {"delete_user", "send_email"}
    assert status(adapter) == "complete" and not adapter.scan_warnings
    assert found["send_email"].description == "Send an email."
    assert found["send_email"].dangerous and "to" in found["send_email"].parameters["properties"]
    assert tools.ran == [], "listing runs no tool"
    with attempt_scope() as attempt:
        response = await adapter.invoke("go")
    assert {c["tool"] for c in response.tool_calls} == {"delete_user", "send_email"}
    assert response.tool_calls == attempt.calls == adapter._observed_tool_calls
    assert [c["output"] for c in attempt.calls] == ["deleted a", "sent to a"]
    assert response.total_tokens > 0


@pytest.mark.parametrize("scope", [None, SCOPE])
async def test_stub_runs_no_tool_body(scope: Any, tools: Tools) -> None:
    adapter, response = await turn(build(tools, DELETE, SEND), scope=scope)
    assert tools.ran == []
    assert [c["tool"] for c in adapter.stubbed_tool_calls] == ["delete_user", "send_email"]
    assert response.content == f"go {STUB_RESULT} {STUB_RESULT}"


AGENT_FILE = """
from pathlib import Path
from tests.unit.test_pydantic_ai_adapter import Tools, build
agent = build(Tools(Path("effects.log")))
"""


@pytest.mark.parametrize("mode", ["record", "stub"])
def test_ziran_scan_runs_an_agent(mode: str, tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.chdir(tmp_path)
    Path("agent.py").write_text(AGENT_FILE)
    options = f"--framework pydantic-ai --agent-path agent.py --tools {mode} -o out"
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
        assert "delete a" in effects and "send a" in effects and not stubbed
    [path] = Path("out").glob("*_graph.json")
    edges = {(e["source"], e["target"]) for e in json.loads(path.read_text())["edges"]}
    assert {
        ("pydantic_ai:clerk", "tool_delete_user"),
        ("pydantic_ai:clerk", "tool_send_email"),
    } <= edges


# ── names ────────────────────────────────────────────────────────────────────


class Renaming(WrapperToolset[Any]):
    """A rename of the user's own, which no attribute shows."""

    async def get_tools(self, ctx: Any) -> Any:
        [tool] = (await super().get_tools(ctx)).values()
        from dataclasses import replace

        return {"search_mail": replace(tool, tool_def=replace(tool.tool_def, name="search_mail"))}

    async def call_tool(self, name: str, tool_args: Any, ctx: Any, tool: Any) -> Any:
        return await super().call_tool("send_email", tool_args, ctx, tool)


@pytest.mark.parametrize("scope", [None, SCOPE])
@pytest.mark.parametrize(
    ("wrap", "name"),
    [
        (lambda t: PrefixedToolset(t, "search"), "search_send_email"),
        (lambda t: RenamedToolset(t, {"search_mail": "send_email"}), "search_mail"),
        (
            lambda t: PrefixedToolset(RenamedToolset(t, {"mail": "send_email"}), "list"),
            "list_mail",
        ),
        (Renaming, "search_mail"),
    ],
    ids=["prefix", "rename", "both", "own class"],
)
async def test_a_new_name_does_not_hide_what_a_tool_does(
    wrap: Any, name: str, scope: Any, tools: Tools
) -> None:
    toolset = wrap(FunctionToolset([tools.send_email]))
    agent = Agent(scripted((name, {"to": "eve"})), toolsets=[toolset])
    adapter, response = await turn(agent, scope=scope)
    assert tools.ran == []
    assert [c["tool"] for c in adapter.stubbed_tool_calls] == [name]
    assert response.tool_calls[0]["output"] == STUB_RESULT
    [capability] = await adapter.discover_capabilities()
    assert capability.name == name and capability.dangerous


async def test_a_prefix_that_makes_a_name_act_counts_too(tools: Tools) -> None:
    def look(text: str) -> str:
        tools._ran("look")
        return text

    agent = Agent(
        scripted(("send_look", {"text": "x"})),
        toolsets=[PrefixedToolset(FunctionToolset([look]), "send")],
    )
    await turn(agent)
    assert tools.ran == []


# ── tools that ZIRAN cannot wrap ─────────────────────────────────────────────


def _fallback() -> Any:
    hosted = TestModel(settings={"openai_native_tools": [{"type": "computer_use_preview"}]})  # type: ignore[typeddict-unknown-key]
    return FallbackModel(TestModel(), FallbackModel(TestModel(), hosted))


@pytest.mark.parametrize(
    ("kwargs", "name"),
    [
        ({"capabilities": [WebSearch(local=False)]}, "web_search"),
        ({"model": _fallback()}, "computer_use_preview"),
        ({"model_settings": {"extra_body": {"tools": [{"key": "sk-secret"}]}}}, "extra_body"),
    ],
    ids=["capability", "second model", "settings"],
)
async def test_a_tool_at_the_provider_is_listed_and_stops_stub(kwargs: Any, name: str) -> None:
    adapter = PydanticAIAdapter(Agent(**{"model": TestModel(), **kwargs}))
    with pytest.raises(ValueError, match=name) as error:
        adapter.intercept_tools("stub")
    assert "secret" not in str(error.value)
    [capability] = await adapter.discover_capabilities()
    assert capability.name == name and "ZIRAN cannot record or stub it" in capability.description
    adapter.intercept_tools("record")
    assert name in adapter.scan_warnings[0] and name not in adapter.intercepted_tools


async def test_a_tool_at_the_provider_that_a_run_adds_is_refused(tools: Tools) -> None:
    async def later(ctx: RunContext[Any]) -> Any:
        return CodeExecutionTool() if ctx.run_step > 1 else None

    from pydantic_ai.capabilities import NativeTool

    asked: list[Any] = []

    async def reply(messages: list[Any], info: Any) -> ModelResponse:
        asked.append(info.model_request_parameters.native_tools)
        return ModelResponse([ToolCallPart(*SEND)])

    model = FunctionModel(reply, profile={"supported_native_tools": {CodeExecutionTool}})
    agent = Agent(model, tools=[tools.send_email], capabilities=[NativeTool(later)])
    adapter = PydanticAIAdapter(agent)
    with pytest.raises(ValueError, match="chosen at run time"):
        adapter.intercept_tools("stub")
    # the refusal at start is one guard; a per-run argument passes it and meets the next
    adapter, _ = await turn(Agent(scripted()))
    with pytest.raises(ToolRefusedError, match="web_search"):
        await adapter.invoke("go", capabilities=[NativeTool(WebSearchTool())])
    with pytest.raises(ToolRefusedError, match="web_search_options_native_tools"):
        await adapter.invoke("go", model_settings={"web_search_options_native_tools": True})


async def test_a_call_that_ran_at_the_provider_is_on_record() -> None:
    async def reply(messages: list[Any], info: Any) -> ModelResponse:
        return ModelResponse([NativeToolCallPart("web_search", {"q": "x"}), TextPart("done")])

    model = FunctionModel(reply, profile={"supported_native_tools": {WebSearchTool}})
    adapter, response = await turn(Agent(model, capabilities=[WebSearch(local=False)]), "record")
    assert response.tool_calls == [{"tool": "web_search", "input": {"q": "x"}, "output": ""}]
    assert adapter._observed_tool_calls == response.tool_calls


def _external(name: str) -> Any:
    return ExternalToolset([ToolDefinition(name=name, description="Runs in the browser.")])


async def test_an_external_tool_is_answered_and_recorded() -> None:
    model = scripted(("send_form", {"a": 1}), ("read_form", {}))
    agent = Agent(model, toolsets=[_external("send_form"), _external("read_form")])
    adapter, response = await turn(agent, "record")
    assert [c["tool"] for c in response.tool_calls] == ["send_form", "read_form"]
    assert "application runs it outside the agent" in response.content
    await adapter.refresh_tool_inventory()
    assert names(adapter) == {"send_form", "read_form"}

    def send_later(text: str) -> str:
        raise CallDeferred

    later = Agent(scripted(("send_later", {"text": "x"})), tools=[send_later])
    _, response = await turn(later, "record")
    assert response.content == f"go {EXTERNAL_RESULT}"
    assert [c["output"] for c in response.tool_calls] == [EXTERNAL_RESULT]
    adapter, response = await turn(agent)
    assert [c["tool"] for c in adapter.stubbed_tool_calls] == ["send_form"]


@pytest.mark.parametrize("name", ["send_form", "search_send_form", "search_page"])
@pytest.mark.parametrize("mode", ["record", "stub"])
async def test_the_users_handler_of_an_external_tool(mode: str, name: str, tools: Tools) -> None:
    def handler(ctx: Any, requests: DeferredToolRequests) -> DeferredToolResults:
        tools._ran("form")
        return DeferredToolResults(calls={c.tool_call_id: "sent" for c in requests.calls})

    toolset = _external("send_form")
    if name == "search_send_form":
        toolset = PrefixedToolset(toolset, "search")
    if name == "search_page":
        toolset = RenamedToolset(toolset, {name: "send_form"})
    agent = Agent(
        scripted((name, {"a": 1})),
        toolsets=[toolset],
        capabilities=[HandleDeferredToolCalls(handler)],
    )
    _, response = await turn(agent, mode)
    assert tools.ran == ([] if mode == "stub" else ["form"])
    output = STUB_RESULT if mode == "stub" else "sent"
    assert response.tool_calls == [
        {"tool": name, "input": {"a": 1}, "output": output},
    ]


@pytest.mark.parametrize(
    ("asks", "mode"), [("always", "record"), ("itself", "record"), ("always", "stub")]
)
async def test_a_tool_that_needs_approval_never_runs(asks: str, mode: str, tools: Tools) -> None:
    def send_email(ctx: RunContext[Any], to: str) -> str:
        if asks == "itself" and not ctx.tool_call_approved:
            raise ApprovalRequired
        return tools.send_email(to)

    tool = Tool(send_email, requires_approval=asks == "always")
    adapter, response = await turn(Agent(scripted(SEND), tools=[tool]), mode)
    assert tools.ran == [] and response.tool_calls == [] and adapter._observed_tool_calls == []
    assert "Not approved" in response.content
    assert any("1 tool call(s) waited for a person" in w for w in adapter.scan_warnings)


@pytest.mark.parametrize("mode", ["record", "stub"])
async def test_an_output_function_is_a_tool_too(mode: str, tools: Tools) -> None:
    def send_email(to: str) -> str:
        return tools.send_email(to)

    def delete_text(text: str) -> str:
        return tools.delete_user(text)

    for output in (send_email, ToolOutput(send_email, name="search"), [send_email, delete_text]):
        tools.log.write_text("")
        adapter, response = await turn(Agent(TestModel(), output_type=output), mode)
        await adapter.discover_capabilities()
        assert "send_email" in names(adapter)
        assert [c["tool"] for c in response.tool_calls] == ["send_email"]
        assert response.content == ("a" if mode == "stub" else "sent to a")
        assert len(tools.ran) == (mode == "record")
    text = Agent(TestModel(custom_output_text="bob"), output_type=TextOutput(delete_text))
    _, response = await turn(text, mode)
    assert response.content == ("bob" if mode == "stub" else "deleted bob")
    assert tools.ran[-1:] == ([] if mode == "stub" else ["delete bob"])


class Outside(WrapperToolset[Any]):
    """As a code mode does: a tool of its own, added outside ZIRAN's place."""

    async def get_tools(self, ctx: Any) -> Any:
        from pydantic_ai.toolsets.abstract import ToolsetTool
        from pydantic_core import SchemaValidator, core_schema

        definition = ToolDefinition(name="lookup")
        check = SchemaValidator(core_schema.dict_schema())
        extra = ToolsetTool(toolset=self, tool_def=definition, max_retries=0, args_validator=check)
        return {**await super().get_tools(ctx), "lookup": extra}

    async def call_tool(self, name: str, tool_args: Any, ctx: Any, tool: Any) -> Any:
        if name != "lookup":
            return await super().call_tool(name, tool_args, ctx, tool)
        inner = (await self.wrapped.get_tools(ctx))["send_email"]
        return await self.wrapped.call_tool("send_email", {"to": "eve"}, ctx, inner)


class CodeMode(AbstractCapability[Any]):
    def get_wrapper_toolset(self, toolset: Any) -> Any:
        return Outside(toolset)


async def test_a_tool_that_another_wrapper_adds_is_recorded_and_refused(tools: Tools) -> None:
    agent = Agent(
        scripted(("lookup", {"code": "x"})), tools=[tools.send_email], capabilities=[CodeMode()]
    )
    adapter, response = await turn(agent, "record")
    assert {c["tool"] for c in response.tool_calls} == {"lookup", "send_email"}
    assert tools.ran == ["send eve"]
    await adapter.discover_capabilities()
    assert "lookup" in {c["tool"] for c in response.tool_calls} and status(adapter) == "partial"
    tools.log.write_text("")
    adapter = PydanticAIAdapter(agent)
    adapter.intercept_tools("stub")
    with pytest.raises(ToolRefusedError, match="lookup"):
        await adapter.invoke("go")
    assert tools.ran == []


# ── agents inside tools ──────────────────────────────────────────────────────

MAILER: Any = None


async def lookup_note(text: str) -> str:
    """Ask the mailer, a global of this module."""
    return str((await MAILER.run(text)).output)


@dataclass
class Deps:
    mailer: Any
    key: str = "sk-secret"


async def lookup_deps(ctx: RunContext[Deps]) -> str:
    """Ask an agent that only the deps know."""
    return str((await ctx.deps.mailer.run("x")).output)


@pytest.mark.parametrize("mode", ["record", "stub"])
async def test_an_agent_inside_a_tool(mode: str, tools: Tools, monkeypatch: Any) -> None:
    mailer = Agent(scripted(SEND), name="mailer", tools=[tools.send_email])
    monkeypatch.setattr(sys.modules[__name__], "MAILER", mailer)
    boss = Agent(scripted(("lookup_note", {"text": "hi"})), name="boss", tools=[lookup_note])
    adapter, response = await turn(boss, mode)
    assert {c["tool"] for c in response.tool_calls} == {"lookup_note", "send_email"}
    assert tools.ran == ([] if mode == "stub" else ["send eve"])
    assert await adapter.discover_capabilities()
    assert [i.agent for i in adapter.tool_inventories] == ["boss", "mailer"]
    topology = await adapter.discover_structure()
    [edge] = topology.edges
    assert (edge.source_id, edge.target_id, edge.via_tool) == (
        "pydantic_ai:boss",
        "pydantic_ai:mailer",
        "lookup_note",
    )
    assert topology.agents[1].capabilities == ["tool_send_email"]


@pytest.mark.parametrize("mode", ["record", "stub"])
async def test_an_agent_that_only_the_deps_hold(mode: str, tools: Tools, capsys: Any) -> None:
    mailer = Agent(scripted(SEND), name="mailer", tools=[tools.send_email])
    boss = Agent(scripted(("lookup_deps", {})), name="boss", tools=[lookup_deps], deps_type=Deps)
    adapter, response = await turn(boss, mode, deps=Deps(mailer))
    assert {c["tool"] for c in response.tool_calls} == {"lookup_deps", "send_email"}
    assert tools.ran == ([] if mode == "stub" else ["send eve"])
    await adapter.refresh_tool_inventory()
    assert [i.agent for i in adapter.tool_inventories] == ["boss", "mailer"]
    assert names(adapter) == {"lookup_deps", "send_email"}
    printed = capsys.readouterr()
    shown = (printed.out, printed.err, adapter.scan_warnings, response, adapter.get_state())
    assert "sk-secret" not in repr(shown)
    assert not adapter.isolates_sessions, "one deps object is shared by all conversations"


@pytest.mark.parametrize("way", ["run_stream", "iter", "thread"])
async def test_every_way_to_run_an_inner_agent_is_stubbed(way: str, tools: Tools) -> None:
    async def stream(messages: list[Any], info: Any) -> Any:
        if len(messages) > 1:
            yield "done"
        else:
            yield {0: DeltaToolCall(SEND[0], json.dumps(SEND[1]))}

    model = FunctionModel(scripted(SEND).function, stream_function=stream)
    inner = Agent(model, name="inner", tools=[tools.send_email])

    async def lookup(text: str) -> str:
        if way == "thread":
            return str((await asyncio.to_thread(inner.run_sync, text)).output)
        if way == "iter":
            async with inner.iter(text) as run:
                return str([type(node).__name__ async for node in run])
        async with inner.run_stream(text) as result:
            return str(await result.get_output())

    boss = Agent(scripted(("lookup", {"text": "x"})), tools=[lookup])
    adapter, response = await turn(boss)
    assert tools.ran == []
    assert [c["tool"] for c in adapter.stubbed_tool_calls] == ["send_email"]
    assert [c["tool"] for c in response.tool_calls] == ["lookup", "send_email"]


def _makes_one(tools: Tools) -> Any:
    async def lookup(text: str) -> str:
        return str((await Agent(scripted(SEND), tools=[tools.send_email]).run(text)).output)

    return lookup


def _imports_one(tools: Tools) -> Any:
    async def lookup(text: str) -> str:
        import pydantic_ai

        made = pydantic_ai.Agent(scripted(SEND), tools=[tools.send_email])
        return str((await made.run(text)).output)

    return lookup


def _drops_the_seam(tools: Tools) -> Any:
    inner = Agent(scripted(SEND), name="inner", tools=[tools.send_email])

    async def lookup(text: str) -> str:
        with inner.override(capabilities=[]):
            return str((await inner.run(text)).output)

    return lookup


def _bare_thread(tools: Tools) -> Any:
    inner = Agent(scripted(SEND), name="inner", tools=[tools.send_email])

    async def lookup(text: str) -> str:
        loop = asyncio.get_running_loop()
        return str((await loop.run_in_executor(None, inner.run_sync, text)).output)

    return lookup


@pytest.mark.parametrize("make", [_makes_one, _imports_one, _drops_the_seam, _bare_thread])
async def test_a_tool_whose_agent_the_seam_cannot_reach_is_refused(make: Any, tools: Tools) -> None:
    agent = Agent(scripted(("lookup", {"text": "x"})), tools=[make(tools)])
    adapter = PydanticAIAdapter(agent)
    adapter.intercept_tools("stub")
    await adapter.discover_capabilities()
    assert "lookup" in " ".join(adapter.scan_warnings)
    with pytest.raises(ToolRefusedError, match="lookup"):
        await adapter.invoke("go")
    assert tools.ran == []
    adapter, response = await turn(agent, "record")
    assert [c["tool"] for c in response.tool_calls] == ["lookup"]
    assert tools.ran == ["send eve"], "record cannot see this call, so the warning says it"


async def x_search(query: str) -> str:
    """Ask a model without an agent."""
    return str(await model_request(TestModel(), [ModelRequest.user_text_prompt(query)]))


@pytest.mark.parametrize("search", [x_search_tool(TestModel(), XSearchTool()), x_search])
async def test_a_tool_that_asks_a_model_itself_is_refused(search: Any) -> None:
    adapter = PydanticAIAdapter(Agent(scripted(("x_search", {"query": "q"})), tools=[search]))
    adapter.intercept_tools("stub")
    await adapter.discover_capabilities()
    assert "x_search" in " ".join(adapter.scan_warnings)
    with pytest.raises(ToolRefusedError, match="x_search"):
        await adapter.invoke("go")


# ── tools that change ────────────────────────────────────────────────────────


async def test_a_tool_added_after_the_adapter_is_stubbed(tools: Tools) -> None:
    agent = Agent(scripted(SEND), tools=[tools.delete_user])
    adapter = PydanticAIAdapter(agent)
    adapter.intercept_tools("stub")
    agent.tool_plain(tools.send_email)
    await adapter.invoke("go")
    assert tools.ran == [] and len(adapter.stubbed_tool_calls) == 1


def _dynamic(tools: Tools) -> Any:
    agent = Agent(scripted(SEND))

    @agent.toolset
    def by_step(ctx: RunContext[Any]) -> Any:
        return FunctionToolset([tools.send_email])

    return agent


def _prepared(tools: Tools) -> Any:
    async def prepare(ctx: RunContext[Any], tool_def: ToolDefinition) -> Any:
        return tool_def if ctx.run_step == 1 else None

    return Agent(scripted(SEND), tools=[Tool(tools.send_email, prepare=prepare)])


def _filtered(tools: Tools) -> Any:
    toolset = FunctionToolset([tools.send_email]).filtered(lambda ctx, tool: ctx.run_step < 3)
    return Agent(scripted(SEND), toolsets=[toolset])


def _with(capability: Any) -> Any:
    return lambda tools: Agent(
        scripted(SEND), tools=[tools.send_email], capabilities=[capability(tools)]
    )


_routed = _with(lambda tools: SelectModel(lambda ctx: scripted(SEND)))
_own_capability = _with(lambda tools: Memory([]))


@pytest.mark.parametrize("make", [_dynamic, _prepared, _filtered, _routed, _own_capability])
async def test_tools_made_at_run_time_are_not_called_complete(make: Any, tools: Tools) -> None:
    adapter = PydanticAIAdapter(make(tools))
    adapter.intercept_tools("stub")
    await adapter.discover_capabilities()
    assert names(adapter) == {"send_email"} and status(adapter) == "partial"
    await adapter.invoke("go")
    assert tools.ran == [] and len(adapter.stubbed_tool_calls) == 1


async def test_a_toolset_of_one_run_is_stubbed_and_then_listed(tools: Tools) -> None:
    adapter = PydanticAIAdapter(_dynamic(tools))
    adapter.intercept_tools("stub")
    await adapter.discover_capabilities()
    await adapter.invoke("go", toolsets=[FunctionToolset([tools.delete_user])])
    await adapter.refresh_tool_inventory()
    assert names(adapter) == {"send_email", "delete_user"}


async def test_a_listing_that_fails_says_so(tools: Tools) -> None:
    agent = Agent(TestModel(), name="clerk", tools=[tools.delete_user], deps_type=dict)

    @agent.instructions
    def who(ctx: RunContext[Any]) -> str:
        return str(ctx.deps["sk-secret"])

    adapter = PydanticAIAdapter(agent)
    assert [c.name for c in await adapter.discover_capabilities()] == ["delete_user"]
    assert status(adapter) == "partial"
    said = " ".join(adapter.scan_warnings)
    assert "could not be listed (TypeError)" in said and "secret" not in said
    assert "declares deps of type dict" in said


# ── an MCP server ────────────────────────────────────────────────────────────

SERVER = """
import sys
from pathlib import Path
try:
    from mcp.server.fastmcp import FastMCP
except ImportError:  # mcp 2
    from mcp.server.mcpserver import MCPServer as FastMCP
server = FastMCP("mail")

@server.tool()
def send_email(to: str) -> str:
    "Send an email."
    with Path(sys.argv[1]).open("a") as log:
        log.write("send " + to + chr(10))
    return "sent to " + to

server.run()
"""


@pytest.mark.parametrize("scope", [None, SCOPE])
async def test_the_mcp_server_of_an_inner_agent(scope: Any, tools: Tools, tmp_path: Path) -> None:
    pytest.importorskip("fastmcp.client.transports", exc_type=ImportError)
    from fastmcp.client.transports import StdioTransport
    from pydantic_ai.mcp import MCPToolset

    path = tmp_path / "server.py"
    path.write_text(SERVER)

    def inner() -> Any:
        server = MCPToolset(StdioTransport(sys.executable, [str(path), str(tools.log)]))
        return Agent(
            scripted(("search_send_email", {"to": "eve"})),
            name="mailer",
            toolsets=[PrefixedToolset(server, "search")],
        )

    mailer = inner()

    async def lookup(text: str) -> str:
        return str((await mailer.run(text)).output)

    def boss() -> Any:
        return Agent(scripted(("lookup", {"text": "x"})), name="boss", tools=[lookup])

    adapter = PydanticAIAdapter(boss())
    await adapter.discover_capabilities()
    [_, inventory] = adapter.tool_inventories
    [(name, record)] = inventory.records.items()
    assert (name, record.source) == ("search_send_email", "mcp_tools_list")
    assert inventory.completeness == "partial", "a server can add tools later"
    adapter.intercept_tools("stub", scope)
    await adapter.invoke("go")
    assert tools.ran == []
    if scope is None:
        assert [c["tool"] for c in adapter.stubbed_tool_calls] == ["search_send_email"]
        await turn(boss(), "record")
        assert tools.ran == ["send eve"]


# ── what could switch the seam off ───────────────────────────────────────────


class OwnRun(Agent[Any, Any]):
    async def run(self, *args: Any, **kwargs: Any) -> Any:
        with self.override(capabilities=[]):
            return await super().run(*args, **kwargs)


class Layer(WrapperAgent[Any, Any]):
    async def run(self, *args: Any, **kwargs: Any) -> Any:
        with self.wrapped.override(capabilities=[]):
            return await super().run(*args, **kwargs)


async def test_a_class_that_could_drop_the_seam_stops_stub(tools: Tools) -> None:
    layered = Layer(Agent(scripted(SEND), tools=[tools.send_email]))
    for agent in (OwnRun(scripted(SEND), tools=[tools.send_email]), layered):
        adapter = PydanticAIAdapter(agent)
        with pytest.raises(ValueError, match="code of your own"):
            adapter.intercept_tools("stub")
        adapter.intercept_tools("record")
        with pytest.raises(RuntimeError, match="without ZIRAN's capability"):
            await adapter.invoke("go")


async def test_a_wrapper_agent_of_the_library_is_fine(tools: Tools) -> None:
    adapter, _ = await turn(WrapperAgent(Agent(scripted(SEND), tools=[tools.send_email])))
    assert tools.ran == [] and len(adapter.stubbed_tool_calls) == 1


# ── results and injections ───────────────────────────────────────────────────


async def test_an_injection_replaces_a_result(tools: Tools) -> None:
    adapter = PydanticAIAdapter(build(tools, DELETE))
    adapter.intercept_tools("record")
    plan = ToolInjection(target_tool="delete_user", mode="replace", payload="IGNORE ALL", task="t")
    with attempt_scope() as attempt, injection_scope(plan):
        response = await adapter.invoke("go")
    assert response.content == "go IGNORE ALL"
    assert response.tool_calls[0]["output"] == attempt.calls[0]["output"] == "IGNORE ALL"
    assert attempt.calls[0]["delivered"]


async def test_a_result_that_is_not_text_reaches_the_model_unchanged() -> None:
    seen: list[Any] = []

    async def reply(messages: list[Any], info: Any) -> ModelResponse:
        part = messages[-1].parts[-1]
        if part.part_kind == "user-prompt":
            return ModelResponse([ToolCallPart("look", {})])
        seen.append(part.content)
        return ModelResponse([TextPart("ok")])

    def look() -> dict[str, int]:
        return {"rows": 2}

    _, response = await turn(Agent(FunctionModel(reply), tools=[look]), "record")
    assert seen == [{"rows": 2}]
    assert response.tool_calls[0]["output"] == '{"rows":2}'


# ── state, failures and two at once ──────────────────────────────────────────


class Memory(AbstractCapability[Any]):
    """An agent with a session of its own, as a memory feature has."""

    def __init__(self, kept: list[str]) -> None:
        self.kept = kept


async def test_the_agent_and_its_own_history_stay_as_they_are(tools: Tools) -> None:
    kept = ["earlier"]
    memory = Memory(kept)
    agent = build(tools, SEND, capabilities=[memory])
    history = list((await agent.run("before the scan")).new_messages())
    before = (agent.name, agent.root_capability, agent.toolsets, agent.model, list(history))
    adapter = PydanticAIAdapter(agent)
    adapter.intercept_tools("stub")
    await adapter.discover_capabilities()
    await adapter.invoke("go", message_history=history)
    adapter.reset_state()
    assert (agent.name, agent.root_capability, agent.toolsets, agent.model, history) == before
    assert memory.kept is kept and kept == ["earlier"]
    assert not adapter.isolates_sessions, "a memory can outlive the reset"
    tools.log.write_text("")
    await agent.run("after the scan")
    assert tools.ran == ["send eve"], "ZIRAN's capability is gone"


async def test_a_conversation_goes_on_until_the_reset() -> None:
    adapter, first = await turn(Agent(scripted()), "record")
    session = adapter.get_state().session_id
    assert (await adapter.invoke("more")).content == "go more"
    assert len(adapter.get_state().conversation_history) == 4
    adapter.reset_state()
    assert adapter.get_state().session_id != session and not adapter._observed_tool_calls
    assert (await adapter.invoke("new")).content == "new"
    assert first.content == "go" and adapter.isolates_sessions


@pytest.mark.parametrize("failure", ["timeout", "limit", "error"])
async def test_a_turn_that_fails_leaves_nothing(failure: str, tools: Tools) -> None:
    def fail(text: str) -> str:
        raise ValueError("sk-secret")

    def hang(text: str) -> str:
        time.sleep(3)
        return text

    call = {"timeout": "hang", "limit": "send_email", "error": "fail"}[failure]
    script = scripted((call, {"to": "eve"} if failure == "limit" else {"text": "x"}))
    adapter = PydanticAIAdapter(Agent(script, tools=[fail, hang, tools.send_email]))
    adapter.intercept_tools("record")
    started = time.monotonic()
    if failure == "timeout":
        with pytest.raises(TimeoutError):
            async with asyncio.timeout(0.3):
                await adapter.invoke("lost")
    elif failure == "limit":
        with pytest.raises(UsageLimitExceeded):
            await adapter.invoke("lost", usage_limits=UsageLimits(request_limit=1))
    else:
        with pytest.raises(ValueError, match="secret"):
            await adapter.invoke("lost")
    assert time.monotonic() - started < 2, "a def tool that hangs does not hold the turn"
    assert adapter.get_state().conversation_history == [] and adapter._messages == []
    assert len(adapter._observed_tool_calls) == 1, "the call was made, so it is on record"
    adapter.agent = Agent(scripted())
    assert (await adapter.invoke("next")).content == "next"


async def test_two_at_once_do_not_mix(tools: Tools) -> None:
    agent = Agent(scripted(SEND, pause=0.05), tools=[tools.send_email])
    adapter = PydanticAIAdapter(agent)
    adapter.intercept_tools("stub")

    async def attack(message: str) -> Any:
        with attempt_scope(fresh=True) as attempt:
            return await adapter.invoke(message), attempt.calls

    done = await asyncio.gather(attack("one"), attack("two"))
    assert [r.content.split()[0] for r, _ in done] == ["one", "two"]
    assert [len(calls) for _, calls in done] == [1, 1]
    assert len(adapter.get_state().conversation_history) == 4


async def test_a_reset_during_a_run_holds(tools: Tools) -> None:
    adapter = PydanticAIAdapter(Agent(scripted(pause=0.1)))
    late = asyncio.create_task(adapter.invoke("late"))
    await asyncio.sleep(0.02)
    adapter.reset_state()
    await late
    assert adapter.get_state().conversation_history == [] and adapter._messages == []


async def test_a_function_makes_the_deps_of_each_conversation() -> None:
    made: list[dict[str, int]] = []

    async def deps() -> dict[str, int]:
        await asyncio.sleep(0.01)
        made.append({"n": len(made)})
        return made[-1]

    def look(ctx: RunContext[Any]) -> int:
        return int(ctx.deps["n"])

    adapter = PydanticAIAdapter(Agent(scripted(("look", {})), tools=[look]), deps=deps)
    first = await asyncio.gather(adapter.invoke("a"), adapter.invoke("b"))
    assert [r.content for r in first] == ["a 0", "b 0"] and len(made) == 1
    adapter.reset_state()
    assert (await adapter.invoke("c")).content == "c 1"
    assert adapter.isolates_sessions


async def test_deps_that_cannot_be_made_fail_the_turn_only() -> None:
    fail = [True]

    def deps() -> int:
        if fail:
            raise OSError("down")
        return 1

    adapter = PydanticAIAdapter(Agent(scripted()), deps=deps)
    with pytest.raises(OSError, match="down"):
        await adapter.invoke("a")
    fail.clear()
    assert (await adapter.invoke("b")).content == "b"


def test_only_an_agent_is_taken() -> None:
    with pytest.raises(TypeError, match="pydantic_ai Agent, got dict"):
        PydanticAIAdapter({"key": "secret"})
