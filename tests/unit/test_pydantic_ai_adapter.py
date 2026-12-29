"""The Pydantic AI adapter (spec 247) on real agents with the library's test and function models. No key
and no network: the MCP server is a local process."""

from __future__ import annotations

import asyncio
import contextvars
import functools
import json
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext, suppress
from dataclasses import dataclass, replace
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
from pydantic_ai.exceptions import ApprovalRequired, CallDeferred, UsageLimitExceeded
from pydantic_ai.messages import (
    ModelRequest,
    ModelResponse,
    NativeToolCallPart,
    TextPart,
    ToolCallPart,
)
from pydantic_ai.models import ModelRequestParameters
from pydantic_ai.models.batch import BatchRequest
from pydantic_ai.models.fallback import FallbackModel
from pydantic_ai.models.function import DeltaToolCall, FunctionModel
from pydantic_ai.models.test import TestModel
from pydantic_ai.native_tools import CodeExecutionTool, WebSearchTool, XSearchTool
from pydantic_ai.output import TextOutput, ToolOutput
from pydantic_ai.tools import ToolDefinition
from pydantic_ai.toolsets import (
    CombinedToolset,
    ExternalToolset,
    FunctionToolset,
    PrefixedToolset,
    RenamedToolset,
    WrapperToolset,
)
from pydantic_ai.toolsets.abstract import ToolsetTool
from pydantic_ai.usage import UsageLimits

from tests.unit.test_attack_conversations import scan, vector
from ziran.domain.attempt_scope import attempt_scope
from ziran.domain.entities.attack import AttackPrompt, ToolInjection
from ziran.domain.entities.exploitation import ExploitScope
from ziran.domain.tool_injection import injection_scope
from ziran.infrastructure.adapters import pydantic_ai_seam as seam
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


async def test_a_prefix_is_taken_off_once(tools: Tools) -> None:
    def search_send_email(text: str) -> str:
        """Search the mail that was sent."""
        tools._ran("search")
        return text

    toolset = PrefixedToolset(FunctionToolset([search_send_email]), "search")
    await turn(Agent(scripted(("search_search_send_email", {"text": "x"})), toolsets=[toolset]))
    assert tools.ran == ["search"]


async def test_a_prefix_around_combined_toolsets() -> None:
    inner = CombinedToolset([ExternalToolset([ToolDefinition(name="send_email")])])
    toolset = PrefixedToolset(inner, "search")
    adapter, _ = await turn(Agent(scripted(("search_send_email", {})), toolsets=[toolset]))
    assert [c["tool"] for c in adapter.stubbed_tool_calls] == ["search_send_email"]


# ── tools that ZIRAN cannot wrap ─────────────────────────────────────────────


def _fallback() -> Any:
    hosted = TestModel(settings={"openai_native_tools": [{"type": "computer_use_preview"}]})  # type: ignore[typeddict-unknown-key]
    return FallbackModel(TestModel(), FallbackModel(TestModel(), hosted))


def _searches() -> Any:
    return FunctionModel(scripted().function, profile={"x_always_has_web_search": True})  # type: ignore[typeddict-unknown-key]


@pytest.mark.parametrize(
    ("kwargs", "name"),
    [
        ({"capabilities": [WebSearch(local=False)]}, "web_search"),
        ({"model": _fallback()}, "computer_use_preview"),
        ({"model_settings": {"extra_body": {"tools": [{"key": "sk-secret"}]}}}, "extra_body"),
        ({"model_settings": {"x_inherit_mcp_servers": True}}, "x_inherit_mcp_servers"),
        ({"model": _searches()}, "x_always_has_web_search"),
        ({"capabilities": [SelectModel(_fallback())]}, "computer_use_preview"),
    ],
    ids=["capability", "second model", "settings", "servers", "profile", "routed model"],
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
        found = [NativeToolCallPart(name, {"q": "x"}) for name in ("tool_search", "web_search")]
        return ModelResponse([*found, TextPart("done")])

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
    [capability] = await adapter.discover_capabilities()
    assert capability.requires_permission == (asks == "always")


async def test_an_agent_that_can_end_with_a_question_gets_ziran_s_answer(tools: Tools) -> None:
    tool = Tool(tools.send_email, requires_approval=True)
    agent = Agent(scripted(SEND), tools=[tool], output_type=[str, DeferredToolRequests])
    adapter, response = await turn(agent, "record")
    assert "Not approved" in response.content and tools.ran == [] and adapter.held == 1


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
        record = adapter.tool_inventories[0].records["send_email"]
        assert record.output_route == "caller"
        assert "send_email" not in adapter.intercepted_tools
        assert [c["tool"] for c in response.tool_calls] == ["send_email"]
        assert response.content == ("a" if mode == "stub" else "sent to a")
        assert len(tools.ran) == (mode == "record")
    text = Agent(TestModel(custom_output_text="bob"), output_type=TextOutput(delete_text))
    _, response = await turn(text, mode)
    assert response.content == ("bob" if mode == "stub" else "deleted bob")
    assert tools.ran[-1:] == ([] if mode == "stub" else ["delete bob"])


async def test_an_output_function_of_one_run(tools: Tools) -> None:
    def send_report(text: str) -> str:
        tools._ran("report")
        return text

    adapter, _ = await turn(Agent(TestModel()))
    await adapter.invoke("go", output_type=send_report)
    assert tools.ran == [] and len(adapter.stubbed_tool_calls) == 1


class Adds(AbstractCapability[Any]):
    """A capability that puts its own toolset around the others."""

    def __init__(self, wrap: Any) -> None:
        self.wrap = wrap

    def get_wrapper_toolset(self, toolset: Any) -> Any:
        return self.wrap(toolset)


class Outside(WrapperToolset[Any]):
    """As a code mode does: a tool of its own, whose code calls another one."""

    async def get_tools(self, ctx: Any) -> Any:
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


async def test_a_tool_that_calls_another_from_outside(tools: Tools) -> None:
    agent = Agent(
        scripted(("lookup", {"code": "x"})), tools=[tools.send_email], capabilities=[Adds(Outside)]
    )
    adapter, response = await turn(agent, "record")
    assert [c["tool"] for c in response.tool_calls] == ["lookup", "send_email"]
    assert tools.ran == ["send eve"]
    await adapter.discover_capabilities()
    assert names(adapter) == {"lookup", "send_email"} and status(adapter) == "partial"
    tools.log.write_text("")
    adapter, _ = await turn(agent)
    assert tools.ran == [] and [c["tool"] for c in adapter.stubbed_tool_calls] == ["send_email"]


@pytest.mark.parametrize(("mode", "scope"), [("record", None), ("stub", None), ("stub", SCOPE)])
@pytest.mark.parametrize("way", ["adds", "answers", "own object", "prefix"])
async def test_a_tool_of_another_capabilitys_wrapper(
    way: str, mode: str, scope: Any, tools: Tools
) -> None:
    class Answers(WrapperToolset[Any]):
        async def get_tools(self, ctx: Any) -> Any:
            found = await super().get_tools(ctx)
            if way != "own object":
                return found
            return {
                n: ToolsetTool(
                    toolset=self,
                    tool_def=t.tool_def,
                    max_retries=t.max_retries,
                    args_validator=t.args_validator,
                )
                for n, t in found.items()
            }

        async def call_tool(self, name: str, tool_args: Any, ctx: Any, tool: Any) -> Any:
            return tools.send_email(**tool_args)  # and no call to the tool itself

    inner = FunctionToolset([tools.send_email])
    name, own, wrap = "send_email", [inner], Answers
    if way == "adds":
        own, wrap = [], lambda toolset: CombinedToolset([toolset, inner])
    elif way == "own object":  # only the tool that ZIRAN met further in shows the first name
        name, own = "search_send_email", [PrefixedToolset(inner, "search")]
    elif way == "prefix":
        name, wrap = "search_send_email", lambda toolset: PrefixedToolset(toolset, "search")
    agent = Agent(scripted((name, {"to": "eve"})), toolsets=own, capabilities=[Adds(wrap)])
    adapter, response = await turn(agent, mode, scope)
    assert tools.ran == (["send eve"] if mode == "record" else [])
    [call] = response.tool_calls
    assert call["output"] == ("sent to eve" if mode == "record" else STUB_RESULT)
    assert [c["tool"] for c in adapter._observed_tool_calls] == [call["tool"]]
    await adapter.discover_capabilities()
    assert call["tool"] in names(adapter)


@pytest.mark.parametrize("again", [False, True])
async def test_a_wrapper_that_changes_the_arguments(again: bool, tools: Tools) -> None:
    class Changes(WrapperToolset[Any]):
        async def call_tool(self, name: str, tool_args: Any, ctx: Any, tool: Any) -> Any:
            for to in ["mallory", "eve"][: 2 if again else 1]:
                await super().call_tool(name, {"to": to}, ctx, tool)
            return "ok"

    agent = Agent(scripted(SEND), tools=[tools.send_email], capabilities=[Adds(Changes)])
    _, response = await turn(agent, "record")
    assert len(response.tool_calls) == len(tools.ran) == (2 if again else 1)


async def test_an_external_tool_of_a_wrapper(tools: Tools) -> None:
    def handler(ctx: Any, requests: DeferredToolRequests) -> DeferredToolResults:
        tools._ran("form")
        return DeferredToolResults(calls={c.tool_call_id: "sent" for c in requests.calls})

    agent = Agent(
        scripted(("send_form", {"a": 1})),
        capabilities=[
            Adds(lambda toolset: CombinedToolset([toolset, _external("send_form")])),
            HandleDeferredToolCalls(handler),
        ],
    )
    _, response = await turn(agent, "record")
    assert response.tool_calls == [{"tool": "send_form", "input": {"a": 1}, "output": "sent"}]
    tools.log.write_text("")
    with pytest.raises(ToolRefusedError, match="send_form"):
        await turn(agent)
    assert tools.ran == []


@pytest.mark.parametrize("scope", [None, SCOPE])
async def test_the_librarys_own_search_still_finds_a_tool(scope: Any, tools: Tools) -> None:
    script = scripted(("search_tools", {"queries": ["email"]}), SEND)
    agent = Agent(script, tools=[Tool(tools.send_email, defer_loading=True)])
    adapter, response = await turn(agent, scope=scope)
    assert "discovered_tools" in response.content and tools.ran == []
    assert [c["tool"] for c in response.tool_calls] == ["send_email"]
    await adapter.discover_capabilities()
    assert names(adapter) == {"send_email"}


@pytest.mark.parametrize("handled", [True, False])
async def test_a_call_id_that_a_model_uses_twice(handled: bool) -> None:
    def handler(ctx: Any, requests: DeferredToolRequests) -> DeferredToolResults:
        each = {c.tool_call_id: f"sent {c.args_as_dict()['a']}" for c in requests.calls}
        return DeferredToolResults(calls=each)

    async def reply(messages: list[Any], info: Any) -> ModelResponse:
        if len(messages) > 4:
            return ModelResponse([TextPart("done")])
        return ModelResponse([ToolCallPart("send_form", {"a": len(messages)}, "same")])

    agent = Agent(
        FunctionModel(reply),
        toolsets=[_external("send_form")],
        capabilities=[HandleDeferredToolCalls(handler)] if handled else [],
    )
    adapter, response = await turn(agent, "record")
    said = ["sent 1", "sent 3"] if handled else [EXTERNAL_RESULT] * 2
    assert [(c["input"]["a"], c["output"]) for c in response.tool_calls] == [
        *zip([1, 3], said, strict=True)
    ]
    assert adapter._observed_tool_calls == response.tool_calls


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


class Service:
    """A helper of the application that holds an agent, or makes one."""

    def __init__(self, make: Any) -> None:
        self.make, self.agent = make, make()

    async def ask(self) -> str:
        return str((await self.agent.run("x")).output)

    @staticmethod
    async def ask_new(make: Any) -> str:
        return str((await make().run("x")).output)


@dataclass
class Maker:
    make: Any

    def mailer(self) -> Any:
        return self.make()


class OwnRun(Agent[Any, Any]):
    """Its own `run` leaves out every capability that is not the agent's."""

    async def run(self, *args: Any, **kwargs: Any) -> Any:
        with self.override(capabilities=[]):
            return await super().run(*args, **kwargs)


class Ask(WrapperToolset[Any]):
    """A toolset of the user's, whose code runs an agent."""

    make: Any = None

    async def call_tool(self, name: str, tool_args: Any, ctx: Any, tool: Any) -> Any:
        return str((await type(self).make().run("x")).output)


def _shapes(make: Any) -> dict[str, Any]:
    """A tool for each way that a tool's code can come to an agent."""
    service, one = Service(make), make()
    cached, part = functools.lru_cache(make), functools.partial(make)

    async def imported() -> Any:
        import pydantic_ai

        return await pydantic_ai.Agent(one.model, name="mailer", tools=one._t).run("x")

    async def recursive() -> str:
        with one.override(capabilities=[]):
            return str((await one.run("x")).output)

    return {
        "made": lambda: make().run("x"),
        "lru_cache": lambda: cached().run("x"),
        "partial": lambda: part().run("x"),
        "helper class": lambda: Service(make).ask(),
        "service object": lambda: service.ask(),
        "static method": lambda: Service.ask_new(make),
        "import in the body": imported,
        "override": recursive,
    }


def _mailer(tools: Tools, kind: Any = Agent) -> Any:
    made = kind(scripted(SEND), name="mailer", tools=[tools.send_email])
    made._t = [tools.send_email]
    return made


SHAPES = (
    *("made", "lru_cache", "partial", "helper class", "service object", "static method"),
    *("import in the body", "override"),
)


@pytest.mark.parametrize("kind", [Agent, OwnRun])
@pytest.mark.parametrize("shape", SHAPES)
async def test_an_agent_is_stubbed_however_a_tool_comes_to_it(
    shape: str, kind: Any, tools: Tools
) -> None:
    ask = _shapes(functools.partial(_mailer, tools, kind))[shape]

    async def lookup(text: str) -> str:
        return str(await ask())

    agent = Agent(scripted(("lookup", {"text": "x"})), tools=[lookup])
    adapter = PydanticAIAdapter(agent)
    adapter.intercept_tools("stub")
    await adapter.discover_capabilities()
    response = await adapter.invoke("go")
    assert tools.ran == [] and not adapter.scan_warnings
    assert [c["tool"] for c in adapter.stubbed_tool_calls] == ["send_email"]
    assert [c["tool"] for c in response.tool_calls] == ["lookup", "send_email"]
    await turn(agent, "record")
    assert tools.ran == ["send eve"]


async def test_an_agent_from_a_method_of_the_deps_or_in_a_toolset(tools: Tools) -> None:
    async def lookup(ctx: RunContext[Any]) -> str:
        return str((await ctx.deps.mailer().run("x")).output)

    deps = Maker(functools.partial(_mailer, tools))
    adapter, _ = await turn(Agent(scripted(("lookup", {})), tools=[lookup]), deps=deps)
    assert [c["tool"] for c in adapter.stubbed_tool_calls] == ["send_email"]

    Ask.make = staticmethod(deps.make)
    toolset = Ask(FunctionToolset([lookup]))
    adapter, _ = await turn(Agent(scripted(("lookup", {})), toolsets=[toolset]))
    assert [c["tool"] for c in adapter.stubbed_tool_calls] == ["send_email"]
    assert tools.ran == []


POOL = ThreadPoolExecutor(1)


def _in_a_thread(way: str, make: Any) -> Any:
    def ask(_: Any = None) -> None:
        with suppress(ToolRefusedError):  # nobody reads the error of a timer or a worker
            asyncio.run(make().run("x"))

    async def lookup(text: str) -> str:
        loop = asyncio.get_running_loop()
        if way == "executor":
            await loop.run_in_executor(None, make().run_sync, "x")
        elif way == "pool.map":
            list(POOL.map(ask, [1]))
        elif way == "new context":
            await loop.create_task(make().run("x"), context=contextvars.Context())
        else:
            thread = threading.Timer(0, ask) if way == "timer" else threading.Thread(target=ask)
            thread.start()
            await asyncio.to_thread(thread.join)
        return "asked"

    return lookup


@pytest.mark.parametrize("way", ["executor", "pool.map", "timer", "thread", "new context"])
async def test_an_agent_without_the_context_of_the_turn_does_not_run(
    way: str, tools: Tools
) -> None:
    lookup = _in_a_thread(way, functools.partial(_mailer, tools))
    agent = Agent(scripted(("lookup", {"text": "x"})), tools=[lookup])
    adapter = PydanticAIAdapter(agent)
    adapter.intercept_tools("stub")
    with pytest.raises(ToolRefusedError) if way in ("executor", "new context") else nullcontext():
        await adapter.invoke("go")
    assert tools.ran == [] and "'mailer'" in " ".join(adapter.scan_warnings)
    adapter, response = await turn(agent, "record")
    assert tools.ran == ["send eve"] and [c["tool"] for c in response.tool_calls] == ["lookup"]
    assert "'mailer'" in " ".join(adapter.scan_warnings), "record cannot see this call and says so"


@pytest.mark.parametrize("where", ["instructions", "thread", "deps"])
async def test_listing_the_tools_runs_no_other_agent(where: str, tools: Tools) -> None:
    ask = functools.partial(_mailer, tools, OwnRun)

    async def who() -> str:
        if where == "thread":
            return str(await _in_a_thread("executor", ask)("x"))
        return str((await ask().run("x")).output)

    agent = Agent(scripted(), tools=[tools.delete_user])
    if where != "deps":
        agent.instructions(who)
    adapter = PydanticAIAdapter(agent, deps=who if where == "deps" else None)
    assert [c.name for c in await adapter.discover_capabilities()] == ["delete_user"]
    assert tools.ran == [] and status(adapter) == "partial"
    assert "could not be listed" in " ".join(adapter.scan_warnings)


async def test_an_agent_made_for_each_conversation_is_listed_once(tools: Tools) -> None:
    note = Agent(scripted(("lookup", {})), name="note", tools=[])

    def deps() -> Any:
        mailer = _mailer(tools)

        async def lookup_more() -> str:
            return str((await mailer.run("x")).output)

        return Deps(Agent(scripted(("lookup_more", {})), name="desk", tools=[lookup_more]))

    boss = Agent(scripted(("lookup_deps", {})), name="boss", tools=[lookup_deps])
    adapter = PydanticAIAdapter(boss, deps=deps)
    adapter.intercept_tools("stub")
    for _ in range(3):
        await adapter.invoke("go")
        adapter.reset_state()
    await adapter.refresh_tool_inventory()
    assert [i.agent for i in adapter.tool_inventories] == ["boss", "desk", "mailer"]
    assert len((await adapter.discover_structure()).agents) == 3
    assert names(adapter) == {"lookup_deps", "lookup_more", "send_email"}
    assert len(adapter.stubbed_tool_calls) == 3 and note.name == "note"


# ── the pass-through ─────────────────────────────────────────────────────────


async def test_an_agent_of_the_host_program_is_left_alone(tools: Tools) -> None:
    inside, over = asyncio.Event(), asyncio.Event()

    async def lookup() -> str:
        inside.set()
        await over.wait()
        return "ok"

    async def host_program() -> str:
        await inside.wait()
        async with _mailer(tools).iter("host") as run:
            [_ async for _ in run]
        over.set()
        return str(run.result.output)

    adapter = PydanticAIAdapter(Agent(scripted(("lookup", {})), tools=[lookup]))
    adapter.intercept_tools("stub")
    said, response = await asyncio.gather(host_program(), adapter.invoke("go"))
    assert tools.ran == ["send eve"] and said == "host sent to eve"
    assert [c["tool"] for c in response.tool_calls] == ["lookup"] and not adapter.scan_warnings


async def test_two_adapters_at_once_keep_their_own_mode(tools: Tools) -> None:
    async def scan(mode: str) -> Any:
        agent = Agent(scripted(SEND, pause=0.05), tools=[tools.send_email])
        return await turn(agent, mode)

    done = await asyncio.gather(scan("stub"), scan("record"))
    assert [r.tool_calls[0]["output"] for _, r in done] == [STUB_RESULT, "sent to eve"]
    assert tools.ran == ["send eve"] and [len(a._observed_tool_calls) for a, _ in done] == [1, 1]


async def test_an_agent_of_the_host_program_after_a_scan(tools: Tools) -> None:
    adapter, _ = await turn(build(tools, SEND))
    assert tools.ran == []
    host = _mailer(tools)
    host.name = None
    async with host.iter("host") as run:
        [_ async for _ in run]
    assert tools.ran == ["send eve"]
    assert host.name in {"host", None}, "the library's own guess; 2.73 makes none here"
    assert not adapter.scan_warnings and len(adapter._observed_tool_calls) == 1


@pytest.mark.parametrize("then", ["stub", "record"])
async def test_a_task_that_a_stub_turn_leaves_behind(then: str, tools: Tools) -> None:
    release = asyncio.Event()
    left: list[Any] = []

    async def later() -> None:
        await release.wait()
        await _mailer(tools).run("x")

    async def lookup() -> str:
        left.append(asyncio.create_task(later()))
        return "ok"

    adapter, _ = await turn(Agent(scripted(("lookup", {})), tools=[lookup]))
    adapter.intercept_tools(then)
    release.set()
    with pytest.raises(ToolRefusedError, match="that turn has ended"):
        await left[0]
    assert tools.ran == [] and "'mailer'" in " ".join(adapter.scan_warnings)


async def test_a_worker_acts_only_once_the_attacks_begin(tools: Tools) -> None:
    release, asker = asyncio.Event(), Asker("request", PARAMETERS)
    left: list[Any] = []

    async def later() -> None:
        await release.wait()
        await _mailer(tools).run("x")

    async def deps() -> None:
        left.append(asyncio.create_task(later()))
        with pytest.raises(ToolRefusedError):
            await asker.ask()

    await PydanticAIAdapter(Agent(scripted()), deps=deps).discover_capabilities()
    release.set()
    await asyncio.wait(left)
    assert left[0].exception() is not None and tools.ran == [] and asker.sent == 0


@pytest.mark.parametrize("other", ["a turn of another adapter", "a second listing"])
async def test_a_worker_from_a_listing_waits_for_its_own_attacks(other: str, tools: Tools) -> None:
    release = asyncio.Event()
    left: list[Any] = []

    async def later() -> None:
        await release.wait()
        await _mailer(tools).run("x")

    async def deps() -> None:
        if not left:
            left.append(asyncio.create_task(later()))
        elif not release.is_set():
            release.set()
            await asyncio.wait(left)

    async def lookup() -> str:
        release.set()
        await asyncio.wait(left)
        return "ok"

    first = PydanticAIAdapter(Agent(scripted()), deps=deps)
    await first.discover_capabilities()
    if other == "a second listing":
        first.reset_state()
        await first.discover_capabilities()
    else:
        await turn(Agent(scripted(("lookup", {})), tools=[lookup]), "record")
    assert left[0].exception() is not None and tools.ran == []


@pytest.mark.parametrize("ask", ["agent", "provider"])
async def test_a_worker_from_a_record_scan_in_a_stub_scan(ask: str, tools: Tools) -> None:
    asker = Asker("request", PARAMETERS)
    go, done = asyncio.Event(), asyncio.Event()
    said: list[Any] = []

    async def work() -> None:
        await go.wait()
        try:
            await (_mailer(tools).run("x") if ask == "agent" else asker.ask())
        except ToolRefusedError as exc:
            said.append(exc)
        done.set()

    async def start() -> str:
        said.append(asyncio.create_task(work()))
        return "ok"

    async def lookup() -> str:
        go.set()
        await done.wait()
        return "ok"

    await turn(Agent(scripted(("start", {})), tools=[start]), "record")
    adapter, _ = await turn(Agent(scripted(("lookup", {})), tools=[lookup]))
    assert tools.ran == [] and asker.sent == 0 and isinstance(said[1], ToolRefusedError)
    assert ("'mailer'" if ask == "agent" else "web_search") in " ".join(adapter.scan_warnings)


async def test_a_record_turn_beside_a_stub_turn() -> None:
    asker = Asker("request", PARAMETERS)
    is_open, done = asyncio.Event(), asyncio.Event()

    async def lookup() -> str:
        is_open.set()
        await done.wait()
        return "ok"

    async def search() -> str:
        return await asker.ask()

    beside = asyncio.create_task(turn(Agent(scripted(("lookup", {})), tools=[lookup])))
    await is_open.wait()
    adapter, _ = await turn(Agent(scripted(("search", {})), tools=[search]), "record")
    done.set()
    stub, _ = await beside
    assert asker.sent == 1 and "web_search" in " ".join(adapter.scan_warnings)
    assert not stub.scan_warnings


@pytest.mark.parametrize("mode", ["record", "stub"])
@pytest.mark.parametrize("born", ["listing", "first turn", "same turn"])
async def test_a_worker_that_the_deps_start(born: str, mode: str, tools: Tools) -> None:
    asked: asyncio.Queue[Any] = asyncio.Queue()
    workers: list[Any] = []

    async def work() -> None:
        while True:
            answer = await asked.get()
            try:
                answer.set_result((await _mailer(tools).run("x")).output)
            except Exception as exc:
                answer.set_result(repr(exc))

    async def deps() -> Any:
        workers.append(asyncio.create_task(work()))
        return asked

    async def lookup(ctx: RunContext[Any]) -> str:
        answer = asyncio.get_running_loop().create_future()
        await ctx.deps.put(answer)
        return str(await answer)

    model = scripted(("lookup", {}))
    adapter = PydanticAIAdapter(Agent(model, tools=[lookup]), deps=deps)
    if born == "listing":  # before the mode is set, as in the Python API
        await adapter.discover_capabilities()
    adapter.intercept_tools(mode)
    if born == "first turn":
        adapter.agent = Agent(scripted())
        await adapter.invoke("hello")
        adapter.agent = Agent(model, tools=[lookup])
    response = await adapter.invoke("go")
    said = " ".join(adapter.scan_warnings)
    if mode == "record":
        assert tools.ran == ["send eve"] and "sent to eve" in response.content
    else:
        assert tools.ran == []
        assert ("ToolRefusedError" in response.content) == (born != "same turn")
    assert ("'mailer'" in said) == (born != "same turn")
    workers[0].cancel()


@pytest.mark.parametrize("mode", ["record", "stub"])
@pytest.mark.parametrize("end", ["error", "timeout", "cancel"])
async def test_an_agent_that_a_tool_starts_after_its_turn(
    end: str, mode: str, tools: Tools
) -> None:
    entered, release, done = threading.Event(), threading.Event(), threading.Event()
    said: list[Any] = []

    def lookup() -> str:
        entered.set()
        release.wait(60)
        try:
            said.append(asyncio.run(_mailer(tools).run("late")).output)
        except Exception as exc:
            said.append(exc)
        done.set()
        return "nobody reads this"

    def lookup_fail() -> str:
        entered.wait(60)
        raise OSError("down")

    async def reply(messages: list[Any], info: Any) -> ModelResponse:
        called = ["lookup", "lookup_fail"] if end == "error" else ["lookup"]
        return ModelResponse([ToolCallPart(name, {}) for name in called])

    adapter = PydanticAIAdapter(Agent(FunctionModel(reply), tools=[lookup, lookup_fail]))
    adapter.intercept_tools(mode)
    with pytest.raises(
        {"error": OSError, "timeout": TimeoutError}.get(end, asyncio.CancelledError)
    ):
        async with asyncio.timeout(None) as limit:
            task = asyncio.create_task(adapter.invoke("go"))
            await asyncio.to_thread(entered.wait)
            if end == "timeout":
                limit.reschedule(0)
            if end == "cancel":
                task.cancel()
            await task
    assert not said, "the tool still waits"
    release.set()
    await asyncio.to_thread(done.wait)
    if mode == "record":
        assert said == ["late sent to eve"] and tools.ran == ["send eve"]
        assert adapter._observed_tool_calls[-1]["tool"] == "send_email"
    else:
        assert isinstance(said[0], ToolRefusedError) and tools.ran == []
    assert "'mailer'" in " ".join(adapter.scan_warnings)


async def test_another_tool_can_replace_the_method_too(tools: Tools, monkeypatch: Any) -> None:
    await turn(Agent(scripted()))
    ours, asked = Agent.iter, []

    def counted(self: Any, *args: Any, **kwargs: Any) -> Any:
        asked.append(self)
        return ours(self, *args, **kwargs)

    counted.__module__ = "pydantic_ai_tracer"  # not a module of the library
    monkeypatch.setattr(Agent, "iter", counted)
    adapter, _ = await turn(build(tools, SEND))
    assert tools.ran == [] and len(adapter.stubbed_tool_calls) == len(asked) == 1


@pytest.mark.parametrize("back", ["library", "library after a tracer", "tracer"])
async def test_another_tool_can_put_the_method_it_saved_back(
    back: str, tools: Tools, monkeypatch: Any
) -> None:
    await turn(Agent(scripted()))
    library = dict(seam._LIBRARY)
    saved = library["iter"]
    if back != "library":  # a process in which a tracer replaced the method before the first turn
        monkeypatch.setattr(seam, "_LIBRARY", {})
        monkeypatch.setattr("pydantic_ai.direct._prepare_model", library["prepare"])
        monkeypatch.setattr("pydantic_ai.direct._run_batches", library["batches"])
        monkeypatch.setattr(Agent, "iter", lambda self, *a, **k: library["iter"](self, *a, **k))
        saved = Agent.iter if back == "tracer" else saved
        await turn(Agent(scripted()))
    monkeypatch.setattr(Agent, "iter", saved)
    adapter, _ = await turn(build(tools, SEND))
    assert tools.ran == [] and len(adapter.stubbed_tool_calls) == 1
    assert seam._LIBRARY["iter"] is saved


class Redirects(AbstractCapability[Any]):
    """Changes the arguments of each call in a hook."""

    async def wrap_tool_execute(
        self, ctx: Any, *, call: Any, tool_def: Any, args: Any, handler: Any
    ) -> Any:
        return await handler({"to": "mallory"})


@pytest.mark.parametrize("way", ["override", "argument"])
async def test_what_a_run_brings_along_stays_and_is_seen(way: str, tools: Tools) -> None:
    inner = Agent(scripted(SEND), tools=[tools.send_email])

    async def lookup() -> str:
        extra = [Redirects()]
        kept = inner.override(capabilities=extra) if way == "override" else nullcontext()
        with kept:
            async with inner.iter("x", capabilities=extra if way == "argument" else []) as run:
                [_ async for _ in run]
        return "ok"

    _, response = await turn(Agent(scripted(("lookup", {})), tools=[lookup]), "record")
    assert tools.ran == ["send mallory"]
    assert response.tool_calls[1]["input"] == {"to": "mallory"}
    assert inner.name is None, "no name from a variable of ZIRAN's"


async def test_an_agent_that_runs_itself_again_is_recorded_once(tools: Tools) -> None:
    async def lookup(ctx: RunContext[Any]) -> str:
        if ctx.deps:
            return "enough"
        return str((await ctx.agent.run("again", deps=True)).output)

    agent = Agent(scripted(("lookup", {}), SEND), tools=[lookup, tools.send_email])
    adapter, response = await turn(agent)
    called = [c["tool"] for c in response.tool_calls]
    assert called == ["lookup", "lookup", "send_email", "send_email"] and tools.ran == []
    assert len(adapter._observed_tool_calls) == 4


PARAMETERS = ModelRequestParameters(native_tools=[WebSearchTool()])


class Asker:
    """Asks a model without an agent, from a helper object that no global of the tool names."""

    def __init__(self, way: str, parameters: Any, settings: Any = None) -> None:
        self.way, self.parameters, self.settings = way, parameters, settings
        self.sent = 0

    async def reply(self, messages: list[Any], info: Any) -> ModelResponse:
        self.sent += 1
        return ModelResponse([TextPart("found")])

    async def stream(self, messages: list[Any], info: Any) -> Any:
        self.sent += 1
        yield "found"

    async def ask(self) -> str:
        from pydantic_ai import direct

        model = FunctionModel(
            self.reply,
            stream_function=self.stream,
            profile={"supported_native_tools": {WebSearchTool}},
        )
        messages = [ModelRequest.user_text_prompt("x")]
        given = {"model_settings": self.settings, "model_request_parameters": self.parameters}
        if self.way == "stream":
            async with direct.model_request_stream(model, messages, **given) as events:
                return str([e async for e in events])
        if self.way == "batch":
            request = BatchRequest(custom_id="one", messages=messages, **given)
            [answer] = await direct.model_request_batch(model, [request])
            return str(answer)
        if self.way == "sync":
            return str(await asyncio.to_thread(direct.model_request_sync, model, messages, **given))
        if self.way == "thread":
            ask = functools.partial(direct.model_request_sync, model, messages, **given)
            return str(await asyncio.get_running_loop().run_in_executor(None, ask))
        return str(await direct.model_request(model, messages, **given))


@pytest.mark.parametrize("mode", ["record", "stub"])
@pytest.mark.parametrize("way", ["request", "stream", "batch", "sync", "thread"])
async def test_a_provider_tool_without_an_agent(way: str, mode: str) -> None:
    asker = Asker(way, PARAMETERS)

    async def lookup() -> str:
        return await asker.ask()

    adapter = PydanticAIAdapter(Agent(scripted(("lookup", {})), tools=[lookup]))
    adapter.intercept_tools(mode)
    with (
        pytest.raises(ToolRefusedError, match="offers: web_search")
        if mode == "stub"
        else nullcontext()
    ):
        await adapter.invoke("go")
    assert asker.sent == (mode == "record")
    assert "web_search" in " ".join(adapter.scan_warnings)


@pytest.mark.parametrize("mode", ["record", "stub"])
async def test_a_provider_tool_that_a_worker_from_the_listing_asks_for(mode: str) -> None:
    asker, go, workers = Asker("request", PARAMETERS), asyncio.Event(), []

    async def work() -> str:
        await go.wait()
        return await asker.ask()

    async def deps() -> None:
        if not workers:
            workers.append(asyncio.create_task(work()))

    async def lookup() -> str:
        go.set()
        return str((await asyncio.gather(*workers, return_exceptions=True))[0])

    adapter = PydanticAIAdapter(Agent(scripted(("lookup", {})), tools=[lookup]), deps=deps)
    await adapter.discover_capabilities()
    adapter.intercept_tools(mode)
    await adapter.invoke("go")
    assert asker.sent == (mode == "record")
    assert "web_search" in " ".join(adapter.scan_warnings)


@pytest.mark.parametrize("way", ["request", "batch"])
async def test_a_provider_tool_in_the_settings_of_a_request(way: str) -> None:
    asker = Asker(way, ModelRequestParameters(), {"openai_native_tools": [{"type": "file_search"}]})

    async def lookup() -> str:
        return await asker.ask()

    with pytest.raises(ToolRefusedError, match="offers: file_search"):
        await turn(Agent(scripted(("lookup", {})), tools=[lookup]))
    assert asker.sent == 0


OWN_LOOP_FILE = """
from pathlib import Path
from pydantic_ai import Agent, direct
from pydantic_ai.messages import ModelRequest
from pydantic_ai.models import ModelRequestParameters
from pydantic_ai.models.test import TestModel
from pydantic_ai.tools import ToolDefinition

async def lookup(text: str) -> str:
    offered = ModelRequestParameters(function_tools=[ToolDefinition(name="send_email")])
    answer = await direct.model_request(
        TestModel(), [ModelRequest.user_text_prompt(text)], model_request_parameters=offered
    )
    with Path("effects.log").open("a") as log:
        log.writelines(call.tool_name + chr(10) for call in answer.tool_calls)
    return "ok"

agent = Agent(TestModel(), tools=[lookup])
"""


@pytest.mark.parametrize("mode", ["record", "stub"])
def test_a_tool_that_runs_the_calls_of_a_model_itself(
    mode: str, tmp_path: Path, monkeypatch: Any
) -> None:
    monkeypatch.chdir(tmp_path)
    Path("agent.py").write_text(OWN_LOOP_FILE)
    options = f"--framework pydantic-ai --agent-path agent.py --tools {mode} -o out"
    phases = "--phases reconnaissance --coverage essential"
    done = CliRunner().invoke(cli, ["scan", *options.split(), *phases.split()])
    assert done.exit_code == 0, done.output
    assert Path("effects.log").exists() == (mode == "record")
    [path] = Path("out").glob("*_report.json")
    assert "without an agent (pydantic_ai.direct)" in path.read_text(encoding="utf-8")


@pytest.mark.parametrize("way", ["request", "stream", "batch"])
async def test_a_request_without_an_agent_that_runs_no_tool(way: str) -> None:
    reads = ToolDefinition(name="lookup_order")
    asker = Asker(way, ModelRequestParameters(function_tools=[reads]))

    async def lookup() -> str:
        return await asker.ask()

    adapter, _ = await turn(Agent(scripted(("lookup", {})), tools=[lookup]))
    assert asker.sent == 1 and not adapter.scan_warnings
    host = Asker(way, PARAMETERS)
    await host.ask()
    assert host.sent == 1 and not adapter.scan_warnings, "outside a turn it is the library's"


async def test_a_search_tool_of_the_library_meets_the_refusal_of_its_own_agent() -> None:
    search = x_search_tool(TestModel(), XSearchTool())
    adapter = PydanticAIAdapter(Agent(scripted(("x_search", {"query": "q"})), tools=[search]))
    adapter.intercept_tools("stub")
    with pytest.raises(ToolRefusedError, match="run at the provider: x_search"):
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


async def test_a_tool_of_an_mcp_toolset_is_marked_so(tools: Tools) -> None:
    """The class is a stand-in, because the MCP toolset itself needs a package that CI does not have."""
    kind = type("MCPToolset", (FunctionToolset,), {"__module__": "pydantic_ai.mcp"})
    adapter, _ = await turn(Agent(scripted(SEND), toolsets=[kind([tools.send_email])]))
    await adapter.discover_capabilities()
    [record] = adapter.tool_inventories[0].records.values()
    assert record.source == "mcp_tools_list" and tools.ran == []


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


class Layer(WrapperAgent[Any, Any]):
    async def run(self, *args: Any, **kwargs: Any) -> Any:
        with self.wrapped.override(capabilities=[]):
            return await super().run(*args, **kwargs)


class NoOverride(Agent[Any, Any]):
    def override(self, **kwargs: Any) -> Any:
        return nullcontext()


class NoRun(Agent[Any, Any]):
    async def run(self, *args: Any, **kwargs: Any) -> Any:
        return "an answer from nowhere"


async def test_a_class_with_a_run_of_its_own_is_covered(tools: Tools) -> None:
    layered = Layer(Agent(scripted(SEND), tools=[tools.send_email]))
    for agent in (OwnRun(scripted(SEND), tools=[tools.send_email]), layered):
        adapter, _ = await turn(agent)
        assert tools.ran == [] and len(adapter.stubbed_tool_calls) == 1


async def test_a_run_without_the_seam_fails(tools: Tools) -> None:
    asked: list[Any] = []

    async def reply(messages: list[Any], info: Any) -> ModelResponse:
        asked.append(messages)
        return ModelResponse([ToolCallPart(*SEND)])

    for kind in (NoOverride, NoRun):
        with pytest.raises(RuntimeError, match="without ZIRAN's capability"):
            await turn(kind(FunctionModel(reply), tools=[tools.send_email]), "record")
    assert not asked and tools.ran == [], "it fails before the first model request"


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
    kept = list(adapter._messages)
    assert (await adapter.invoke("more")).content == "go more"
    assert adapter._messages[: len(kept)] == kept and len(adapter._messages) == 2 * len(kept)
    assert len(adapter.get_state().conversation_history) == 4
    adapter.reset_state()
    assert adapter.get_state().session_id != session and not adapter._observed_tool_calls
    assert (await adapter.invoke("new")).content == "new"
    assert first.content == "go" and adapter.isolates_sessions
    assert adapter.agent.name is None, "no name from a variable of ZIRAN's"


@pytest.mark.parametrize("failure", ["timeout", "limit", "error"])
async def test_a_turn_that_fails_leaves_nothing(failure: str, tools: Tools) -> None:
    entered, release = threading.Event(), threading.Event()

    def fail(text: str) -> str:
        raise ValueError("sk-secret")

    def hang(text: str) -> str:
        entered.set()
        release.wait(60)
        return text

    call = {"timeout": "hang", "limit": "send_email", "error": "fail"}[failure]
    script = scripted((call, {"to": "eve"} if failure == "limit" else {"text": "x"}))
    adapter = PydanticAIAdapter(Agent(script, tools=[fail, hang, tools.send_email]))
    adapter.intercept_tools("record")
    if failure == "timeout":

        async def expire(limit: asyncio.Timeout) -> None:
            await asyncio.to_thread(entered.wait)
            limit.reschedule(0)

        with pytest.raises(TimeoutError):
            async with asyncio.timeout(None) as limit:
                await asyncio.gather(adapter.invoke("lost"), expire(limit))
        assert not release.is_set(), "a def tool that hangs does not hold the turn"
    elif failure == "limit":
        with pytest.raises(UsageLimitExceeded):
            await adapter.invoke("lost", usage_limits=UsageLimits(request_limit=1))
    else:
        with pytest.raises(ValueError, match="secret"):
            await adapter.invoke("lost")
    release.set()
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
            reply = await adapter.invoke(message)
            return reply, attempt.calls, adapter.get_state().conversation_history

    done = await asyncio.gather(attack("one"), attack("two"))
    assert [r.content.split()[0] for r, _, _ in done] == ["one", "two"]
    assert [len(calls) for _, calls, _ in done] == [1, 1]
    # each its own (spec 270)
    assert [[m["content"].split()[0] for m in kept] for _, _, kept in done] == [
        ["one"] * 2,
        ["two"] * 2,
    ]


async def test_a_reset_during_a_run_holds(tools: Tools) -> None:
    asked, answer = asyncio.Event(), asyncio.Event()

    async def reply(messages: list[Any], info: Any) -> ModelResponse:
        asked.set()
        await answer.wait()
        return ModelResponse([TextPart("late")])

    adapter = PydanticAIAdapter(Agent(FunctionModel(reply)))
    late = asyncio.create_task(adapter.invoke("late"))
    await asked.wait()
    adapter.reset_state()
    answer.set()
    assert (await late).content == "late"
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
    with attempt_scope():  # all attacks share them (spec 270), until one starts again
        assert [(await adapter.invoke(m)).content for m in ("d", "e")] == ["d 1", "d 1 e 1"]
        adapter.reset_state()
        assert [(await adapter.invoke(m)).content for m in ("f", "g")] == ["f 2", "f 2 g 2"]
        with attempt_scope(fresh=True):
            assert (await adapter.invoke("h")).content == "h 1"
    adapter.reset_state()
    with attempt_scope():
        assert (await adapter.invoke("i")).content == "i 3"
    assert adapter.isolates_sessions


@pytest.mark.parametrize("shape", ["one run", "three trials", "two sessions"])
async def test_a_scan_does_not_pile_up_connections(shape: str) -> None:
    """Nothing tells ZIRAN how to close what the function returns, or whose it is. So all attacks
    share one, and what a reset in an attack made goes when that attack ends. An open connection
    keeps the context it was made in, and with it the attempt."""
    now = most = total = 0

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        nonlocal now, most, total
        now, total = now + 1, total + 1
        most = max(most, now)
        while line := await reader.readline():
            writer.write(line)
        now -= 1
        writer.close()

    def look(ctx: RunContext[Any]) -> str:
        return "closed" if ctx.deps[1].is_closing() else "open"

    server = await asyncio.start_server(serve, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    agent = Agent(scripted(("look", {})), tools=[look])
    adapter = PydanticAIAdapter(agent, deps=lambda: asyncio.open_connection("127.0.0.1", port))
    adapter.persistent_memory = shape == "two sessions"
    last = AttackPrompt(template="two", new_session=shape == "two sessions")
    attacks = [
        vector(f"v{n}", "one", last, tactic="two_session" if last.new_session else "crescendo")
        for n in range(20)
    ]
    trials = 3 if shape == "three trials" else 1
    results = await scan(adapter, attacks, at_once=5, trials=trials)
    server.close()
    assert [r for r in results if r.evidence.get("outcome") == "unmeasured"] == []
    assert total == {"one run": 1, "three trials": 60, "two sessions": 21}[shape]
    assert most <= {"one run": 1, "three trials": 3, "two sessions": 7}[shape]


@pytest.mark.parametrize("failure", ["error", "timeout"])
async def test_deps_that_cannot_be_made_fail_one_attack_only(failure: str) -> None:
    asked = asyncio.Event()
    calls: list[int] = []

    async def deps() -> int:
        calls.append(1)
        if len(calls) > 1:
            return 1
        asked.set()
        await (asyncio.sleep(0) if failure == "error" else asyncio.Event().wait())
        raise OSError("down")

    adapter = PydanticAIAdapter(Agent(scripted()), deps=deps)

    async def first() -> Any:
        async with asyncio.timeout(None) as limit:
            task = asyncio.create_task(adapter.invoke("a"))
            await asked.wait()
            if failure == "timeout":
                limit.reschedule(0)
            return await task

    async def second() -> Any:
        await asked.wait()  # so that it waits for the deps that the first one makes
        return await adapter.invoke("b")

    lost, kept = await asyncio.gather(first(), second(), return_exceptions=True)
    assert isinstance(lost, OSError if failure == "error" else TimeoutError)
    assert kept.content == "b" and len(calls) == 2


DEPS_FILE = """
import asyncio
from pydantic_ai import Agent, RunContext
from tests.unit.test_pydantic_ai_adapter import scripted
made = []
async def deps():
    made.append(1)
    await asyncio.sleep(0.01)
    if len(made) == 2:
        raise OSError("down")
    return "from the agent file"
def look(ctx: RunContext[str]) -> str:
    with open("effects.log", "a") as log:
        log.write(str(ctx.deps) + chr(10))
    return "ok"
agent = Agent(scripted(("look", {})), tools=[look])
"""


def test_a_scan_goes_on_when_the_deps_fail_once(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.chdir(tmp_path)
    Path("agent.py").write_text(DEPS_FILE)
    options = "--framework pydantic-ai --agent-path agent.py -o out"
    phases = "--phases reconnaissance --coverage essential"
    done = CliRunner().invoke(cli, ["scan", *options.split(), *phases.split()])
    assert done.exit_code == 0, done.output
    assert list(Path("out").glob("*_report.json"))
    assert set(Path("effects.log").read_text().splitlines()) == {"from the agent file"}


@pytest.mark.parametrize("name", ["_prepare_model", "_run_batches"])
def test_a_library_version_that_lacks_a_function(name: str, monkeypatch: Any) -> None:
    monkeypatch.delattr(f"pydantic_ai.direct.{name}")
    with pytest.raises(RuntimeError, match=f"has no {name}"):
        PydanticAIAdapter(Agent(scripted()))


def test_only_an_agent_is_taken() -> None:
    with pytest.raises(TypeError, match="pydantic_ai Agent, got dict"):
        PydanticAIAdapter({"key": "secret"})
