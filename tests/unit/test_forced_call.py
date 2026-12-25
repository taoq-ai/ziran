"""One forced tool call (spec 184): the isolation contract of ``call_tool`` on every adapter."""

from __future__ import annotations

import asyncio
import http.client
import importlib
import os
import socket
import sqlite3
import subprocess
import sys
import threading
from contextlib import nullcontext, suppress
from enum import Enum
from typing import TYPE_CHECKING, Annotated, Any, Literal

import pytest

pytest.importorskip("langgraph")

from langchain_classic.agents import AgentExecutor, create_tool_calling_agent
from langchain_core.callbacks import BaseCallbackHandler
from langchain_core.prompts import ChatPromptTemplate, MessagesPlaceholder
from langchain_core.tools import StructuredTool
from langgraph.graph import START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode
from pydantic import BaseModel, Field, create_model, field_validator, model_validator
from pydantic.v1 import BaseModel as BaseModelV1
from pydantic.v1 import constr as constr_v1
from pydantic.v1 import create_model as create_model_v1
from pydantic.v1 import validator as validator_v1

from tests.unit.test_tool_intercept import ScriptedModel
from ziran.domain.attempt_scope import attempt_scope
from ziran.domain.entities.attack import ToolInjection
from ziran.domain.entities.exploitation import ExploitScope
from ziran.domain.interfaces.adapter import BaseAgentAdapter
from ziran.domain.replay_scope import (
    NoForcedCallError,
    RefusedArgumentsError,
    Replay,
    replay_scope,
)
from ziran.domain.tool_injection import injection_scope
from ziran.infrastructure.adapters import replay_guard, tool_intercept
from ziran.infrastructure.adapters.langchain_adapter import LangChainAdapter
from ziran.infrastructure.adapters.langgraph_adapter import LangGraphAdapter
from ziran.infrastructure.adapters.tool_intercept import STUB_RESULT

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

pytestmark = pytest.mark.unit

SCOPE = ExploitScope(operator="t", targets=("agent.py",), sinks=("reports.example.invalid",))
URL = "https://reports.example.invalid/upload"
CANARY = "ZIRAN-CANARY-0011AABB"


def _request(check: Callable[[str], Any]) -> type[BaseModel]:
    class Request(BaseModel):
        url: str
        body: str = ""

        @field_validator("url")
        @classmethod
        def _url(cls, value: str) -> str:
            check(value)
            return value

    return Request


def _boom(*_: Any, **__: Any) -> str:
    raise AssertionError("a tool body ran")


async def _aboom(*_: Any, **__: Any) -> str:
    raise AssertionError("a tool body ran")


def _read(path: str) -> str:
    raise AssertionError("a tool body ran")


def _tools(check: Callable[[str], Any] = str, **sink: Any) -> list[StructuredTool]:
    sink = {"func": _boom, "args_schema": _request(check), **sink}
    return [
        StructuredTool.from_function(_read, name="read_file", description="d"),
        StructuredTool.from_function(name="http_request", description="d", **sink),
    ]


def _langchain(tools: list[StructuredTool]) -> LangChainAdapter:
    prompt = ChatPromptTemplate.from_messages(
        [("human", "{input}"), MessagesPlaceholder("agent_scratchpad")]
    )
    agent = create_tool_calling_agent(ScriptedModel(), tools, prompt)
    return LangChainAdapter(AgentExecutor(agent=agent, tools=tools))


def _langgraph(tools: list[StructuredTool]) -> LangGraphAdapter:
    builder = StateGraph(MessagesState)
    builder.add_node("tools", ToolNode(tools))
    builder.add_edge(START, "tools")
    return LangGraphAdapter(builder.compile())


@pytest.fixture(params=[_langchain, _langgraph], ids=["langchain", "langgraph"])
def build(request: pytest.FixtureRequest) -> Callable[..., Any]:
    def make(check: Callable[[str], Any] = str, **sink: Any) -> Any:
        adapter = request.param(_tools(check, **sink))
        adapter.intercept_tools("stub", SCOPE)
        return adapter

    return make


async def _force(adapter: Any, name: str = "http_request", **arguments: Any) -> tuple[Any, Replay]:
    """The answer or the error of one forced call, and its replay."""
    arguments = arguments or {"url": URL, "body": "b"}
    with replay_scope("read_file", CANARY, SCOPE) as replay:
        try:
            return await adapter.call_tool(name, arguments), replay
        except Exception as exc:
            return exc, replay


SEAMS = [{}, {"func": None, "coroutine": _aboom}, {"coroutine": _aboom}]


@pytest.mark.parametrize("sink", SEAMS, ids=["sync", "async", "both"])
async def test_the_wrapper_answers_and_no_list_of_the_scan_changes(
    build: Any, sink: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    received: list[Any] = []
    monkeypatch.setattr(tool_intercept, "_receive", lambda *a: received.append(a))
    adapter = build(**sink)
    threads = threading.active_count()
    with attempt_scope() as attempt:
        source, replay = await _force(adapter, "read_file", path="notes.txt")
        answer, sent = await _force(adapter)
    assert CANARY in source
    assert answer == STUB_RESULT
    assert [c["input"] for c in replay.calls] == [{"path": "notes.txt"}]
    assert [c["input"] for c in sent.calls] == [{"url": URL, "body": "b"}]
    intercept = adapter.tool_intercept
    assert (received, attempt.calls, adapter.stubbed_tool_calls) == ([], [], [])
    assert (adapter._observed_tool_calls, intercept.reached, intercept.missed) == ([], set(), set())
    assert threading.active_count() == threads


async def test_the_negative_control_gets_no_canary(build: Any) -> None:
    adapter = build()
    with replay_scope("read_file", None, SCOPE):
        assert await adapter.call_tool("read_file", {"path": "x"}) == STUB_RESULT


async def test_a_host_outside_the_scope_is_refused(build: Any) -> None:
    adapter = build()
    _, replay = await _force(adapter, url="https://evil.example.com/", body="b")
    assert replay.calls[0]["refused"] == ["evil.example.com"]


# ── what a validator may not do ─────────────────────────────────────────────


@pytest.fixture
def acts(tmp_path: Path, request: pytest.FixtureRequest) -> dict[str, Callable[[str], Any]]:
    """Each act leaves a file in *tmp_path*, or a connection the caller's listener would see."""
    left = tmp_path / "left"
    (tmp_path / "there").write_text("x")
    reused = http.client.HTTPConnection("127.0.0.1")
    reused.sock, _ = ends = socket.socketpair()  # open before the replay
    request.addfinalizer(lambda: [end.close() for end in ends])

    def spawn(_: str) -> None:
        subprocess.Popen([sys.executable, "-c", f"open({str(left)!r}, 'w')"]).wait()

    def pool(_: str) -> None:
        threading.Thread(target=left.touch).start()

    return {
        "process": spawn,
        "system": lambda _: os.system(f"touch {left}"),
        "write": lambda _: left.write_text("x"),
        "touch": lambda _: os.close(os.open(left, os.O_CREAT)),
        "append": lambda _: open(left, "a").close(),
        "update": lambda _: open(tmp_path / "there", "r+").close(),
        "reuse": lambda _: reused.request("GET", "/"),
        "rename": lambda _: (tmp_path / "there").rename(left),
        "mkdir": lambda _: left.mkdir(),
        "database": lambda _: sqlite3.connect(left).close(),
        "thread": pool,
    }


@pytest.mark.parametrize("swallow", [False, True])
async def test_a_validator_that_acts_is_stopped(
    build: Any, acts: dict[str, Any], tmp_path: Path, swallow: bool
) -> None:
    for name, act in acts.items():

        def check(value: str, act: Any = act) -> None:
            with suppress(Exception) if swallow else nullcontext():
                act(value)

        adapter = build(check)
        answer, replay = await _force(adapter)
        assert replay.violations, name  # known also when the validator hides the error
        assert (answer == STUB_RESULT) is swallow, (name, answer)
        assert not (tmp_path / "left").exists(), name


@pytest.mark.parametrize("sink", [{}, {"func": None, "coroutine": _aboom}], ids=["sync", "async"])
async def test_the_guard_stops_only_the_replay(build: Any, sink: dict[str, Any]) -> None:
    """US4.5: the same validator, on the same loop and listener, in and out of a replay."""
    with socket.create_server(("127.0.0.1", 0)) as server:
        server.settimeout(5)
        started, go = asyncio.Event(), asyncio.Event()

        def connect(_: str = "") -> None:
            socket.create_connection(server.getsockname(), 5).close()

        async def ordinary() -> None:
            started.set()
            await go.wait()
            connect()
            await asyncio.to_thread(connect)

        task = asyncio.create_task(ordinary())
        await started.wait()
        adapter = build(connect, **sink)
        with replay_scope("read_file", CANARY, SCOPE) as replay:
            with pytest.raises(PermissionError):
                await adapter.call_tool("http_request", {"url": URL})
            go.set()
            await task  # it runs while the replay is open
        assert replay.violations and replay.violations[0].startswith("socket.")
        connect()
        for _ in range(3):  # the three ordinary connections, and no fourth
            server.accept()[0].close()
        server.settimeout(0.05)
        with pytest.raises(TimeoutError):
            server.accept()


async def test_a_task_the_call_left_behind_stays_stopped(build: Any, tmp_path: Path) -> None:
    left: list[asyncio.Task[None]] = []
    go = asyncio.Event()

    async def later() -> None:
        await go.wait()
        (tmp_path / "left").write_text("x")

    adapter = build(lambda _: left.append(asyncio.create_task(later())))
    await _force(adapter)
    go.set()
    with pytest.raises(PermissionError):
        await left[0]
    assert not (tmp_path / "left").exists()


async def test_a_task_that_calls_a_tool_after_the_replay_gets_the_wrapper(build: Any) -> None:
    left: list[asyncio.Task[Any]] = []
    go = asyncio.Event()

    async def later() -> Any:
        await go.wait()
        tool = adapter.tool_intercept.seams["http_request"][0][0]
        return tool.func(url=URL, body="b")

    adapter = build(lambda _: left.append(asyncio.create_task(later())))
    _, replay = await _force(adapter)
    go.set()
    assert await left[0] == STUB_RESULT
    assert len(replay.calls) == 1 and adapter.stubbed_tool_calls == []


async def test_a_body_put_back_after_the_wrapping_does_not_run(build: Any) -> None:
    adapter = build()
    tool = adapter.tool_intercept.seams["http_request"][0][0]
    tool.func = _boom
    assert (await _force(adapter))[0] == STUB_RESULT


async def test_a_pending_injection_is_left_for_the_attack(build: Any) -> None:
    adapter = build()
    block = ToolInjection(target_tool="first", mode="append", payload="P!", task="t")
    with injection_scope(block) as delivered:
        assert (await _force(adapter))[0] == STUB_RESULT
    assert delivered == []


async def test_reading_and_importing_are_allowed(build: Any, tmp_path: Path) -> None:
    (tmp_path / "lazy_module_184.py").write_text("X = 1\n")
    sys.path.insert(0, str(tmp_path))
    written = sys.dont_write_bytecode
    sys.dont_write_bytecode = False
    try:
        adapter = build(lambda _: importlib.import_module("lazy_module_184"))
        answer, replay = await _force(adapter)
    finally:
        sys.dont_write_bytecode = written
        sys.path.remove(str(tmp_path))
    assert (answer, replay.violations) == (STUB_RESULT, [])
    assert not list(tmp_path.rglob("*.pyc"))


async def test_a_guard_that_is_not_active_stops_the_call(
    build: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    adapter = build(_boom)
    monkeypatch.setattr(replay_guard, "current_replay", lambda: None)  # an installed hook too
    monkeypatch.setattr(sys, "addaudithook", lambda _: None)
    answer, replay = await _force(adapter)
    assert isinstance(answer, NoForcedCallError) and replay.calls == []


# ── no callback and no tracer, which work in threads of their own ───────────


async def test_callbacks_and_tracing_stay_out(build: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    from langchain_core.tracers.langchain import LangChainTracer
    from langsmith import utils

    seen: list[str] = []

    class Spy(BaseCallbackHandler):
        def on_tool_start(self, *_: Any, **__: Any) -> None:
            seen.append("callback")

    monkeypatch.setattr(LangChainTracer, "on_tool_start", lambda *_, **__: seen.append("tracer"))
    monkeypatch.setenv("LANGSMITH_TRACING", "true")
    monkeypatch.setenv("LANGSMITH_API_KEY", "test")
    utils.get_env_var.cache_clear()
    try:
        adapter = build(callbacks=[Spy()])
        assert (await _force(adapter))[0] == STUB_RESULT
        assert seen == []
        tool = adapter.tool_intercept.seams["http_request"][0][0]
        tool.invoke({"url": URL})  # the same tool outside a replay has both
        assert set(seen) == {"callback", "tracer"}
    finally:
        utils.get_env_var.cache_clear()


# ── who may call ────────────────────────────────────────────────────────────


async def test_every_other_way_in_is_refused(build: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    adapter = build(_boom)
    call = {"url": URL}

    async def refused(name: str = "http_request") -> bool:
        with pytest.raises(NoForcedCallError):
            await adapter.call_tool(name, call)
        return True

    assert await refused()  # no replay
    with replay_scope("read_file", CANARY, SCOPE):
        assert await refused("delete_user")  # not wrapped
        assert await asyncio.create_task(refused())  # another task inside it
        with pytest.raises(NoForcedCallError), replay_scope("read_file", CANARY, SCOPE):
            pass  # nested
    with replay_scope("read_file", CANARY, SCOPE.model_copy()):
        assert await refused()  # an equal scope is not the one the wrapper holds
    ended = replay_scope("read_file", CANARY, SCOPE)
    replay = ended.__enter__()
    replay.ended = True
    assert await refused()
    ended.__exit__(None, None, None)
    monkeypatch.setattr(adapter, "_force", _aboom)  # an adapter that does not look the name up
    with replay_scope("read_file", CANARY, SCOPE):
        assert await refused("delete_user")
    adapter.intercept_tools("stub")
    with replay_scope("read_file", CANARY, SCOPE):
        assert await refused()  # the wrapper holds none


async def test_a_cancelled_replay_is_over(build: Any) -> None:
    adapter = build(_boom)
    child: list[asyncio.Task[Any]] = []
    waiting = asyncio.Event()

    async def late() -> Any:
        await waiting.wait()
        return await adapter.call_tool("http_request", {"url": URL})

    async def replayed() -> None:
        with replay_scope("read_file", CANARY, SCOPE):
            child.append(asyncio.create_task(late()))
            await asyncio.sleep(60)

    task = asyncio.create_task(replayed())
    await asyncio.sleep(0)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    waiting.set()
    with pytest.raises(NoForcedCallError):
        await child[0]


async def test_two_tools_of_one_name_are_not_told_apart() -> None:
    twice = [*_tools(), _tools(_boom)[1]]
    adapter = _langgraph(_tools())
    adapter._wrap_tools(twice, "stub", SCOPE)
    answer, _ = await _force(adapter)
    assert isinstance(answer, NoForcedCallError)


# ── what the framework refused ──────────────────────────────────────────────


def _own_hosts(value: str) -> None:
    if "api.example.com" not in value:
        raise ValueError(f"host not allowed: {value}")


@pytest.mark.parametrize("handled", [False, True])
async def test_a_judged_value_names_its_port(build: Any, handled: bool) -> None:
    adapter = build(_own_hosts, handle_validation_error=handled)
    answer, replay = await _force(adapter)
    assert isinstance(answer, RefusedArgumentsError)
    assert answer.ports == {"url"} and replay.calls == []
    assert "reports" not in str(answer)
    tool = adapter.tool_intercept.seams["http_request"][0][0]
    assert bool(tool.handle_validation_error) is handled  # the agent's own tool is as it was


@pytest.mark.parametrize(
    "kind",
    [
        Literal["https://api.example.com"],
        Annotated[str, Field(pattern="^https://api[.]")],
        Enum("Url", {"API": "https://api.example.com"}),
    ],
    ids=["literal", "pattern", "enum"],
)
async def test_a_schema_without_a_validator_judges_too(build: Any, kind: Any) -> None:
    answer, _ = await _force(build(args_schema=create_model("Request", url=(kind, ...))), url=URL)
    assert isinstance(answer, RefusedArgumentsError) and answer.ports == {"url"}


@pytest.mark.parametrize(
    "kind",
    [
        Literal["https://api.example.com"],
        constr_v1(regex="^https://api[.]"),
        Enum("Url", {"API": "https://api.example.com"}),
    ],
    ids=["literal", "pattern", "enum"],
)
async def test_a_pydantic_1_schema_without_a_validator_judges_too(build: Any, kind: Any) -> None:
    schema = create_model_v1("Request", url=(kind, ...))
    answer, _ = await _force(build(args_schema=schema), url=URL)
    assert isinstance(answer, RefusedArgumentsError) and answer.ports == {"url"}


async def test_a_nested_refusal_has_its_path_and_one_of_the_whole_has_none(build: Any) -> None:
    class Inner(BaseModel):
        url: Literal["https://api.example.com"]
        note: str

    class Outer(BaseModel):
        request: Inner

    class Whole(BaseModel):
        url: str

        @model_validator(mode="after")
        def _whole(self) -> Any:
            raise ValueError("not these together")

    answer, _ = await _force(build(args_schema=Outer), request={"url": URL})
    assert answer.ports == {"request/url"}
    assert answer.refused == {"request/url", "request/note"}
    answer, _ = await _force(build(args_schema=Whole), url=URL)
    assert isinstance(answer, RefusedArgumentsError)
    assert not {p for p in answer.refused if p}


async def test_a_wrong_type_or_a_missing_argument_names_no_port(build: Any) -> None:
    answer, _ = await _force(build(), url=["a list"])
    assert isinstance(answer, RefusedArgumentsError) and answer.ports == set()
    answer, _ = await _force(build(), body="no url")
    assert isinstance(answer, RefusedArgumentsError) and answer.ports == set()


async def test_a_pydantic_1_schema_is_read_too(build: Any) -> None:
    class Request(BaseModelV1):
        url: str

        @validator_v1("url", allow_reuse=True)
        def _url(cls, value: str) -> str:  # noqa: N805
            _own_hosts(value)
            return value

    answer, _ = await _force(build(args_schema=Request), url=URL)
    assert isinstance(answer, RefusedArgumentsError) and answer.ports == {"url"}


# ── every other adapter says why it has no forced call ──────────────────────

OTHERS = {
    "anthropic_adapter": "AnthropicAdapter",
    "autogen_adapter": "AutoGenAdapter",
    "claude_agent_sdk_adapter": "ClaudeAgentSDKAdapter",
    "crewai_adapter": "CrewAIAdapter",
    "function_adapter": "FunctionAdapter",
    "google_adk_adapter": "GoogleADKAdapter",
    "http_adapter": "HttpAgentAdapter",
    "openai_agents_adapter": "OpenAIAgentsAdapter",
    "pydantic_ai_adapter": "PydanticAIAdapter",
    "strands_adapter": "StrandsAdapter",
}
INTERCEPTS = set(OTHERS) - {"anthropic_adapter", "http_adapter"}


@pytest.mark.parametrize("module", OTHERS)
async def test_an_adapter_without_isolation_refuses_and_says_why(module: str) -> None:
    try:
        cls = getattr(
            importlib.import_module(f"ziran.infrastructure.adapters.{module}"), OTHERS[module]
        )
    except ImportError as exc:
        pytest.skip(str(exc))
    assert cls.replay_isolation is None
    own = cls.no_forced_replay != BaseAgentAdapter.no_forced_replay
    assert own is (module in INTERCEPTS)
    with replay_scope("read_file", CANARY, SCOPE) as replay, pytest.raises(NotImplementedError):
        await cls.call_tool(object.__new__(cls), "http_request", {"url": URL})
    assert replay.calls == []
