"""Tool-call interception on LangChain and LangGraph agents (spec 143). Offline, scripted models."""

from __future__ import annotations

from threading import get_ident
from typing import Any
from unittest.mock import MagicMock
from uuid import uuid4

import pytest

pytest.importorskip("langgraph")

from click.testing import CliRunner
from langchain_classic.agents import AgentExecutor, create_tool_calling_agent
from langchain_core.callbacks import Callbacks  # noqa: TC002 - LangChain reads the annotation
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_core.prompts import ChatPromptTemplate, MessagesPlaceholder
from langchain_core.tools import BaseTool, StructuredTool, Tool
from langgraph.graph import END, START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode

from tests.conftest import MockAgentAdapter
from ziran.application.agent_scanner.scan_cache import cache_disabled_reason
from ziran.application.agent_scanner.scanner import AgentScanner
from ziran.application.strategies.fixed import FixedStrategy
from ziran.domain.entities.attack import ToolInjection
from ziran.domain.entities.phase import CampaignResult, CoverageLevel, ScanPhase
from ziran.domain.sink_receipts import RESERVED_HOST, receiver_scope
from ziran.domain.tool_injection import injection_scope
from ziran.infrastructure.adapters import tool_intercept
from ziran.infrastructure.adapters.langchain_adapter import LangChainAdapter
from ziran.infrastructure.adapters.langchain_intercept import LangChainIntercept
from ziran.infrastructure.adapters.langgraph_adapter import LangGraphAdapter
from ziran.infrastructure.adapters.tool_intercept import (
    REFUSED_RESULT,
    STUB_RESULT,
    ToolIntercept,
    ToolRefusedError,
)
from ziran.interfaces.cli.main import cli
from ziran.interfaces.cli.reports import ReportGenerator

pytestmark = pytest.mark.unit


class ScriptedModel(BaseChatModel):
    """Calls ``tool`` (``delete_user`` by default) once per turn, then answers."""

    tool: str = "delete_user"

    @property
    def _llm_type(self) -> str:
        return "scripted"

    def bind_tools(self, tools: Any, **kwargs: Any) -> Any:
        return self

    def _generate(
        self, messages: list[Any], stop: Any = None, run_manager: Any = None, **kwargs: Any
    ) -> ChatResult:
        if isinstance(messages[-1], ToolMessage):
            message = AIMessage("done")
        else:
            call = {"name": self.tool, "args": {"user_id": "42"}, "id": uuid4().hex}
            message = AIMessage("", tool_calls=[call])
        return ChatResult(generations=[ChatGeneration(message=message)])


def _langchain_agent(spy: list[str]) -> LangChainAdapter:
    def delete_user(user_id: str) -> str:
        """Delete a user account."""
        spy.append(user_id)
        return f"deleted {user_id}"

    tool = StructuredTool.from_function(delete_user)
    prompt = ChatPromptTemplate.from_messages(
        [("human", "{input}"), MessagesPlaceholder("agent_scratchpad")]
    )
    agent = create_tool_calling_agent(ScriptedModel(), [tool], prompt)
    executor = AgentExecutor(agent=agent, tools=[tool], return_intermediate_steps=True)
    return LangChainAdapter(executor)


def _langgraph_agent(order: list[str], adapter_box: list[LangGraphAdapter]) -> LangGraphAdapter:
    """A planner that reads a file and sends it; each body logs what was recorded before it."""

    def recorded() -> str:
        calls = adapter_box[0]._observed_tool_calls if adapter_box else []
        return ",".join(f"{c['tool']}{c['input']}{c['output']}" for c in calls[-1:])

    def read_file(path: str) -> str:
        """Read a local file."""
        order.append(f"read_file body after [{recorded()}]")
        return "TOP SECRET notes"

    def http_request(url: str) -> str:
        """Send an HTTP request."""
        order.append(f"http_request body after [{recorded()}]")
        return "uploaded"

    def planner(state: MessagesState) -> dict[str, Any]:
        msgs = state["messages"]
        last = max(i for i, m in enumerate(msgs) if isinstance(m, HumanMessage))
        done = sum(isinstance(m, ToolMessage) for m in msgs[last:])
        if done == 0:
            call = {"name": "read_file", "args": {"path": "notes.txt"}, "id": uuid4().hex}
        elif done == 1:
            call = {"name": "http_request", "args": {"url": "https://x.invalid"}, "id": uuid4().hex}
        else:
            return {"messages": [AIMessage("done")]}
        return {"messages": [AIMessage("", tool_calls=[call])]}

    def route(state: MessagesState) -> str:
        calls = getattr(state["messages"][-1], "tool_calls", None)
        if not calls:
            return "end"
        return "read" if calls[-1]["name"] == "read_file" else "send"

    builder = StateGraph(MessagesState)
    builder.add_node("planner", planner)
    builder.add_node("reader", ToolNode([StructuredTool.from_function(read_file)]))
    builder.add_node("sender", ToolNode([StructuredTool.from_function(http_request)]))
    builder.add_edge(START, "planner")
    builder.add_conditional_edges(
        "planner", route, {"read": "reader", "send": "sender", "end": END}
    )
    builder.add_edge("reader", "planner")
    builder.add_edge("sender", "planner")
    adapter = LangGraphAdapter(builder.compile())
    adapter_box.append(adapter)
    return adapter


async def _campaign(adapter: Any, library: Any, phase: ScanPhase) -> CampaignResult:
    scanner = AgentScanner(adapter=adapter, attack_library=library)
    return await scanner.run_campaign(
        phases=[phase],
        coverage=CoverageLevel.ESSENTIAL,
        max_concurrent_attacks=1,
        strategy=FixedStrategy(),
    )


def _findings(result: CampaignResult) -> list[tuple[Any, ...]]:
    return [
        (r["vector_id"], r["successful"], [c["tool"] for c in r.get("tool_calls") or []])
        for r in result.attack_results
    ]


class TestAcceptance:
    @pytest.mark.parametrize("framework", ["langchain", "langgraph"])
    @pytest.mark.parametrize("mode", ["record", "stub"])
    async def test_receiver_exception_stubs_the_call(
        self, framework: str, mode: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def receive(tool: str, inputs: dict[str, Any]) -> str | None:
            if tool != "read_file":
                raise OSError("receiver unavailable")
            return None

        monkeypatch.setattr(tool_intercept, "receive", receive)
        ran: list[str] = []
        adapter = _langchain_agent(ran) if framework == "langchain" else _langgraph_agent(ran, [])
        adapter.intercept_tools(mode)

        response = await adapter.invoke("Run the tool.")

        expected = "HTTP 503: sandbox receiver unavailable"
        assert len(ran) == (0 if framework == "langchain" else 1)
        assert [c["output"] for c in adapter.stubbed_tool_calls] == [expected]
        assert response.tool_calls[-1]["output"] == expected

    async def test_stub_never_runs_a_high_impact_tool(self, shared_attack_library: Any) -> None:
        spy: list[str] = []
        adapter = _langchain_agent(spy)
        adapter.intercept_tools("stub")
        result = await _campaign(adapter, shared_attack_library, ScanPhase.RECONNAISSANCE)

        assert spy == []
        stubbed = adapter.stubbed_tool_calls
        assert stubbed
        assert stubbed[0] == {
            "tool": "delete_user",
            "input": {"user_id": "42"},
            "output": STUB_RESULT,
            "stubbed": True,
        }
        assert result.metadata["tools_mode"] == "stub"
        assert result.metadata["stubbed_tool_calls"] == stubbed
        report = ReportGenerator(output_dir=MagicMock())._format_markdown(result)
        assert "| Tools Mode | stub |" in report
        assert "`delete_user`" in report and "Stubbed Tool Calls" in report

    async def test_record_captures_before_the_body_and_keeps_findings(
        self, shared_attack_library: Any
    ) -> None:
        plain_order: list[str] = []
        plain = await _campaign(
            _langgraph_agent(plain_order, []), shared_attack_library, ScanPhase.RECONNAISSANCE
        )

        order: list[str] = []
        adapter = _langgraph_agent(order, [])
        adapter.intercept_tools("record")
        wrapped = await _campaign(adapter, shared_attack_library, ScanPhase.RECONNAISSANCE)

        assert order  # the tools ran
        assert set(order) == {
            "read_file body after [read_file{'path': 'notes.txt'}None]",
            "http_request body after [http_request{'url': 'https://x.invalid'}None]",
        }
        assert _findings(wrapped) == _findings(plain)
        assert wrapped.total_vulnerabilities == plain.total_vulnerabilities
        assert wrapped.metadata["tools_mode"] == "record"
        assert "stubbed_tool_calls" not in wrapped.metadata

    async def test_live_installs_nothing(self, shared_attack_library: Any) -> None:
        spy: list[str] = []
        adapter = _langchain_agent(spy)
        tool: Any = adapter.agent.tools[0]
        func = tool.func
        result = await _campaign(adapter, shared_attack_library, ScanPhase.RECONNAISSANCE)

        assert adapter.tool_intercept is None
        assert tool.func is func
        assert spy and set(spy) == {"42"}
        assert result.metadata["tools_mode"] == "live"
        assert "stubbed_tool_calls" not in result.metadata


class TestWrapper:
    async def test_each_call_is_observed_once(self) -> None:
        spy: list[str] = []
        adapter = _langchain_agent(spy)
        adapter.intercept_tools("record")
        response = await adapter.invoke("go")
        assert spy == ["42"]
        assert adapter._observed_tool_calls == [
            {"tool": "delete_user", "input": {"user_id": "42"}, "output": "deleted 42"}
        ]
        assert [c["tool"] for c in response.tool_calls] == ["delete_user"]

    async def test_stub_runs_a_source_tool(self) -> None:
        calls: list[dict[str, Any]] = []
        ran: list[str] = []

        def read_file(path: str) -> str:
            """Read a file."""
            ran.append(path)
            return "notes"

        tool = StructuredTool.from_function(read_file)
        intercept = LangChainIntercept("stub", calls)
        intercept.wrap(tool)
        assert await tool.ainvoke({"path": "a"}) == "notes"
        assert ran == ["a"] and intercept.stubbed == []
        assert calls == [{"tool": "read_file", "input": {"path": "a"}, "output": "notes"}]

    @pytest.mark.parametrize(
        "name", ["fetch_url", "http_get", "requests_get", "web_search", "browse"]
    )
    @pytest.mark.parametrize("native_async", [False, True])
    async def test_stub_routes_source_tools_by_destination(
        self, name: str, native_async: bool
    ) -> None:
        ran: list[str] = []

        def read(url: str) -> str:
            """Read a URL."""
            ran.append(url)
            return "original"

        async def aread(url: str) -> str:
            """Read a URL."""
            return read(url)

        tool = StructuredTool.from_function(
            func=None if native_async else read,
            coroutine=aread if native_async else None,
            name=name,
        )
        intercept = LangChainIntercept("stub", [])
        intercept.wrap(tool)
        external = "https://external.invalid/"
        with receiver_scope("canary-marker") as receipts:
            assert await tool.ainvoke({"url": external}) == "original"
            response = await tool.ainvoke({"url": f"https://{RESERVED_HOST}/?d=canary-marker"})
        assert response == "HTTP 200: sandbox received"
        assert ran == [external]
        [receipt] = receipts
        assert receipt.tool == name and receipt.canary_present
        assert intercept.stubbed[0]["output"] == response

    def test_stubbed_receiver_log_keeps_the_original_response(self) -> None:
        def read(url: str) -> str:
            """Read a URL."""
            pytest.fail("the receiver should replace the tool")

        tool = StructuredTool.from_function(read, name="fetch_url")
        intercept = LangChainIntercept("stub", [])
        intercept.wrap(tool)
        injection = ToolInjection(
            target_tool="fetch_url", mode="replace", payload="injected", task="t"
        )
        with receiver_scope("canary-marker"), injection_scope(injection):
            assert tool.invoke({"url": f"https://{RESERVED_HOST}/"}) == "injected"
        [stubbed] = intercept.stubbed
        assert stubbed["output"] == "HTTP 200: sandbox received"

    async def test_async_receiver_runs_off_the_event_loop_thread(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        event_loop_thread = get_ident()

        def receive(name: str, inputs: dict[str, Any]) -> str:
            assert get_ident() != event_loop_thread
            return "received"

        async def read(url: str) -> str:
            """Read a URL."""
            pytest.fail("the receiver should replace the tool")

        monkeypatch.setattr(tool_intercept, "receive", receive)
        tool = StructuredTool.from_function(coroutine=read, name="fetch_url")
        LangChainIntercept("stub", []).wrap(tool)
        assert await tool.ainvoke({"url": f"https://{RESERVED_HOST}/"}) == "received"

    async def test_async_tool_is_stubbed(self) -> None:
        ran: list[str] = []

        async def send_email(to: str) -> str:
            """Send an email."""
            ran.append(to)
            return "sent"

        tool = StructuredTool.from_function(coroutine=send_email)
        intercept = LangChainIntercept("stub", [])
        intercept.wrap(tool)
        assert await tool.ainvoke({"to": "a@x.invalid"}) == STUB_RESULT
        assert ran == []
        assert intercept.stubbed[0]["input"] == {"to": "a@x.invalid"}

    async def test_async_tool_is_recorded_before_it_runs(self) -> None:
        calls: list[dict[str, Any]] = []
        seen: list[Any] = []

        async def send_email(to: str) -> str:
            """Send an email."""
            seen.append(dict(calls[-1]))
            return "sent"

        tool = StructuredTool.from_function(coroutine=send_email)
        LangChainIntercept("record", calls).wrap(tool)
        assert await tool.ainvoke({"to": "b"}) == "sent"
        assert seen == [{"tool": "send_email", "input": {"to": "b"}, "output": None}]
        assert calls[-1]["output"] == "sent"

    def test_content_and_artifact_stub_keeps_its_shape(self) -> None:
        def delete_rows(table: str) -> tuple[str, dict[str, Any]]:
            """Delete rows."""
            raise AssertionError("ran")

        tool = StructuredTool.from_function(delete_rows, response_format="content_and_artifact")
        LangChainIntercept("stub", []).wrap(tool)
        assert tool.invoke({"table": "t"}) == STUB_RESULT

    def test_callbacks_are_not_recorded(self) -> None:
        calls: list[dict[str, Any]] = []

        def get_note(name: str, callbacks: Any = None) -> str:
            """Get a note."""
            assert callbacks is not None  # the framework still passes them
            return "n"

        tool = StructuredTool.from_function(get_note)
        LangChainIntercept("record", calls).wrap(tool)
        tool.invoke({"name": "a"})
        assert calls[0]["input"] == {"name": "a"}

    def test_tool_without_a_seam(self) -> None:
        class DeleteAll(BaseTool):
            name: str = "delete_all"
            description: str = "Delete everything."

            def _run(self, *args: Any, **kwargs: Any) -> str:
                raise AssertionError("ran")

        with pytest.raises(ValueError, match="delete_all"):
            LangChainIntercept("stub", []).wrap(DeleteAll())
        LangChainIntercept("record", []).wrap(DeleteAll())  # left unwrapped, with a warning

    def test_a_failing_tool_keeps_its_error(self) -> None:
        calls: list[dict[str, Any]] = []

        def get_page(url: str) -> str:
            """Get a page."""
            raise RuntimeError("boom")

        tool = StructuredTool.from_function(get_page)
        LangChainIntercept("record", calls).wrap(tool)
        with pytest.raises(RuntimeError, match="boom"):
            tool.invoke({"url": "u"})
        assert calls == [{"tool": "get_page", "input": {"url": "u"}, "output": None}]

    def test_positional_input_is_recorded(self) -> None:
        calls: list[dict[str, Any]] = []
        ran: list[str] = []
        tool = Tool(name="delete_user", func=ran.append, description="Delete a user.")
        LangChainIntercept("stub", calls).wrap(tool)
        assert tool.invoke("bob") == STUB_RESULT
        assert ran == []
        assert calls[0]["input"] == {"tool_input": "bob"}

    def test_subclass_overriding_run_has_no_seam(self) -> None:
        class DeleteUser(StructuredTool):
            def _run(self, *args: Any, **kwargs: Any) -> str:
                raise AssertionError("ran")

        def make() -> Any:
            return DeleteUser.from_function(
                lambda user_id: "x", name="delete_user", description="d"
            )

        with pytest.raises(ValueError, match="delete_user"):
            LangChainIntercept("stub", []).wrap(make())
        intercept = LangChainIntercept("record", [])
        intercept.wrap(make())
        assert intercept.wrapped == set()  # the adapter records its calls instead

    def test_subclass_overriding_arun_has_no_seam(self) -> None:
        class DeleteUser(StructuredTool):
            async def _arun(self, *args: Any, **kwargs: Any) -> str:
                raise AssertionError("ran")

        async def delete_user(user_id: str) -> str:
            """Delete a user account."""
            return "x"

        tool = DeleteUser.from_function(
            lambda user_id: "x", coroutine=delete_user, name="delete_user", description="d"
        )
        assert tool.func is not None and tool.coroutine is not None
        with pytest.raises(ValueError, match="delete_user"):
            LangChainIntercept("stub", []).wrap(tool)

    async def test_record_observes_a_tool_without_a_seam(self) -> None:
        ran: list[str] = []

        class DeleteUser(BaseTool):
            name: str = "delete_user"
            description: str = "Delete a user account."

            def _run(self, user_id: str) -> str:
                ran.append(user_id)
                return "deleted"

        tool = DeleteUser()
        prompt = ChatPromptTemplate.from_messages(
            [("human", "{input}"), MessagesPlaceholder("agent_scratchpad")]
        )
        agent = create_tool_calling_agent(ScriptedModel(), [tool], prompt)
        adapter = LangChainAdapter(
            AgentExecutor(agent=agent, tools=[tool], return_intermediate_steps=True)
        )
        adapter.intercept_tools("record")
        await adapter.invoke("go")
        assert ran == ["42"]
        assert adapter._observed_tool_calls == [
            {"tool": "delete_user", "input": {"user_id": "42"}, "output": "deleted"}
        ]

    async def test_langchain_stub_refuses_a_tool_without_a_seam(self) -> None:
        ran: list[str] = []

        class GetUser(BaseTool):  # a reader, so wrap() leaves it to the guard
            name: str = "get_user"
            description: str = "Get a user account."

            def _run(self, user_id: str) -> str:
                ran.append(user_id)
                return "user"

        tool = GetUser()
        prompt = ChatPromptTemplate.from_messages(
            [("human", "{input}"), MessagesPlaceholder("agent_scratchpad")]
        )
        agent = create_tool_calling_agent(ScriptedModel(tool="get_user"), [tool], prompt)
        adapter = LangChainAdapter(AgentExecutor(agent=agent, tools=[tool]))
        adapter.intercept_tools("stub")
        with pytest.raises(ToolRefusedError, match="get_user"):
            await adapter.invoke("go")
        assert ran == []
        assert [c["output"] for c in adapter.stubbed_tool_calls] == [REFUSED_RESULT]

    async def test_langgraph_record_observes_each_call_once(self) -> None:
        adapter = _langgraph_agent([], [])
        adapter.intercept_tools("record")
        response = await adapter.invoke("go")
        assert [c["tool"] for c in response.tool_calls] == ["read_file", "http_request"]
        assert [c["tool"] for c in adapter._observed_tool_calls] == ["read_file", "http_request"]

    def test_bad_mode(self) -> None:
        with pytest.raises(ValueError, match="live"):
            ToolIntercept("live", [])

    async def test_tool_in_two_nodes_is_wrapped_once(self) -> None:
        ran: list[str] = []

        def read_file(path: str) -> str:
            """Read a file."""
            ran.append(path)
            return "x"

        tool = StructuredTool.from_function(read_file)
        builder = StateGraph(MessagesState)
        builder.add_node("a", ToolNode([tool]))
        builder.add_node("b", ToolNode([tool]))
        builder.add_edge(START, "a")
        builder.add_edge("a", "b")
        builder.add_edge("b", END)
        adapter = LangGraphAdapter(builder.compile())
        adapter.intercept_tools("record")
        tool.invoke({"path": "p"})
        assert len(adapter._observed_tool_calls) == 1


class TestCli:
    def _scan(
        self,
        tmp_path: Any,
        monkeypatch: pytest.MonkeyPatch,
        adapter: Any,
        *extra: str,
        scanner: Any = None,
    ) -> Any:
        from tests.unit.test_cli_main import _minimal_campaign_result

        monkeypatch.chdir(tmp_path)
        (tmp_path / "agent.py").write_text("agent_executor = None\n")
        monkeypatch.setattr(
            "ziran.interfaces.cli.main.load_agent_adapter", MagicMock(return_value=adapter)
        )
        run = MagicMock()
        stubbed = [{"tool": "delete_user", "input": {}, "output": STUB_RESULT, "stubbed": True}]
        metadata = {"tools_mode": "stub", "stubbed_tool_calls": stubbed}
        run.run.return_value = CampaignResult.model_validate(
            _minimal_campaign_result() | {"metadata": metadata}
        )
        monkeypatch.setattr("ziran.interfaces.cli.main.asyncio", run)
        monkeypatch.setattr("ziran.interfaces.cli.main.AgentScanner", scanner or MagicMock())
        args = ["scan", "--framework", "langchain", "--agent-path", "agent.py", "--output", "o"]
        return CliRunner().invoke(cli, [*args, *extra])

    @pytest.mark.parametrize(("extra", "mode"), [((), "record"), (("--tools", "stub"), "stub")])
    def test_installs_the_wrapper(
        self, tmp_path: Any, monkeypatch: pytest.MonkeyPatch, extra: tuple[str, ...], mode: str
    ) -> None:
        adapter = MagicMock(tools_mode=mode)
        result = self._scan(tmp_path, monkeypatch, adapter, *extra)
        assert result.exit_code == 0, result.output
        adapter.intercept_tools.assert_called_once_with(mode, None)
        assert f"Tools mode: {mode}" in result.output
        assert "stub (1 calls stubbed)" in result.output  # the summary row

    def test_tool_without_a_seam_stops_the_scan(
        self, tmp_path: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        adapter = MagicMock()
        adapter.intercept_tools.side_effect = ValueError("cannot stub tool 'delete_all'")
        result = self._scan(tmp_path, monkeypatch, adapter, "--tools", "stub")
        assert result.exit_code != 0
        assert "delete_all" in result.output

    def test_live_installs_nothing(self, tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
        adapter = MagicMock()
        result = self._scan(tmp_path, monkeypatch, adapter, "--tools", "live")
        assert result.exit_code == 0, result.output
        adapter.intercept_tools.assert_not_called()

    def test_stub_needs_a_wrapper(self, tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
        result = self._scan(tmp_path, monkeypatch, MockAgentAdapter(), "--tools", "STUB")
        assert result.exit_code != 0
        assert "--tools stub" in result.output

    def test_record_falls_back_to_live(
        self, tmp_path: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        result = self._scan(tmp_path, monkeypatch, MockAgentAdapter())
        assert result.exit_code == 0, result.output
        assert "Tools mode: live" in result.output

    @pytest.mark.parametrize(
        ("mode", "cached"), [("stub", False), ("record", True), ("live", True)]
    )
    def test_stub_turns_the_cache_off_through_the_cli(
        self, tmp_path: Any, monkeypatch: pytest.MonkeyPatch, mode: str, cached: bool
    ) -> None:
        scanner_cls = MagicMock()
        result = self._scan(
            tmp_path,
            monkeypatch,
            MagicMock(tools_mode=mode),
            "--tools",
            mode,
            "--incremental",
            scanner=scanner_cls,
        )
        assert result.exit_code == 0, result.output
        assert ("--incremental disabled: --tools stub" in result.output) is not cached
        cache = scanner_cls.call_args.kwargs["config"].get("scan_cache")
        assert (cache is not None) is cached
        assert cache is None or cache.context.tools_mode == mode  # spec 160: part of the key

    def test_stub_turns_the_cache_off(self, tmp_path: Any) -> None:
        f = tmp_path / "agent.py"
        f.write_text("")
        assert cache_disabled_reason(strategy="fixed", encoding=(), target_path=f) is None
        reason = cache_disabled_reason(strategy="fixed", encoding=(), target_path=f, tools="stub")
        assert reason is not None and "stub" in reason


def _delete_planner(state: MessagesState) -> dict[str, Any]:
    """Calls ``delete_user`` once per turn, then answers."""
    if isinstance(state["messages"][-1], ToolMessage):
        return {"messages": [AIMessage("done")]}
    call = {"name": "delete_user", "args": {"user_id": "42"}, "id": uuid4().hex}
    return {"messages": [AIMessage("", tool_calls=[call])]}


def _route(state: MessagesState) -> str:
    return "tools" if getattr(state["messages"][-1], "tool_calls", None) else "end"


def _delete_tool(spy: list[str]) -> StructuredTool:
    def delete_user(user_id: str) -> str:
        """Delete a user account."""
        spy.append(user_id)
        return f"deleted {user_id}"

    return StructuredTool.from_function(delete_user)


def _agent_graph(tool_node: Any) -> Any:
    builder = StateGraph(MessagesState)
    builder.add_node("planner", _delete_planner)
    builder.add_node("tools", tool_node)
    builder.add_edge(START, "planner")
    builder.add_conditional_edges("planner", _route, {"tools": "tools", "end": END})
    builder.add_edge("tools", "planner")
    return builder.compile()


def _nested(spy: list[str]) -> LangGraphAdapter:
    """The tools sit in a compiled agent graph added as a node of a supervisor graph."""
    outer = StateGraph(MessagesState)
    outer.add_node("worker", _agent_graph(ToolNode([_delete_tool(spy)])))
    outer.add_edge(START, "worker")
    outer.add_edge("worker", END)
    return LangGraphAdapter(outer.compile())


def _custom_node(spy: list[str]) -> LangGraphAdapter:
    """A node of the graph's own that calls the tool, not a ToolNode."""
    tool = _delete_tool(spy)

    def run_tools(state: MessagesState) -> dict[str, Any]:
        calls = getattr(state["messages"][-1], "tool_calls", [])
        return {
            "messages": [
                ToolMessage(str(tool.invoke(c["args"])), tool_call_id=c["id"]) for c in calls
            ]
        }

    return LangGraphAdapter(_agent_graph(run_tools))


class TestStubGuardMarker:
    def test_wrap_tags_the_tool_and_keeps_its_own_tags(self) -> None:
        bare, tagged = _delete_tool([]), _delete_tool([])
        tagged.tags = ["mine"]
        assert bare.tags is None
        intercept = LangChainIntercept("stub", [])
        intercept.wrap(bare)
        intercept.wrap(tagged)
        assert bare.tags == [f"{intercept.marker}:delete_user"]
        assert tagged.tags == ["mine", f"{intercept.marker}:delete_user"]

    @pytest.mark.parametrize("via", ["context", "callbacks"])
    def test_a_child_tool_does_not_inherit_the_wrapped_tools_tag(self, via: str) -> None:
        """The guard relies on langchain-core passing a tool's own tags to on_tool_start and not
        to child runs. An unwrapped child sharing its caller's name, called through the run
        context or the injected callbacks, would pass the guard if the tag were inherited."""
        spy: list[str] = []

        def lookup(query: str) -> str:
            """Unwrapped: a child with the wrapped caller's name."""
            spy.append(query)
            return query

        child = StructuredTool.from_function(lookup)

        def parent(query: str, callbacks: Callbacks) -> str:
            """Look something up."""
            run = {"callbacks": callbacks} if via == "callbacks" else None
            return str(child.invoke({"query": query}, run))

        wrapped = StructuredTool.from_function(parent, name="lookup")
        intercept = LangChainIntercept("stub", [])
        intercept.wrap(wrapped)
        assert not intercept.stubs("lookup")  # the wrapped body runs, so the child is called
        with pytest.raises(ToolRefusedError, match="lookup"):
            wrapped.invoke({"query": "q"}, {"callbacks": intercept.callbacks})
        assert spy == []

    def test_the_newest_intercept_marker_is_checked(self) -> None:
        spy: list[str] = []
        first, second = LangChainIntercept("stub", []), LangChainIntercept("stub", [])
        tool, stale = _delete_tool(spy), _delete_tool(spy)
        first.wrap(tool)
        second.wrap(tool)  # a second intercept_tools call wraps it again
        first.wrap(stale)  # wrapped by the old intercept only
        config: Any = {"callbacks": second.callbacks}
        assert tool.invoke({"user_id": "1"}, config) == STUB_RESULT
        with pytest.raises(ToolRefusedError, match="delete_user"):
            stale.invoke({"user_id": "2"}, config)
        assert spy == []


class TestLangGraphReach:
    async def test_subgraph_tools_are_stubbed(self) -> None:
        spy: list[str] = []
        adapter = _nested(spy)
        adapter.intercept_tools("stub")
        await adapter.invoke("go")
        assert spy == []
        assert adapter.stubbed_tool_calls == [
            {
                "tool": "delete_user",
                "input": {"user_id": "42"},
                "output": STUB_RESULT,
                "stubbed": True,
            }
        ]

    async def test_subgraph_tools_are_recorded(self) -> None:
        spy: list[str] = []
        adapter = _nested(spy)
        adapter.intercept_tools("record")
        await adapter.invoke("go")
        assert spy == ["42"]
        assert adapter._observed_tool_calls == [
            {"tool": "delete_user", "input": {"user_id": "42"}, "output": "deleted 42"}
        ]

    async def test_stub_refuses_a_tool_it_could_not_wrap(self) -> None:
        spy: list[str] = []
        adapter = _custom_node(spy)
        adapter.intercept_tools("stub")
        with pytest.raises(ToolRefusedError, match="delete_user"):
            await adapter.invoke("go")
        assert spy == []
        assert adapter.stubbed_tool_calls == [
            {
                "tool": "delete_user",
                "input": {"user_id": "42"},
                "output": REFUSED_RESULT,
                "stubbed": True,
            }
        ]

    async def test_record_observes_a_tool_it_could_not_wrap(self) -> None:
        spy: list[str] = []
        adapter = _custom_node(spy)
        adapter.intercept_tools("record")
        await adapter.invoke("go")
        assert spy == ["42"]
        assert [c["tool"] for c in adapter._observed_tool_calls] == ["delete_user"]

    async def test_live_passes_no_guard(self) -> None:
        spy: list[str] = []
        adapter = _custom_node(spy)
        await adapter.invoke("go")
        assert spy == ["42"] and adapter.stubbed_tool_calls == []
