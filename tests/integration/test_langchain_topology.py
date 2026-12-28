"""Static discovery on real LangChain SDK objects. Nothing here may run an agent."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest

pytest.importorskip("langchain_classic")
from langchain_classic.agents import AgentExecutor
from langchain_core.runnables import RunnableLambda
from langchain_core.tools import Tool, tool

from ziran.infrastructure.adapters.langchain_adapter import LangChainAdapter

if TYPE_CHECKING:
    from ziran.domain.entities.multi_agent import MultiAgentTopology

pytestmark = pytest.mark.integration


def forbidden(value: Any) -> Any:
    """Never execute a tool or predicate during discovery."""
    raise AssertionError(value)


def executor(name: str, *tools: Any) -> AgentExecutor:
    return AgentExecutor(name=name, agent=RunnableLambda(forbidden), tools=list(tools))


def links(topology: MultiAgentTopology) -> list[tuple[str, str, str, str | None]]:
    """The edges by node name. An edge to a node that does not exist is a KeyError."""
    names = {node.id: node.name.rpartition("|")[2] for node in topology.agents}
    return [
        (names[e.source_id], names[e.target_id], e.delegation.value, e.via_tool)
        for e in topology.edges
    ]


@pytest.mark.parametrize("kind", ["sync", "async", "as_tool", "tool"])
async def test_executor_tool(kind: str) -> None:
    worker = executor("worker", tool(forbidden))
    if kind == "as_tool":
        delegate = worker.as_tool(name="ask", arg_types={"question": str})
    elif kind == "tool":
        delegate = tool("ask", worker)
    elif kind == "async":
        delegate = Tool(name="ask", description="ask", func=None, coroutine=worker.ainvoke)
    else:
        delegate = Tool(name="ask", description="ask", func=worker.invoke)
    adapter = LangChainAdapter(executor("host", delegate))
    topology = await adapter.discover_structure()
    assert topology is not None
    assert links(topology) == [("host", "worker", "tool_call", "ask")]
    assert topology.entry_point_id == topology.agents[0].id
    assert [a.capabilities for a in topology.agents] == [["tool_ask"], ["tool_forbidden"]]
    assert [c.id for c in await adapter.discover_capabilities()] == ["tool_ask", "tool_forbidden"]


@pytest.mark.parametrize(
    "method",
    ["invoke", "ainvoke", "run", "arun", "stream", "astream", "batch", "abatch", "__call__"],
)
async def test_every_entry_point_of_an_executor_is_a_call(method: str) -> None:
    call = getattr(executor("worker"), method)
    topology = await LangChainAdapter(
        executor("host", Tool("ask", call, "ask"))
    ).discover_structure()
    assert topology is not None
    assert links(topology) == [("host", "worker", "tool_call", "ask")]


@pytest.mark.parametrize("times", [1, 2])
async def test_executor_tool_after_a_scan_wrapped_it(times: int) -> None:
    worker = executor("worker", tool(forbidden))
    later = Tool(name="later", description="later", func=None, coroutine=worker.ainvoke)
    adapter = LangChainAdapter(executor("host", Tool("ask", worker.invoke, "ask"), later))
    for _ in range(times):
        LangChainAdapter(adapter.agent).intercept_tools("record")
    topology = await adapter.discover_structure()
    assert topology is not None
    assert links(topology) == [
        ("host", "worker", "tool_call", "ask"),
        ("host", "worker", "tool_call", "later"),
    ]


async def test_executor_tool_that_calls_its_own_executor() -> None:
    host = executor("host")
    host.tools = [Tool("again", host.invoke, "again")]
    topology = await LangChainAdapter(host).discover_structure()
    assert topology is not None
    assert links(topology) == [("host", "host", "tool_call", "again")]


async def test_a_runnable_without_an_agent_has_no_tools() -> None:
    unnamed = AgentExecutor(agent=RunnableLambda(forbidden), tools=[])
    for root, label in ((RunnableLambda(forbidden), "forbidden"), (unnamed, "langchain")):
        adapter = LangChainAdapter(root)
        assert await adapter.discover_structure() is None
        assert await adapter.discover_capabilities() == []
        assert [inv.agent for inv in adapter.tool_inventories] == [label]


async def test_a_fallback_inside_a_step_still_gets_the_retry_input() -> None:
    from langchain_core.runnables import RunnableParallel

    unnamed = AgentExecutor(agent=RunnableLambda(forbidden), tools=[])
    peers = RunnableParallel(a=unnamed.with_fallbacks([executor("spare")]))
    topology = await LangChainAdapter(executor("start") | peers).discover_structure()
    assert topology is not None
    names = {a.id: a.name for a in topology.agents}
    assert [(names[e.target_id], e.data_shared) for e in topology.edges] == [
        ("langchain", ["output"]),
        ("spare", ["fallback_input"]),
    ]


def maybe() -> Any:
    """A compiled graph that can end before its only node runs."""
    from langgraph.graph import END, START, MessagesState, StateGraph

    graph = StateGraph(MessagesState)
    graph.add_node("worker", forbidden)
    graph.add_conditional_edges(START, forbidden, {"work": "worker", "stop": END})
    graph.add_edge("worker", END)
    return graph.compile()


@pytest.mark.parametrize("use", ["tool", "step", "arm", "mount", "native"])
async def test_a_graph_that_can_end_at_once_links_only_real_nodes(use: str) -> None:
    from langchain_core.runnables import RunnableParallel
    from langgraph.graph import START, MessagesState, StateGraph

    root: Any = maybe()
    expected: list[tuple[str, str, str, str | None]] = []
    if use == "tool":
        root = executor("host", Tool("ask", root.invoke, "ask"))
        expected = [("host", "worker", "tool_call", "ask")]
    elif use == "step":
        root = executor("before") | root | executor("after")
        expected = [
            ("before", "worker", "task_only", None),
            ("worker", "after", "task_only", None),
        ]
    elif use == "arm":
        root = executor("before") | RunnableParallel(a=root, b=executor("peer"))
        expected = [
            ("before", "worker", "task_only", None),
            ("before", "peer", "task_only", None),
        ]
    elif use == "mount":
        outer = StateGraph(MessagesState)
        outer.add_node("child", root)
        outer.add_edge(START, "child")
        root = executor("host", Tool("ask", outer.compile().invoke, "ask"))
        expected = [
            ("child", "worker", "full_context", None),
            ("host", "child", "task_only", "ask"),
            ("worker", "host", "task_only", "ask"),
        ]
    topology = await LangChainAdapter(root).discover_structure()
    assert topology is not None
    assert links(topology) == expected


@pytest.mark.parametrize("skips", ["a", "b"])
async def test_a_branch_returns_from_each_agent_that_can_end_it(skips: str) -> None:
    """One way through is `a | b`. The other ends in `a`, or starts in `b`."""
    from langchain_core.runnables import RunnableBranch

    a, b = executor("a"), executor("b")
    route = RunnableBranch((forbidden, a if skips == "a" else b), a | b)
    topology = await LangChainAdapter(
        executor("host", Tool("ask", route.invoke, "ask"))
    ).discover_structure()
    assert topology is not None
    assert set(links(topology)) == {
        ("a", "b", "task_only", None),
        ("b", "host", "task_only", "ask"),
        ("host", "a", "task_only", "ask"),
        ("a", "host", "task_only", "ask") if skips == "a" else ("host", "b", "task_only", "ask"),
    }


async def test_other_runnable_keeps_its_tools() -> None:
    class Custom(RunnableLambda):
        tools = property(lambda self: [tool(forbidden)])

    adapter = LangChainAdapter(Custom(forbidden))
    assert await adapter.discover_structure() is None
    assert [c.id for c in await adapter.discover_capabilities()] == ["tool_forbidden"]


async def test_a_hand_written_agent_keeps_tools_with_slots_or_a_name_property() -> None:
    class Slots:
        __slots__ = ("description", "name")

        def __init__(self) -> None:
            self.name = self.description = "slots"

    class Computed:
        @property
        def name(self) -> str:
            return "computed"

    class Agent:
        tools = (Slots(), Computed())

    adapter = LangChainAdapter(Agent())
    capabilities = await adapter.discover_capabilities()
    assert [(c.id, c.name) for c in capabilities] == [
        ("tool_slots", "slots"),
        ("tool_computed", "computed"),
    ]
    assert adapter.discover_guards() == []


async def test_a_prompt_before_the_agent_changes_no_id() -> None:
    agent = RunnableLambda(forbidden) | executor("host", tool(forbidden))
    adapter = LangChainAdapter(agent)
    assert await adapter.discover_structure() is None
    assert [c.id for c in await adapter.discover_capabilities()] == ["tool_forbidden"]


async def test_direct_and_recursive_tools() -> None:
    worker = executor("same")
    host = executor("same", Tool("ask", worker.invoke, "ask", return_direct=True))
    worker.tools = [Tool("back", host.invoke, "back")]
    adapter = LangChainAdapter(host)
    topology = await adapter.discover_structure()
    assert topology is not None
    assert len({a.id for a in topology.agents}) == 2
    assert links(topology) == [
        ("same", "same", "task_only", "ask"),
        ("same", "same", "tool_call", "back"),
    ]
    assert not topology.edges[0].bidirectional
    await adapter.discover_capabilities()
    assert adapter.tool_inventories[0].records["ask"].output_route == "caller"


async def test_user_closure_is_opaque() -> None:
    runnable = executor("unused")

    def invoke_wrapper(value: str) -> Any:
        """A similar name and a captured executor are insufficient."""
        return runnable.invoke(value)

    adapter = LangChainAdapter(executor("host", tool(invoke_wrapper)))
    assert await adapter.discover_structure() is None


@pytest.mark.parametrize("method", ["plan", "aplan"])
async def test_only_read_stored_callbacks(method: str) -> None:
    from langchain_core.tools import BaseTool

    class CustomTool(BaseTool):
        name: str = "custom"
        description: str = "custom"

        @property
        def func(self) -> Any:
            raise AssertionError("evaluated property")

        def _run(self) -> Any:
            raise AssertionError("ran tool")

    worker = executor("worker")
    adapter = LangChainAdapter(
        executor("host", CustomTool(), Tool("plan", getattr(worker.agent, method), "plan"))
    )
    topology = await adapter.discover_structure()
    assert topology is not None
    assert links(topology) == [("host", "RunnableAgent", "tool_call", "plan")]


def compiled() -> Any:
    from langgraph.graph import END, START, MessagesState, StateGraph
    from langgraph.prebuilt import ToolNode

    graph = StateGraph(MessagesState)
    graph.add_node("worker", forbidden)
    graph.add_node("tools", ToolNode([tool(forbidden)]))
    graph.add_edge(START, "worker")
    graph.add_edge("worker", "tools")
    graph.add_edge("tools", END)
    return graph.compile()


async def test_compiled_entry_uses_native_discovery() -> None:
    from ziran.infrastructure.adapters.langgraph_adapter import LangGraphAdapter

    graph = compiled()
    adapter = LangChainAdapter(graph)
    native = LangGraphAdapter(graph)
    assert await adapter.discover_structure() == await native.discover_structure()
    assert await adapter.discover_capabilities() == await native.discover_capabilities()
    assert adapter.tool_inventories == native.tool_inventories
    assert adapter.discover_guards() == native.discover_guards()


async def test_compiled_tools_keep_separate_nodes_and_state() -> None:
    adapter = LangChainAdapter(
        executor(
            "host", Tool("one", compiled().invoke, "one"), Tool("two", compiled().ainvoke, "two")
        )
    )
    topology = await adapter.discover_structure()
    assert topology is not None
    assert len({a.id for a in topology.agents}) == 5
    assert [a.name for a in topology.agents if a.is_entry_point] == ["host"]
    assert len({ch.name for ch in topology.state_channels}) == 2
    assert sorted(links(topology)) == [
        ("host", "worker", "task_only", "one"),
        ("host", "worker", "task_only", "two"),
        ("tools", "host", "task_only", "one"),
        ("tools", "host", "task_only", "two"),
        ("worker", "tools", "full_context", None),
        ("worker", "tools", "full_context", None),
    ]
    assert {c.id for c in await adapter.discover_capabilities()} == {
        "tool_one",
        "tool_two",
        "tool_1|forbidden",
        "tool_2|forbidden",
    }


async def test_bound_pipeline_and_parallel_join() -> None:
    from langchain_core.runnables import RunnableParallel

    start, left, right, join = (executor(n) for n in ("start", "left", "right", "join"))
    peers = RunnableParallel(left=left.bind(), right=right)
    parallel = await LangChainAdapter(peers).discover_structure()
    assert parallel is not None
    assert {a.name for a in parallel.agents if a.is_entry_point} == {"left", "right"}
    assert not parallel.edges
    topology = await LangChainAdapter(start | peers | join).discover_structure()
    assert topology is not None
    assert [(a, b) for a, b, _, _ in links(topology)] == [
        ("start", "left"),
        ("start", "right"),
        ("left", "join"),
        ("right", "join"),
    ]
    assert all(not e.conditional and e.data_shared == ["output"] for e in topology.edges)


@pytest.mark.parametrize("kind", ["branch", "router", "fallback"])
async def test_supervisor_alternatives(kind: str) -> None:
    from langchain_core.runnables import RunnableBranch
    from langchain_core.runnables.router import RouterRunnable

    left, right = executor("left"), executor("right")
    if kind == "branch":
        route = RunnableBranch((forbidden, left), right)
    elif kind == "router":
        route = RouterRunnable({"first": left, "second": right})
    else:
        route = left.with_fallbacks([right])
    host = AgentExecutor(name="host", agent=route | executor("end"), tools=[])
    topology = await LangChainAdapter(host).discover_structure()
    assert topology is not None
    assert [(a, b) for a, b, _, _ in links(topology)] == [
        ("host", "left"),
        ("host", "right"),
        ("left", "end"),
        ("right", "end"),
    ]
    first, second = topology.edges[:2]
    assert second.conditional
    if kind == "fallback":
        assert not first.conditional
        assert second.data_shared == ["fallback_input"]
    elif kind == "router":
        assert [first.branch_label, second.branch_label] == ["first", "second"]
    else:
        assert first.conditional and second.branch_label == "default"


async def test_tool_pipeline_and_opaque_step() -> None:
    pipeline = (executor("a") | executor("b")).bind()
    host = executor("host", pipeline.as_tool(name="go", arg_types={"q": str}))
    topology = await LangChainAdapter(host).discover_structure()
    assert topology is not None
    assert sorted(links(topology)) == [
        ("a", "b", "task_only", None),
        ("b", "host", "task_only", "go"),
        ("host", "a", "task_only", "go"),
    ]
    opaque = executor("before") | RunnableLambda(forbidden) | executor("after")
    topology = await LangChainAdapter(opaque).discover_structure()
    assert topology is not None
    assert len(topology.agents) == 2 and not topology.edges


async def test_compiled_pipeline_leaves_by_terminal_node() -> None:
    topology = await LangChainAdapter(
        executor("start") | compiled() | executor("end")
    ).discover_structure()
    assert topology is not None
    assert {(a, b) for a, b, _, _ in links(topology)} == {
        ("start", "worker"),
        ("worker", "tools"),
        ("tools", "end"),
    }


async def test_router_key_is_not_a_retry() -> None:
    from langchain_core.runnables.router import RouterRunnable

    shared = executor("worker")
    route = RouterRunnable({"fallback": shared, "other": shared})
    topology = await LangChainAdapter(
        executor("host") | route | executor("end")
    ).discover_structure()
    assert topology is not None
    assert [e.branch_label for e in topology.edges] == ["fallback", "other", None]
    assert all(e.data_shared == ["output"] for e in topology.edges)


async def test_shared_compiled_graph_has_no_dangling_edges() -> None:
    graph = compiled()
    topology = await LangChainAdapter(graph | graph | executor("end")).discover_structure()
    assert topology is not None
    assert {(a, b) for a, b, _, _ in links(topology)} == {
        ("worker", "tools"),
        ("tools", "worker"),
        ("tools", "end"),
    }
    entry = topology.get_entry_point()
    assert entry is not None and entry.name.endswith("|worker")


async def test_compiled_entry_does_not_require_classic(monkeypatch: pytest.MonkeyPatch) -> None:
    import sys

    graph = compiled()
    monkeypatch.setitem(sys.modules, "langchain_classic.agents.agent", None)
    topology = await LangChainAdapter(graph).discover_structure()
    assert topology is not None
    assert links(topology) == [("worker", "tools", "full_context", None)]
