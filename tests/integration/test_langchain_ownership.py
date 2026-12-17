"""Owner isolation through discovery, structure import and the flow view."""

from __future__ import annotations

from typing import Any

import pytest

pytest.importorskip("langchain_classic")
from langchain_core.runnables import RunnableParallel, RunnableSequence
from langchain_core.tools import BaseTool, Tool, tool
from langgraph.graph import END, START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode

from tests.integration.test_flow_adapters import (
    analyse,
    exfil,
    http_request,
    read_file,
    send_injected,
)
from tests.integration.test_langchain_topology import executor, forbidden, links
from ziran.application.knowledge_graph.flow_ports import bindings
from ziran.infrastructure.adapters.langchain_adapter import LangChainAdapter

pytestmark = pytest.mark.integration


def mount(*tools: Any) -> Any:
    builder = StateGraph(MessagesState)
    builder.add_node("worker", forbidden)
    builder.add_node("tools", ToolNode(tools))
    builder.add_edge(START, "worker")
    builder.add_edge("worker", "tools")
    builder.add_edge("tools", END)
    return builder.compile(interrupt_before=["worker", "tools"])


async def test_parallel_graphs_keep_local_state_and_reserve_literal_ids() -> None:
    left = mount(tool(read_file), tool(forbidden))
    right = mount(tool(forbidden), tool(http_request), tool("0")(forbidden))
    adapter = LangChainAdapter(RunnableParallel(left=left, right=right))
    graph, found = await analyse(adapter)
    assert not exfil(found.possible + found.evidenced)
    topology = await adapter.discover_structure()
    assert topology is not None
    a, b = topology.state_channels
    assert not set(a.writers).intersection(b.readers)
    assert set(a.writers + b.writers) == {c.id for c in await adapter.discover_capabilities()}
    assert len(set(a.writers + b.writers)) == 5
    assert "tool_0" in b.writers
    assert {inv.agent for inv in graph.tool_inventories} == {x.owner for x in bindings(graph)}


@pytest.mark.parametrize("name", ["same", "langchain:1"])
async def test_display_name_cannot_steal_an_inventory(name: str) -> None:
    left = executor(name, tool(forbidden))
    right = executor(name, tool(return_direct=True)(read_file), tool(http_request))
    adapter = LangChainAdapter(RunnableParallel(left=left, right=right))
    graph, found = await analyse(adapter)
    assert not exfil(found.evidenced)
    assert [b.record.output_route for b in bindings(graph) if b.name == "read_file"] == ["caller"]
    assert {inv.agent for inv in graph.tool_inventories} == {b.owner for b in bindings(graph)}


def send_email(body: str, to: str) -> str:
    """Send an email."""
    raise AssertionError


@pytest.mark.parametrize("name", ["send_email", "send_*", "send_[x]"])
async def test_injected_argument_is_literal_and_local(name: str) -> None:
    left = executor("left", tool(name)(send_injected))
    right = executor("right", tool(read_file), tool(send_email))
    graph, found = await analyse(LangChainAdapter(RunnableParallel(left=left, right=right)))
    assert exfil(found.evidenced)
    [guard] = graph.guards
    [fixed] = [b for b in bindings(graph) if b.guards]
    assert (guard.agent, guard.tool) == (fixed.owner, fixed.node_id)
    assert fixed.name == name


async def test_literal_guard_does_not_match_another_tool_on_same_owner() -> None:
    host = executor("host", tool("send_*")(send_injected), tool(send_email))
    graph, _ = await analyse(LangChainAdapter(host))
    assert [b.name for b in bindings(graph) if b.guards] == ["send_*"]


async def test_interrupts_reference_only_their_own_mount() -> None:
    a, b = mount(tool(forbidden)), mount(tool(forbidden))
    adapter = LangChainAdapter(RunnableParallel(a=a, b=b))
    topology = await adapter.discover_structure()
    assert topology is not None
    guards = adapter.discover_guards()
    assert {(g.agent, g.tool) for g in guards} == {
        (node.id, target) for node in topology.agents for target in node.capabilities or [node.id]
    }
    assert len(guards) == 4


async def test_compiled_entry_interrupt_and_reused_graph() -> None:
    graph = mount(tool(forbidden))
    assert {g.tool for g in LangChainAdapter(graph).discover_guards()} == {
        "langgraph:worker",
        "tool_forbidden",
    }
    topology = await LangChainAdapter(graph | graph).discover_structure()
    assert topology is not None
    assert ("tools", "worker", "task_only", None) in links(topology)


@pytest.mark.parametrize("last", [False, True])
async def test_only_terminal_step_returns_to_host(last: bool) -> None:
    a = executor("a", tool(forbidden if last else read_file))
    b = executor("b", tool(read_file if last else forbidden))
    host = executor("host", (a | b).as_tool(name="go", arg_types={"q": str}), tool(http_request))
    adapter = LangChainAdapter(host)
    graph, found = await analyse(adapter)
    assert bool(exfil(found.evidenced)) == last
    topology = await adapter.discover_structure()
    assert topology is not None
    ids = {node.name: node.id for node in topology.agents}
    assert [
        (source, target)
        for source, target, rel in graph.flow_view().edges(data="rel")
        if rel == "return"
    ] == [(("ctx", ids["b"]), ("ctx", ids["host"]))]


async def test_bound_metadata_method_never_imports_worker() -> None:
    worker = executor("worker", tool(read_file))
    host = executor("host", Tool("name", worker.get_name, "name"), tool(http_request))
    adapter = LangChainAdapter(host)
    assert await adapter.discover_structure() is None
    assert [c.name for c in await adapter.discover_capabilities()] == ["name", "http_request"]


async def test_stored_sequence_fields_only() -> None:
    class Sequence(RunnableSequence):
        @property
        def steps(self) -> Any:
            raise AssertionError("evaluated steps")

    sequence = Sequence(executor("a"), executor("b"))
    host = executor("host", Tool("go", sequence.invoke, "go"))
    topology = await LangChainAdapter(host).discover_structure()
    assert topology is not None
    assert ("a", "b", "task_only", None) in links(topology)


async def test_guard_discovery_avoids_tool_getters() -> None:
    calls = []

    class Custom(BaseTool):
        name: str = "custom"
        description: str = "custom"

        @property
        def tool_call_schema(self) -> Any:
            calls.append("schema")
            raise AssertionError

        def _run(self) -> Any:
            raise AssertionError

    child = executor("worker", Custom())
    adapter = LangChainAdapter(executor("host", Tool("go", child.invoke, "go")))
    assert adapter.discover_guards() == []
    assert not calls


async def test_ring_does_not_use_python_call_stack() -> None:
    ring = [executor("same") for _ in range(600)]
    for i, agent in enumerate(ring):
        agent.tools = [Tool("next", ring[(i + 1) % len(ring)].invoke, "next")]
    adapter = LangChainAdapter(ring[0])
    topology = await adapter.discover_structure()
    assert topology is not None
    assert len(topology.agents) == len(topology.edges) == 600
    assert len({c.id for c in await adapter.discover_capabilities()}) == 600


async def test_shared_parallel_dag_and_cycle() -> None:
    step = executor("worker")
    for _ in range(13):
        step = RunnableParallel(a=step, b=step)
    step.steps__["self"] = step
    topology = await LangChainAdapter(executor("start") | step).discover_structure()
    assert topology is not None
    assert len(topology.edges) == 1


async def test_custom_schema_methods_are_not_called() -> None:
    from pydantic import BaseModel

    calls = []

    class Schema(BaseModel):
        body: str

        @classmethod
        def model_json_schema(cls, **kwargs: Any) -> Any:
            calls.append("schema")
            return {}

    adapter = LangChainAdapter(executor("host", Tool("ask", forbidden, "ask", args_schema=Schema)))
    await adapter.discover_capabilities()
    adapter.discover_guards()
    assert not calls


async def test_custom_field_schema_hook_is_not_called() -> None:
    from pydantic import BaseModel, Field

    calls = []

    def annotate(schema: dict[str, Any]) -> None:
        calls.append("annotate")

    class Schema(BaseModel):
        body: str = Field(json_schema_extra=annotate)

    adapter = LangChainAdapter(executor("host", Tool("ask", forbidden, "ask", args_schema=Schema)))
    await adapter.discover_capabilities()
    assert not calls


async def test_graph_discovery_does_not_dispatch_overridden_methods() -> None:
    graph = mount(tool(forbidden))
    graph.get_graph = forbidden
    graph.get_subgraphs = forbidden
    adapter = LangChainAdapter(graph)
    assert await adapter.discover_structure() is not None
    assert len(adapter.discover_guards()) == 2


async def test_direct_pipeline_does_not_return_to_caller_model() -> None:
    pipeline = (executor("a") | executor("b")).as_tool(name="go", arg_types={"q": str})
    pipeline.return_direct = True
    topology = await LangChainAdapter(executor("host", pipeline)).discover_structure()
    assert topology is not None
    assert sorted(links(topology)) == [
        ("a", "b", "task_only", None),
        ("host", "a", "task_only", "go"),
    ]


async def test_compiled_entry_with_duplicate_tools_keeps_distinct_channels() -> None:
    builder = StateGraph(MessagesState)
    for name in ("left", "right"):
        builder.add_node(name, ToolNode([tool(forbidden)], messages_key=name))
        builder.add_edge(START, name)
        builder.add_edge(name, END)
    adapter = LangChainAdapter(builder.compile(interrupt_before=["left"]))
    topology = await adapter.discover_structure()
    assert topology is not None
    left, right = topology.agents
    assert left.capabilities != right.capabilities
    assert {c.id for c in await adapter.discover_capabilities()} == {
        *left.capabilities,
        *right.capabilities,
    }
    [guard] = adapter.discover_guards()
    assert (guard.agent, guard.tool) == (left.id, left.capabilities[0])


async def test_unrecognized_schema_cannot_supply_a_dynamic_renderer() -> None:
    calls = []

    class Unknown:
        def __getattr__(self, name: str) -> Any:
            calls.append(name)
            raise AttributeError(name)

    action = Tool("go", forbidden, "go")
    action.args_schema = Unknown()
    adapter = LangChainAdapter(executor("host", action))
    await adapter.discover_capabilities()
    adapter.discover_guards()
    assert not calls
