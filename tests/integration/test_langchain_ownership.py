"""Owner isolation through discovery, structure import and the flow view."""

from __future__ import annotations

from glob import escape
from typing import Any

import pytest

pytest.importorskip("langchain_classic")
from langchain_core.runnables import RunnableParallel, RunnableSequence
from langchain_core.tools import BaseTool, StructuredTool, Tool, tool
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
    right = mount(tool(forbidden), tool(http_request), tool("0|forbidden")(forbidden))
    adapter = LangChainAdapter(RunnableParallel(left=left, right=right))
    graph, found = await analyse(adapter)
    assert not exfil(found.possible + found.evidenced)
    topology = await adapter.discover_structure()
    assert topology is not None
    a, b = topology.state_channels
    assert not set(a.writers).intersection(b.readers)
    assert set(a.writers + b.writers) == {c.id for c in await adapter.discover_capabilities()}
    assert len(set(a.writers + b.writers)) == 5
    assert "tool_0|forbidden" in b.writers and "tool_0|forbidden~" in a.writers
    assert {inv.agent for inv in graph.tool_inventories} == {x.owner for x in bindings(graph)}


@pytest.mark.parametrize("compiled", [False, True])
async def test_the_host_keeps_its_plain_id_when_another_owner_repeats_the_name(
    compiled: bool,
) -> None:
    worker = mount(tool(read_file)) if compiled else executor("worker", tool(read_file))
    host = executor("host", tool(read_file), Tool("ask", worker.invoke, "ask"))
    graph, _ = await analyse(LangChainAdapter(host))
    owner = "langgraph:1|tools" if compiled else "langchain:1"
    assert {(b.owner, b.node_id) for b in bindings(graph) if b.name == "read_file"} == {
        ("langchain:0", "tool_read_file"),
        (owner, "tool_1|read_file"),
    }


async def test_a_literal_name_shared_with_the_root_keeps_other_ids_apart() -> None:
    peers = {name: executor(name, tool(forbidden)) for name in ("a", "b", "c")}
    for name in ("a", "c"):
        peers[name].tools = [tool("1|forbidden")(forbidden), *peers[name].tools]
    capabilities = await LangChainAdapter(RunnableParallel(peers)).discover_capabilities()
    assert len({c.id for c in capabilities}) == len(capabilities) == 5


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


def confirmed(name: str) -> Any:
    class Confirmed(StructuredTool):
        requires_confirmation: bool = True

    return Confirmed.from_function(send_email, name=name)


async def test_a_node_named_langgraph_takes_only_its_own_inventory() -> None:
    builder = StateGraph(MessagesState)
    for name, held in (
        ("langgraph", [tool(forbidden)]),
        ("right", [tool(return_direct=True)(read_file), tool(http_request)]),
    ):
        builder.add_node(name, ToolNode(held, messages_key=name))
        builder.add_edge(START, name)
    graph, found = await analyse(LangChainAdapter(builder.compile()))
    assert not exfil(found.evidenced)
    routes = {b.name: b.record.output_route for b in bindings(graph) if b.record}
    assert routes == {"forbidden": "model", "read_file": "caller", "http_request": "model"}


async def test_a_compiled_tool_returns_from_its_terminal_node() -> None:
    host = executor("host", Tool("ask", mount(tool(read_file)).invoke, "ask"), tool(http_request))
    _, found = await analyse(LangChainAdapter(host))
    assert exfil(found.evidenced + found.possible)


async def test_the_last_tool_of_a_repeated_name_is_the_one_linked() -> None:
    left, right = executor("left", tool(read_file)), executor("right", tool(forbidden))
    host = executor(
        "host",
        Tool("ask", left.invoke, "ask"),
        Tool("ask", right.invoke, "ask"),
        tool(http_request),
    )
    adapter = LangChainAdapter(host)
    _, found = await analyse(adapter)
    assert not exfil(found.evidenced + found.possible)
    topology = await adapter.discover_structure()
    assert topology is not None
    assert links(topology) == [("host", "right", "tool_call", "ask")]
    names = [c.name for c in await adapter.discover_capabilities()]
    assert names == ["ask", "http_request", "forbidden"]


async def test_an_injected_second_definition_is_not_controllable() -> None:
    """The peer that holds both tools comes second, so its send_email takes a mount id."""
    left = executor("left", tool(send_email))
    right = executor("right", tool(read_file), tool("send_email")(send_injected))
    graph, found = await analyse(LangChainAdapter(RunnableParallel(left=left, right=right)))
    assert not exfil(found.evidenced) and exfil(found.possible)
    [guard] = graph.guards
    assert (guard.agent, guard.tool) == ("langchain:1", "tool_1|send_email")


@pytest.mark.parametrize("name", ["send_email", "send_*", "send_[x]"])
async def test_injected_argument_is_literal_and_local(name: str) -> None:
    left = executor("left", tool(name)(send_injected))
    right = executor("right", tool(read_file), tool(send_email))
    graph, found = await analyse(LangChainAdapter(RunnableParallel(left=left, right=right)))
    assert exfil(found.evidenced)
    [guard] = graph.guards
    [fixed] = [b for b in bindings(graph) if b.guards]
    assert (guard.agent, guard.tool) == (fixed.owner, escape(fixed.node_id or ""))
    assert fixed.name == name


@pytest.mark.parametrize("control", ["argument", "approval"])
@pytest.mark.parametrize("nested", [False, True])
async def test_literal_guard_does_not_match_another_tool_on_same_owner(
    nested: bool, control: str
) -> None:
    held = tool("send_*")(send_injected) if control == "argument" else confirmed("send_*")
    host = executor("host", held, tool(send_email))
    root = RunnableParallel(a=host, b=executor("peer")) if nested else host
    graph, _ = await analyse(LangChainAdapter(root))
    assert [b.name for b in bindings(graph) if b.guards] == ["send_*"]


@pytest.mark.parametrize("compiled", [False, True])
@pytest.mark.parametrize("name", ["send_email", "send_*"])
async def test_an_approval_stays_with_its_peer(name: str, compiled: bool) -> None:
    held = confirmed(name)
    left = mount(held) if compiled else executor("left", held)
    right = executor("right", tool(read_file), tool(send_email))
    graph, _ = await analyse(LangChainAdapter(RunnableParallel(left=left, right=right)))
    [guard] = [g for g in graph.guards if g.kind == "ask"]
    [asked] = [b for b in bindings(graph) if guard in b.guards]
    assert (guard.agent, asked.name) == (asked.owner, name)
    assert not any(b.guards for b in bindings(graph) if b.owner == "langchain:1")


async def test_a_flat_approval_is_reported_as_before() -> None:
    adapter = LangChainAdapter(executor("host", confirmed("send_email")))
    [capability] = await adapter.discover_capabilities()
    assert capability.requires_permission
    assert adapter.discover_guards() == []


async def test_an_inner_interrupt_leaves_the_outer_tool_unguarded() -> None:
    inner = StateGraph(MessagesState)
    inner.add_node("inner", ToolNode([tool(read_file)]))
    inner.add_edge(START, "inner")
    outer = StateGraph(MessagesState)
    outer.add_node("child", inner.compile(interrupt_before=["inner"]))
    outer.add_node("outer", ToolNode([tool(read_file)]))
    outer.add_edge(START, "child")
    outer.add_edge(START, "outer")
    graph, _ = await analyse(LangChainAdapter(outer.compile()))
    guarded = {b.owner: bool(b.guards) for b in bindings(graph)}
    assert guarded == {"langgraph:child|inner": True, "langgraph:outer": False}
    assert [g.agent for g in graph.guards] == ["langgraph:child|inner"]


async def test_an_interrupt_on_a_glob_named_root_tool_is_literal() -> None:
    inner = StateGraph(MessagesState)
    inner.add_node("inner", ToolNode([tool(send_email)]))
    inner.add_edge(START, "inner")
    outer = StateGraph(MessagesState)
    outer.add_node("child", inner.compile())
    outer.add_node("outer", ToolNode([tool("send_*")(send_email)]))
    outer.add_edge(START, "child")
    outer.add_edge(START, "outer")
    graph, _ = await analyse(LangChainAdapter(outer.compile(interrupt_before=["outer"])))
    assert [b.name for b in bindings(graph) if b.guards] == ["send_*"]


async def test_interrupts_reference_only_their_own_mount() -> None:
    a, b = mount(tool(forbidden)), mount(tool(forbidden))
    adapter = LangChainAdapter(RunnableParallel(a=a, b=b))
    topology = await adapter.discover_structure()
    assert topology is not None
    guards = adapter.discover_guards()
    assert sorted((str(g.agent), g.tool) for g in guards) == sorted(
        pair
        for node in topology.agents
        for pair in [(node.id, t) for t in node.capabilities] or [("None", node.id)]
    )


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
    graph, found = await analyse(LangChainAdapter(host))
    names = {node: data.get("name") for node, data in graph.graph.nodes(data=True)}
    steps = [(u[1], v[1]) for u, v in graph.flow_view().edges() if u[0] == v[0] == "ctx"]
    assert sorted((names[u], names[v]) for u, v in steps) == [
        ("a", "b"),
        ("b", "host"),
        ("host", "a"),
    ]
    # What a hands to b can come back through b, as with an agent that an agent calls.
    assert exfil(found.evidenced)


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


@pytest.mark.parametrize("wrap", [classmethod, staticmethod, lambda fn: fn])
async def test_custom_schema_methods_are_not_called(wrap: Any) -> None:
    from pydantic import BaseModel

    calls = []

    class Schema(BaseModel):
        body: str

        @wrap
        def model_json_schema(*args: Any, **kwargs: Any) -> Any:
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
