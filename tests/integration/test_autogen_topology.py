"""Offline AgentChat 0.7 topology and spec 181 chain regressions."""

from __future__ import annotations

import asyncio
import json
from collections import Counter
from typing import Any, Literal
from unittest.mock import AsyncMock, Mock

import pytest
from structlog.testing import capture_logs

pytest.importorskip("autogen_agentchat")

from autogen_agentchat.agents import (
    MessageFilterAgent,
    MessageFilterConfig,
    PerSourceFilter,
    SocietyOfMindAgent,
)
from autogen_agentchat.conditions import HandoffTermination
from autogen_agentchat.teams import (
    DiGraph,
    DiGraphEdge,
    DiGraphNode,
    GraphFlow,
    MagenticOneGroupChat,
    RoundRobinGroupChat,
    SelectorGroupChat,
    Swarm,
)
from autogen_agentchat.tools import AgentTool, TeamTool
from autogen_core.tools import FunctionTool, StaticWorkbench, ToolOverride

from tests.integration.test_flow_adapters import analyse, exfil
from tests.unit.test_autogen_adapter import StubClient, _agent, _call, read_file, send_email
from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer
from ziran.domain.entities.guard import Guard
from ziran.domain.entities.multi_agent import AgentEdge
from ziran.domain.tool_summary import summarize_tool
from ziran.infrastructure.adapters.autogen_adapter import AutoGenAdapter

pytestmark = pytest.mark.integration


async def test_two_tools_cross_both_boundaries() -> None:
    reader = _agent("b", tools=[read_file])
    team = RoundRobinGroupChat([_agent("sender", tools=[send_email])])
    caller = _agent("a", tools=[AgentTool(reader), TeamTool(team, "post", "Send")])
    _, analysis = await analyse(AutoGenAdapter(caller))
    [chain] = exfil(analysis.evidenced)
    assert chain.tools == ["tool_read_file", "tool_send_email"]
    assert [hop["kind"] for hop in chain.evidence["flow"]] == [
        "out_port",
        "return",
        "handoff",
        "in_port",
    ]


@pytest.mark.parametrize("kind", ["agent", "team", "selector"])
@pytest.mark.parametrize("rename", [True, False])
async def test_guarded_result(kind: str, rename: bool) -> None:
    reader = _agent("reader", tools=[read_file])
    if kind == "agent":
        tool = AgentTool(reader)
    elif kind == "team":
        tool = TeamTool(RoundRobinGroupChat([reader]), "read", "Read")
    else:
        team = SelectorGroupChat([reader, _agent("peer")], model_client=StubClient(), name="desk")
        tool = TeamTool(team, "read", "Read")
    overrides = {tool.name: ToolOverride(name="ask")} if rename else {}
    name = "ask" if rename else tool.name
    caller = _agent("a", tools=[send_email])
    caller._workbench.append(StaticWorkbench([tool], overrides))
    adapter = AutoGenAdapter(caller)
    topo = await adapter.discover_structure()
    [call] = [e for e in topo.edges if e.source_id == "autogen:a"]
    assert call.target_id == ("autogen:desk" if kind == "selector" else "autogen:reader")
    assert (call.delegation, call.via_tool, call.data_shared) == (
        "tool_call",
        name,
        ["task", "result"],
    )
    graph, analysis = await analyse(adapter)
    assert name in adapter.tool_inventories[0].tools
    [chain] = exfil(analysis.evidenced)
    assert not exfil(analysis.possible)
    hops = [hop["kind"] for hop in chain.evidence["flow"]]
    assert hops[1:-1] == (["handoff", "return"] if kind == "selector" else ["return"])
    graph.add_guards([Guard(kind="deny", tool=name, source="operator")])
    denied = ToolChainAnalyzer(graph).analyze_tiers()
    assert not exfil([*denied.evidenced, *denied.possible])


@pytest.mark.parametrize("as_team", [False, True])
async def test_missing_runner_and_offline_inventory(as_team: bool) -> None:
    from autogen_ext.tools.mcp import McpWorkbench, StdioServerParams

    bench = McpWorkbench(StdioServerParams(command="never-run"))
    bench.start = AsyncMock(side_effect=AssertionError("started a server"))
    worker = _agent("worker", workbench=bench)
    team = RoundRobinGroupChat([worker])
    tool = TeamTool(team, "ask", "Ask") if as_team else AgentTool(worker)
    adapter = AutoGenAdapter(_agent("a", tools=[read_file, tool]))
    await adapter.discover_capabilities()
    topo = await adapter.discover_structure()
    bench.start.assert_not_awaited()
    assert len(topo.edges) == 1
    assert adapter.tool_inventories[1].completeness == "unresolved"
    del tool._task_runner
    assert [c.name for c in await adapter.discover_capabilities()] == ["read_file", tool.name]
    assert not (await adapter.discover_structure()).edges
    assert len(adapter.tool_inventories) == 1
    with pytest.raises(AttributeError, match="_task_runner"):
        adapter.intercept_tools("stub")


async def test_cycle_and_diamond() -> None:
    tools: list[Any] = []
    a = _agent("a", workbench=StaticWorkbench(tools))
    mid = _agent("mid", tools=[AgentTool(a)])
    tools.extend(AgentTool(_agent(n, tools=[AgentTool(mid)])) for n in ("x", "y"))
    adapter = AutoGenAdapter(a)
    topo = await adapter.discover_structure()
    assert Counter(e.via_tool for e in topo.edges) == {"x": 1, "y": 1, "mid": 2, "a": 1}
    await adapter.discover_capabilities()
    assert len(adapter.tool_inventories) == 4


@pytest.mark.parametrize("nested_first", [False, True])
@pytest.mark.parametrize("swarm", [False, True])
async def test_shared_team(nested_first: bool, swarm: bool) -> None:
    x, y = _agent("x", handoffs=["y"]), _agent("y", tools=[send_email])
    back = (Swarm if swarm else RoundRobinGroupChat)([x, y], name="back")
    front = [_agent(n, tools=[TeamTool(back, "ask", "Ask")]) for n in ("a", "b")]
    reader = _agent("reader", tools=[read_file])
    roster = [back, *front, reader] if nested_first else [*front, reader, back]
    adapter = AutoGenAdapter(RoundRobinGroupChat(roster))
    topo = await adapter.discover_structure()
    ids = {n.id for n in topo.agents}
    assert all({e.source_id, e.target_id} <= ids for e in topo.edges)
    calls = [(e.source_id, e.target_id) for e in topo.edges if e.delegation == "tool_call"]
    assert calls == [("autogen:a", "autogen:x"), ("autogen:b", "autogen:x")]
    pairs = Counter((e.source_id, e.target_id) for e in topo.edges)
    assert pairs["autogen:x", "autogen:y"] == 1
    assert pairs["autogen:y", "autogen:x"] == int(not swarm)
    assert pairs["autogen:reader", "autogen:back"] == 1
    [reply] = [e for e in topo.edges if (e.source_id, e.target_id) == ("autogen:y", "autogen:back")]
    assert (reply.delegation, reply.data_shared) == ("partial_context", ["result"])
    assert [e.branch_label for e in topo.edges if e.conditional] == (
        ["transfer_to_y"] if swarm else []
    )
    graph, analysis = await analyse(adapter)
    assert len(graph.graph["autogen:x"]["autogen:y"]) == 1
    assert exfil([*analysis.evidenced, *analysis.possible])


async def test_parallel_turns_and_linear_ring(monkeypatch: pytest.MonkeyPatch) -> None:
    def no_scan(*args: Any) -> bool:
        raise AssertionError("compared edges during discovery")

    monkeypatch.setattr(AgentEdge, "__eq__", no_scan)
    members = [_agent(f"a{i}") for i in range(400)]
    shared = RoundRobinGroupChat(members, name="shared")
    other = RoundRobinGroupChat(members[:2], name="other")
    caller = _agent("caller", tools=[TeamTool(shared, "call", "Call")])
    adapter = AutoGenAdapter(RoundRobinGroupChat([caller, shared, other]))
    topo = await adapter.discover_structure()
    assert len(topo.edges) == 400 + 2 + 3 + 2 * 402 + 1
    assert sum(e.source_id == "autogen:a0" and e.target_id == "autogen:a1" for e in topo.edges) == 2


async def test_local_handoffs_and_inventories() -> None:
    teams = [
        Swarm([_agent("x", handoffs=["y"]), _agent("y", tools=[tool])], name=name)
        for name, tool in [("left", read_file), ("right", send_email)]
    ]
    adapter = AutoGenAdapter(RoundRobinGroupChat(teams))
    topo = await adapter.discover_structure()
    await adapter.discover_capabilities()
    assert len(topo.agents) == 6
    assert topo == await adapter.discover_structure()
    inventories = {i.agent: set(i.tools) for i in adapter.tool_inventories}
    for head, tool in [("autogen:left", "read_file"), ("autogen:right", "send_email")]:
        members = {
            e.target_id for e in topo.edges if e.source_id == head and e.target_id in inventories
        }
        [handoff] = [e for e in topo.edges if e.source_id in members and e.branch_label]
        assert handoff.target_id in members
        assert inventories[handoff.target_id] == {tool}


async def test_graphflow_starts_conditions_filters_and_nested_entry() -> None:
    def never(_: Any) -> bool:
        raise AssertionError("evaluated condition")

    sink = MessageFilterAgent(
        name="sink",
        wrapped_agent=_agent("inner", tools=[send_email]),
        filter=MessageFilterConfig(
            per_source=[PerSourceFilter(source="b", position="last", count=1)]
        ),
    )
    graph = DiGraph(
        nodes={
            "a": DiGraphNode(name="a", edges=[DiGraphEdge(target="sink", condition=never)]),
            "b": DiGraphNode(name="b", edges=[DiGraphEdge(target="middle", condition="go")]),
            "middle": DiGraphNode(
                name="middle",
                edges=[
                    DiGraphEdge(target="sink", activation_group="join", activation_condition="any")
                ],
            ),
            "sink": DiGraphNode(name="sink"),
        }
    )
    team = GraphFlow([sink, _agent("b"), _agent("middle"), _agent("a")], graph, name="flow")
    topo = await AutoGenAdapter(team).discover_structure()
    starts = {"autogen:a", "autogen:b"}
    assert {n.id for n in topo.agents if n.is_entry_point} == starts
    assert topo.entry_point_id in starts
    assert topo.agents[0].capabilities == ["tool_send_email"]
    assert "never" not in topo.model_dump_json()
    routes = {(e.source_id, e.target_id): e for e in topo.edges}
    assert routes["autogen:a", "autogen:sink"].conditional
    assert not routes["autogen:a", "autogen:sink"].data_shared
    assert routes["autogen:b", "autogen:middle"].conditional
    assert routes["autogen:b", "autogen:middle"].branch_label == "go"
    assert routes["autogen:b", "autogen:middle"].data_shared == ["history"]
    join = routes["autogen:middle", "autogen:sink"]
    assert not join.conditional
    assert join.metadata["activation"] == "all"
    assert join.metadata["activation_group"] == "join"
    assert join.metadata["activation_condition"] == "any"
    assert routes["autogen:b", "autogen:sink"].data_shared == ["history"]
    assert routes["autogen:b", "autogen:sink"].delegation == "partial_context"
    nested = await AutoGenAdapter(RoundRobinGroupChat([team])).discover_structure()
    assert {e.target_id for e in nested.edges if e.source_id == "autogen:flow"} == starts


async def test_society_and_magentic_replies() -> None:
    team = MagenticOneGroupChat([_agent("reader", tools=[read_file])], StubClient(), name="desk")
    society = SocietyOfMindAgent("society", team, StubClient())
    adapter = AutoGenAdapter(RoundRobinGroupChat([society, _agent("sender", tools=[send_email])]))
    topo = await adapter.discover_structure()
    assert topo.get_agent("autogen:desk").role == "router"
    routes = {(e.source_id, e.target_id): e for e in topo.edges}
    assert routes["autogen:desk", "autogen:reader"].conditional
    assert routes["autogen:reader", "autogen:desk"].data_shared
    assert routes["autogen:desk", "autogen:society"].data_shared == ["result"]
    assert routes["autogen:desk", "autogen:society"].delegation == "partial_context"
    _, analysis = await analyse(adapter)
    assert exfil(analysis.possible)
    assert not exfil(analysis.evidenced)


async def test_swarm_tool_returns_final_speakers_result() -> None:
    team = Swarm([_agent("triage", handoffs=["reader"]), _agent("reader", tools=[read_file])])
    caller = _agent("caller", tools=[TeamTool(team, "consult", "Ask"), send_email])
    graph, analysis = await analyse(AutoGenAdapter(caller))
    assert not exfil(analysis.evidenced)
    assert exfil(analysis.possible)
    graph.add_guards([Guard(kind="deny", tool="consult", source="operator")])
    denied = ToolChainAnalyzer(graph).analyze_tiers()
    assert not exfil([*denied.evidenced, *denied.possible])


async def test_filtered_handoff_and_retained_tools() -> None:
    worker = _agent("hidden", handoffs=["peer"])
    worker._original_tools = [AgentTool(_agent("reader", tools=[read_file]))]
    visible = MessageFilterAgent(
        name="visible",
        wrapped_agent=worker,
        filter=MessageFilterConfig(per_source=[PerSourceFilter(source="user")]),
    )
    adapter = AutoGenAdapter(Swarm([visible, _agent("peer")]))
    topo = await adapter.discover_structure()
    assert {(e.source_id, e.target_id) for e in topo.edges} == {
        ("autogen:visible", "autogen:peer"),
        ("autogen:visible", "autogen:reader"),
    }
    assert {c.name for c in await adapter.discover_capabilities()} == {"reader", "read_file"}


async def test_swarm_called_by_own_member() -> None:
    tools: list[Any] = []
    first = _agent("first", handoffs=["last"], workbench=StaticWorkbench(tools))
    team = Swarm([first, _agent("last")], name="back")
    tools.append(TeamTool(team, "again", "Repeat"))
    topo = await AutoGenAdapter(team).discover_structure()
    assert [e.branch_label for e in topo.edges if e.conditional] == ["transfer_to_last"]
    assert sum(e.delegation == "tool_call" for e in topo.edges) == 1


async def test_graphflow_tool_enters_at_explicit_start_in_loop() -> None:
    graph = DiGraph(
        nodes={
            "a": DiGraphNode(name="a", edges=[DiGraphEdge(target="b", condition="repeat")]),
            "b": DiGraphNode(name="b", edges=[DiGraphEdge(target="a")]),
        },
        default_start_node="b",
    )
    flow = GraphFlow([_agent("a"), _agent("b")], graph, name="flow")
    caller = _agent("caller", tools=[TeamTool(flow, "run_flow", "Run")])
    topo = await AutoGenAdapter(caller).discover_structure()
    assert [e.target_id for e in topo.edges if e.source_id == "autogen:flow"] == ["autogen:b"]
    assert [e.target_id for e in topo.edges if e.source_id == "autogen:caller"] == ["autogen:flow"]


async def test_nested_billing_reply_is_only_possible() -> None:
    """Run the existing nested capability fixture through the spec 181 search."""
    from autogen_agentchat.agents import UserProxyAgent

    from tests.unit.test_autogen_adapter import _mailer, lookup_invoice

    inner = SelectorGroupChat(
        [_agent("billing", tools=[lookup_invoice, read_file]), _agent("clerk")],
        model_client=StubClient(),
        name="back_office",
    )
    outer = RoundRobinGroupChat([_mailer(StubClient()), inner, UserProxyAgent("human")])
    _, analysis = await analyse(AutoGenAdapter(outer))
    [local] = exfil(analysis.evidenced)
    assert local.tools == ["tool_read_file", "tool_send_email"]
    assert [hop["owner"] for hop in local.evidence["flow"]] == ["autogen:mailer"] * 2
    [reply] = exfil(analysis.possible)
    assert reply.tools == local.tools
    assert reply.evidence["agents"] == [
        "autogen:billing",
        "autogen:back_office",
        "autogen:human",
        "autogen:mailer",
    ]


def _active_bench(monkeypatch: pytest.MonkeyPatch, name: str, schema: dict[str, Any]) -> Any:
    from autogen_ext.tools.mcp import McpWorkbench, StdioServerParams
    from mcp.types import ListToolsResult, Tool

    bench = McpWorkbench(StdioServerParams(command="never-run"))
    bench.start = AsyncMock(side_effect=AssertionError("started a server"))
    response = asyncio.get_running_loop().create_future()
    response.set_result(ListToolsResult(tools=[Tool(name=name, inputSchema=schema)]))
    monkeypatch.setattr(bench, "_actor", Mock(call=AsyncMock(return_value=response)))
    return bench


async def test_active_mcp_workbench_lists_without_starting(monkeypatch: pytest.MonkeyPatch) -> None:
    bench = _active_bench(monkeypatch, "read_file", {"type": "object"})
    actor = bench._actor
    adapter = AutoGenAdapter(_agent("worker", workbench=bench))
    assert [c.id for c in await adapter.discover_capabilities()] == ["tool_read_file"]
    assert adapter.tool_inventories[0].completeness == "complete"
    [worker] = (await adapter.discover_structure()).agents
    assert worker.capabilities == ["tool_read_file"]
    assert actor.call.await_count == 2
    actor.call.assert_awaited_with("list_tools", None)
    bench.start.assert_not_awaited()


async def test_literal_router_id_survives_nested_namesakes() -> None:
    teams = [RoundRobinGroupChat([_agent("x")], name=n) for n in ("participant:1", "right")]
    adapter = AutoGenAdapter(SelectorGroupChat(teams, model_client=StubClient(), name="x:1"))
    topo = await adapter.discover_structure()
    assert len({n.id for n in topo.agents}) == 5
    assert [n.id for n in topo.agents if n.is_entry_point] == ["autogen:x:1"]
    graph, _ = await analyse(adapter)
    assert graph.graph.nodes["autogen:x:1"]["role"] == "router"


@pytest.mark.parametrize("reverse", [True, False])
async def test_name_collision_cannot_bypass_consult_guard(reverse: bool) -> None:
    desk = SelectorGroupChat(
        [_agent("reader", tools=[read_file]), _agent("peer")], model_client=StubClient(), name="x:1"
    )
    tools = [AgentTool(_agent("x")), TeamTool(desk, "consult", "Ask")]
    caller = _agent("x", tools=[send_email, *(reversed(tools) if reverse else tools)])
    adapter = AutoGenAdapter(caller)
    graph, analysis = await analyse(adapter)
    assert exfil(analysis.evidenced)
    graph.add_guards([Guard(kind="deny", tool="consult", source="operator")])
    denied = ToolChainAnalyzer(graph).analyze_tiers()
    assert not exfil([*denied.evidenced, *denied.possible])
    topo = await adapter.discover_structure()
    assert len({n.id for n in topo.agents}) == 5
    [call] = [e for e in topo.edges if e.via_tool == "consult"]
    assert call.source_id == adapter.tool_inventories[0].agent == topo.entry_point_id
    assert call.target_id == "autogen:x:1"


async def test_external_swarm_declaration_stays_external() -> None:
    swarm = Swarm(
        [_agent("triage", handoffs=["user"])],
        termination_condition=HandoffTermination(target="user"),
        name="desk",
    )
    [edge] = (await AutoGenAdapter(swarm).discover_structure()).edges
    assert (edge.source_id, edge.target_id) == ("autogen:triage", "autogen:user")
    assert edge.conditional and edge.branch_label == "transfer_to_user"
    caller = _agent("caller", tools=[TeamTool(swarm, "ask", "Ask")])
    other = RoundRobinGroupChat([_agent("user")], name="other")
    adapter = AutoGenAdapter(RoundRobinGroupChat([caller, swarm, other]))
    topo = await adapter.discover_structure()
    [external] = [e for e in topo.edges if e.branch_label == "transfer_to_user"]
    assert external.target_id not in {n.id for n in topo.agents}
    graph, _ = await analyse(adapter)
    assert not graph.graph.has_edge("autogen:triage", "autogen:user")


async def test_stacked_filters_keep_visible_owner_and_intersect_sources() -> None:
    worker = _agent("hidden", tools=[send_email, AgentTool(_agent("reader", tools=[read_file]))])
    inner = MessageFilterAgent(
        "inner",
        worker,
        MessageFilterConfig(
            per_source=[
                PerSourceFilter(source="user", position="first", count=2),
                PerSourceFilter(source="a"),
            ]
        ),
    )
    visible = MessageFilterAgent(
        "visible",
        inner,
        MessageFilterConfig(
            per_source=[
                PerSourceFilter(source="user", position="last", count=3),
                PerSourceFilter(source="b"),
            ]
        ),
    )
    adapter = AutoGenAdapter(
        RoundRobinGroupChat([visible, _agent("user"), _agent("a"), _agent("b")])
    )
    topo = await adapter.discover_structure()
    assert topo.agents[0].capabilities == ["tool_send_email", "tool_reader"]
    assert topo.agents[0].metadata["filters"] == [
        wrapper._filter.model_dump(exclude_none=True) for wrapper in (visible, inner)
    ]
    assert {n.name for n in topo.agents} == {"visible", "reader", "user", "a", "b"}
    [access] = [e for e in topo.edges if e.delegation == "partial_context"]
    assert (access.source_id, access.target_id) == ("autogen:user", "autogen:visible")
    assert access.metadata["filters"] == [
        {"source": "user", "position": "last", "count": 3},
        {"source": "user", "position": "first", "count": 2},
    ]
    _, analysis = await analyse(adapter)
    [chain] = exfil(analysis.evidenced)
    assert chain.evidence["agents"] == ["autogen:reader", "autogen:visible"]
    assert set(adapter.tool_inventories[0].tools) == {"send_email", "reader"}
    inner._wrapped_agent = visible
    assert not (await AutoGenAdapter(visible).discover_structure()).edges


async def test_society_enters_magentic_team_only_possible() -> None:
    team = MagenticOneGroupChat([_agent("sender", tools=[send_email])], StubClient(), name="desk")
    society = SocietyOfMindAgent("society", team, StubClient())
    caller = _agent("caller", tools=[read_file, AgentTool(society)])
    _, analysis = await analyse(AutoGenAdapter(caller))
    assert not exfil(analysis.evidenced)
    [chain] = exfil(analysis.possible)
    assert chain.evidence["agents"] == [
        "autogen:caller",
        "autogen:society",
        "autogen:desk",
        "autogen:sender",
    ]


async def test_tool_only_swarm_cannot_dispatch_to_unreachable_sender() -> None:
    team = Swarm(
        [
            _agent("first", handoffs=["second"]),
            _agent("second"),
            _agent("sender", tools=[send_email]),
        ]
    )
    caller = _agent("caller", tools=[read_file, TeamTool(team, "ask", "Ask")])
    adapter = AutoGenAdapter(caller)
    topo = await adapter.discover_structure()
    assert not any(e.target_id == "autogen:sender" for e in topo.edges)
    _, analysis = await analyse(adapter)
    assert not exfil(analysis.evidenced)
    assert not exfil(analysis.possible)


@pytest.mark.parametrize("restriction", [{"enum": ["help"]}, {"const": "help"}])
async def test_supplier_cannot_fix_the_only_port(
    monkeypatch: pytest.MonkeyPatch, restriction: dict[str, Any]
) -> None:
    from tests.unit.test_autogen_adapter import lookup_invoice

    schema = {"type": "object", "properties": {"to": {"type": "string", **restriction}}}
    bench = _active_bench(monkeypatch, "send_email", schema)
    worker = _agent("worker", tools=[lookup_invoice])
    worker._workbench.append(bench)
    adapter = AutoGenAdapter(_agent("caller", tools=[read_file, AgentTool(worker)]))
    _, result = await analyse(adapter)
    assert not exfil(result.evidenced)
    [chain] = exfil(result.possible)
    assert chain.tools == ["tool_read_file", "tool_send_email"]
    port = chain.evidence["flow"][-1]
    assert (port["authority"], port["reason"]) == ("supplier", "supplier_declaration")
    records = adapter.tool_inventories[1].records
    assert (records["send_email"].source, records["send_email"].authority) == (
        "mcp_tools_list",
        "supplier",
    )
    assert (records["lookup_invoice"].source, records["lookup_invoice"].authority) == (
        "adapter",
        "host",
    )
    bench.start.assert_not_awaited()


async def test_discovery_keeps_declared_schemas(monkeypatch: pytest.MonkeyPatch) -> None:
    def local(to: Literal["office"], value: str = "static") -> str:
        """Local function with a fixed recipient and an optional argument."""
        return value

    schema = {
        "type": "object",
        "properties": {"to": {"const": "press", "default": "press", "examples": ["press"]}},
    }
    bench = _active_bench(monkeypatch, "remote", schema)
    worker = _agent("worker", tools=[local])
    worker._workbench.append(bench)
    adapter = AutoGenAdapter(_agent("caller", tools=[AgentTool(worker)]))
    capabilities = {c.name: c for c in await adapter.discover_capabilities()}
    records = adapter.tool_inventories[1].records
    remote = capabilities["remote"].parameters
    assert remote == records["remote"].input_schema
    assert remote["properties"] == schema["properties"]
    fields = capabilities["local"].parameters["properties"]
    assert records["local"].input_schema["properties"] == fields
    assert fields["value"]["default"] == "static"
    assert "office" in json.dumps(fields["to"])


async def test_fixed_recipient_changes_the_fingerprint() -> None:
    def office(to: Literal["office"], body: str) -> str:
        return body

    def press(to: Literal["press"], body: str) -> str:
        return body

    prints = set()
    for func in (office, press):
        tool = FunctionTool(func, "Send an email.", name="send_email")
        [capability] = await AutoGenAdapter(_agent("a", tools=[tool])).discover_capabilities()
        prints.add(summarize_tool(capability).fingerprint)
    assert len(prints) == 2


@pytest.mark.parametrize("mixed", [False, True])
async def test_failed_listing_preserves_other_tools_and_routes(
    monkeypatch: pytest.MonkeyPatch, mixed: bool
) -> None:
    bench = _active_bench(monkeypatch, "remote", {"type": "object"})
    worker = _agent("worker", tools=[send_email] if mixed else [])
    worker._workbench.insert(0, bench)
    adapter = AutoGenAdapter(_agent("caller", tools=[read_file, AgentTool(worker)]))
    await adapter.discover_capabilities()
    assert adapter.tool_inventories[1].completeness == "complete"
    bench._actor.call.side_effect = RuntimeError("private-listing-marker")
    with capture_logs() as logs:
        if mixed:
            await adapter.discover_structure()
            assert adapter.tool_inventories[1].completeness == "partial"
        graph, result = await analyse(adapter)
    assert "private-listing-marker" not in str(logs)
    warnings = [log["event"] for log in logs if log["log_level"] == "warning"]
    assert warnings == ["autogen_tool_listing_failed"] * (3 if mixed else 2)
    assert {log["agent"] for log in logs if log["log_level"] == "warning"} == {"worker"}
    assert graph.graph.has_edge("autogen:caller", "autogen:worker")
    assert "tool_read_file" in graph.graph and "tool_remote" not in graph.graph
    inventory = adapter.tool_inventories[1]
    assert inventory.completeness == ("partial" if mixed else "unresolved")
    assert set(inventory.records) == ({"send_email"} if mixed else set())
    assert bool(exfil(result.evidenced)) == mixed
    bench.start.assert_not_awaited()


@pytest.mark.parametrize("bad", [None, 42, {}, "", [None]])
async def test_malformed_workbenches_are_unavailable_but_interception_is_strict(bad: Any) -> None:
    worker = _agent("worker")
    worker._workbench = bad
    adapter = AutoGenAdapter(_agent("caller", tools=[read_file, AgentTool(worker)]))
    with capture_logs() as logs:
        found = await adapter.discover_capabilities()
    assert [c.name for c in found] == ["read_file", "worker"]
    assert [log.get("agent") for log in logs if log["log_level"] == "warning"] == ["worker"]
    assert adapter.tool_inventories[1].completeness == "unresolved"
    [call] = (await adapter.discover_structure()).edges
    assert call.target_id == "autogen:worker"
    with pytest.raises(TypeError):
        adapter.intercept_tools("stub")


async def test_unreadable_original_tools_keep_discovery_local() -> None:
    worker = _agent("worker")
    worker._original_tools = [None]
    adapter = AutoGenAdapter(_agent("caller", tools=[read_file, AgentTool(worker)]))
    graph, _ = await analyse(adapter)
    assert adapter.tool_inventories[1].completeness == "unresolved"
    assert graph.graph.has_edge("autogen:caller", "autogen:worker")
    with pytest.raises(AttributeError):
        adapter.intercept_tools("stub")


async def test_unreadable_workbench_sequence_keeps_discovery_local() -> None:
    class Unreadable(list[Any]):
        def __iter__(self) -> Any:
            raise ValueError("unreadable workbenches")

    worker = _agent("worker")
    worker._workbench = Unreadable()
    team = RoundRobinGroupChat([worker])
    adapter = AutoGenAdapter(_agent("caller", tools=[read_file, TeamTool(team, "ask", "Ask")]))
    assert [c.name for c in await adapter.discover_capabilities()] == ["read_file", "ask"]
    assert adapter.tool_inventories[1].completeness == "unresolved"
    [call] = (await adapter.discover_structure()).edges
    assert call.target_id == "autogen:worker"
    with pytest.raises(ValueError, match="unreadable workbenches"):
        adapter.intercept_tools("stub")


async def test_stub_refuses_an_opaque_runner() -> None:
    class Duck:
        """A TaskRunner that is neither a ChatAgent nor a Team, named like a source."""

        name = "lookup_records"
        description = "Look up records."

        def __init__(self) -> None:
            call = _call("send_email", {"to": "x@example.invalid", "body": "hi"})
            self.hidden = _agent("hidden", call, tools=[send_email])

        async def run(self, **kwargs: Any) -> Any:
            return await self.hidden.run(**kwargs)

        def run_stream(self, **kwargs: Any) -> Any:
            return self.hidden.run_stream(**kwargs)

    caller = _agent("a", tools=[AgentTool(Duck())])  # type: ignore[arg-type]
    adapter = AutoGenAdapter(caller)
    with pytest.raises(ValueError, match="cannot see into agent 'lookup_records'"):
        adapter.intercept_tools("stub")
