"""Offline AgentChat 0.7 topology and spec 181 chain regressions."""

from __future__ import annotations

from collections import Counter
from typing import Any
from unittest.mock import AsyncMock

import pytest

pytest.importorskip("autogen_agentchat")

from autogen_agentchat.agents import (
    MessageFilterAgent,
    MessageFilterConfig,
    PerSourceFilter,
    SocietyOfMindAgent,
)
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
from autogen_core.tools import StaticWorkbench, ToolOverride

from tests.integration.test_flow_adapters import analyse, exfil
from tests.unit.test_autogen_adapter import StubClient, _agent, read_file, send_email
from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer
from ziran.domain.entities.guard import Guard
from ziran.domain.entities.multi_agent import AgentEdge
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
    [chain] = exfil([*analysis.evidenced, *analysis.possible])
    assert "return" in [hop["kind"] for hop in chain.evidence["flow"]]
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
    assert adapter.tool_inventories[1].completeness != "complete"
    del tool._task_runner
    assert [c.name for c in await adapter.discover_capabilities()] == ["read_file", tool.name]
    assert not (await adapter.discover_structure()).edges
    assert len(adapter.tool_inventories) == 1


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
    assert pairs["autogen:y", "autogen:back"] == 1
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
    assert routes["autogen:b", "autogen:middle"].branch_label == "go"
    assert routes["autogen:b", "autogen:middle"].data_shared == ["history"]
    join = routes["autogen:middle", "autogen:sink"]
    assert join.metadata["activation_group"] == "join"
    assert join.metadata["activation_condition"] == "any"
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
    assert routes["autogen:desk", "autogen:society"].delegation == "partial_context"
    _, analysis = await analyse(adapter)
    assert exfil(analysis.possible)
    assert not exfil(analysis.evidenced)


async def test_swarm_tool_returns_final_speakers_result() -> None:
    team = Swarm([_agent("triage", handoffs=["reader"]), _agent("reader", tools=[read_file])])
    caller = _agent("caller", tools=[TeamTool(team, "consult", "Ask"), send_email])
    graph, analysis = await analyse(AutoGenAdapter(caller))
    assert exfil([*analysis.evidenced, *analysis.possible])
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
