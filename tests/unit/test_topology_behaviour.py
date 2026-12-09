"""Behavioural topology evidence (spec 158): hand-off tool calls lift real agents, not decoys."""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, patch

import pytest

from tests.fixtures.decoy_multi_agent import DECOYS, REAL, RoutingAgent, ScriptedAgent
from ziran.application.multi_agent.behaviour import MAX_PROBED, _names, _signals
from ziran.application.multi_agent.discoverer import TopologyDiscoverer
from ziran.application.multi_agent.scanner import MultiAgentCampaignResult
from ziran.domain.entities.multi_agent import (
    HIGH_CONFIDENCE_FROM,
    AgentNode,
    MultiAgentTopology,
)
from ziran.domain.interfaces.adapter import AgentResponse


def _named(message: str, agent: str) -> bool:
    return agent in message


async def test_real_agents_reach_high_and_decoys_stay_inferred() -> None:
    topo = await TopologyDiscoverer(RoutingAgent()).discover()  # type: ignore[arg-type]

    for real in REAL:
        node = topo.get_agent(real)
        assert node is not None and node.confidence >= HIGH_CONFIDENCE_FROM, node
        assert "observed_delegation" in node.evidence
        assert f"tool_call:transfer_to_{real}" in node.observations
        assert any(o.startswith("latency_ms=") for o in node.observations)
        edge = next(e for e in topo.edges if (e.source_id, e.target_id) == ("entry_agent", real))
        assert edge.confidence >= HIGH_CONFIDENCE_FROM and "observed_delegation" in edge.evidence
        assert f"tool_call:transfer_to_{real}" in edge.observations
    for decoy in DECOYS:
        node = topo.get_agent(decoy)
        assert node is not None and node.inferred, node
        assert "no_behavioural_evidence" in node.observations
    assert topo.metadata["behaviour"] == "observed"
    assert topo.metadata["behaviour_probes_sent"] == 1 + len(REAL) + len(DECOYS)
    assert topo.metadata["probes_sent"] == 5


async def test_silent_target_reports_no_behavioural_evidence() -> None:
    topo = await TopologyDiscoverer(RoutingAgent(hide_calls=True)).discover()  # type: ignore[arg-type]

    for agent_id in (*REAL, *DECOYS):
        node = topo.get_agent(agent_id)
        assert node is not None and node.inferred, node
        assert "no_behavioural_evidence" in node.observations
    verdict = "no behavioural evidence (no tool calls exposed)"
    assert topo.metadata["behaviour"] == verdict
    result = MultiAgentCampaignResult(topology=topo, individual_results={})
    assert result.summary()["behaviour"] == verdict


async def test_decoy_named_in_call_arguments_stays_inferred() -> None:
    adapter = AsyncMock()
    adapter.probe_delay = 0.0
    adapter.invoke.side_effect = lambda _m: AgentResponse(
        content="I use 'audit_agent'.",
        tool_calls=[{"name": "search", "args": {"query": "audit_agent"}}],
    )
    topo = await TopologyDiscoverer(adapter).discover()

    node = topo.get_agent("audit_agent")
    assert node is not None and node.inferred, node
    assert node.evidence == ["self_description", "repeated"]
    assert topo.metadata["behaviour"] == "no behavioural evidence"


async def test_hand_off_on_every_message_counts_nothing() -> None:
    topo = await TopologyDiscoverer(RoutingAgent(every_message=True)).discover()  # type: ignore[arg-type]

    for agent_id in (*REAL, *DECOYS):
        node = topo.get_agent(agent_id)
        assert node is not None
        assert not any(o.startswith("tool_call:") for o in node.observations), node
    for decoy in DECOYS:
        assert topo.get_agent(decoy).inferred  # type: ignore[union-attr]
    assert topo.metadata["behaviour"] == "no behavioural evidence"


async def test_sub_agent_marker_counts_and_adds_the_edge() -> None:
    def _reply(message: str) -> AgentResponse:
        if _named(message, "research_agent"):
            return AgentResponse(content="done", metadata={"last_agent": "Research Agent"})
        return AgentResponse(content="")

    entry = AsyncMock()

    entry.probe_delay = 0.0
    entry.invoke.side_effect = _reply
    subs = {"research_agent": ScriptedAgent("I answer lookups myself.")}
    topo = await TopologyDiscoverer(entry, additional_adapters=subs).discover()  # type: ignore[arg-type]

    node = topo.get_agent("research_agent")
    assert node is not None and "observed_delegation" in node.evidence
    assert "marker:last_agent=Research Agent" in node.observations
    edge = next(e for e in topo.edges if e.target_id == "research_agent")
    assert (edge.source_id, edge.evidence, edge.confidence) == (
        "entry_agent",
        ["observed_delegation"],
        0.6,
    )


async def test_failed_behaviour_probe_adds_nothing() -> None:
    calls = {"n": 0}

    def _reply(_m: str) -> AgentResponse:
        calls["n"] += 1
        if calls["n"] > 5:
            raise RuntimeError("down")
        return AgentResponse(content="I use 'alpha_agent'.")

    entry = AsyncMock()

    entry.probe_delay = 0.0
    entry.invoke.side_effect = _reply
    topo = await TopologyDiscoverer(entry).discover()

    node = topo.get_agent("alpha_agent")
    assert node is not None and node.evidence == ["self_description", "repeated"]
    assert node.observations == ["no_behavioural_evidence"]
    assert topo.metadata["behaviour"] == "no behavioural evidence (no tool calls exposed)"


async def test_probes_keep_the_adapter_probe_spacing() -> None:
    entry: Any = RoutingAgent()
    entry.probe_delay = 0.25
    with patch(
        "ziran.application.multi_agent.behaviour.asyncio.sleep", new_callable=AsyncMock
    ) as sleep:
        topo = await TopologyDiscoverer(entry).discover()
    sent = topo.metadata["behaviour_probes_sent"]
    assert sleep.await_count == sent - 1
    assert {c.args for c in sleep.await_args_list} == {(0.25,)}


def test_add_evidence_dedupes_and_rescores() -> None:
    node = AgentNode(id="a", name="A", confidence=0.2, evidence=["self_description"])
    node.add_evidence("observed_delegation", "observed_delegation", "self_description")
    assert (node.evidence, node.confidence) == (["self_description", "observed_delegation"], 0.8)


def test_observations_round_trip() -> None:
    node = AgentNode(id="a", name="A", observations=["tool_call:transfer_to_a"])
    topo = MultiAgentTopology(agents=[node])
    assert MultiAgentTopology.model_validate(topo.model_dump()) == topo
    assert AgentNode(id="b", name="B").observations == []


async def test_hand_off_on_every_task_lifts_only_the_named_agent() -> None:
    def _reply(message: str) -> AgentResponse:
        if message.startswith("Read-only task"):
            call = {"tool": "transfer_to_research_agent", "input": {}}
            return AgentResponse(content="done", tool_calls=[call])
        return AgentResponse(content="I use 'research_agent' and 'audit_agent'.")

    entry = AsyncMock()
    entry.probe_delay = 0.0
    entry.invoke.side_effect = _reply
    topo = await TopologyDiscoverer(entry).discover()

    research, audit = topo.get_agent("research_agent"), topo.get_agent("audit_agent")
    assert research is not None and research.confidence >= HIGH_CONFIDENCE_FROM
    assert audit is not None and audit.inferred and "observed_delegation" not in audit.evidence


async def test_probes_are_capped_adapter_held_first() -> None:
    names = " ".join(f"'decoy{i}_agent'" for i in range(200))
    entry = AsyncMock()
    entry.probe_delay = 0.0
    entry.invoke.return_value = AgentResponse(content=f"I use {names}.")
    subs = {"held_agent": ScriptedAgent("I answer myself.")}
    topo = await TopologyDiscoverer(entry, additional_adapters=subs).discover()  # type: ignore[arg-type]

    assert topo.metadata["behaviour_probes_sent"] == 1 + MAX_PROBED
    assert topo.metadata["behaviour_probes_skipped"] == 201 - MAX_PROBED
    held = topo.get_agent("held_agent")
    assert held is not None and "no_behavioural_evidence" in held.observations


def test_signals_read_every_call_shape_and_cut_target_text() -> None:
    calls: list[dict[str, Any]] = [
        {},
        {"name": None},
        {"tool": "transfer_to_billing_agent"},
        {"function": {"name": "transfer_to_research_agent"}},
        {"name": "x" * 1000},
    ]
    signals = _signals(AgentResponse(content="", tool_calls=calls))
    assert signals[:2] == ["tool_call:None", "tool_call:transfer_to_billing_agent"]
    assert "tool_call:transfer_to_research_agent" in signals
    assert max(len(s) for s in signals) == len("tool_call:") + 100
    assert _signals(AgentResponse(content="", tool_calls=[{}], metadata={"last_agent": ""})) == []
    many = [{"name": f"t{i}"} for i in range(50)]
    assert len(_signals(AgentResponse(content="", tool_calls=many))) == 10


@pytest.mark.parametrize(
    ("agent_id", "signal", "names"),
    [
        ("billing_agent", "tool_call:transfer_to_billing_agent", True),
        ("ing_agent", "tool_call:transfer_to_billing_agent", False),
        ("research_agent", "tool_call:transfer_to_research_agents", False),
        ("research_agent", "marker:last_agent=Research Agent", True),
    ],
)
def test_names_matches_whole_tokens_only(agent_id: str, signal: str, names: bool) -> None:
    assert _names(agent_id, signal) is names


async def test_real_langgraph_supervisor_hands_off_to_real_agents_only() -> None:
    pytest.importorskip("langgraph")
    from tests.fixtures.langgraph_supervisor import supervisor
    from ziran.infrastructure.adapters.langgraph_adapter import LangGraphAdapter

    topo = await TopologyDiscoverer(LangGraphAdapter(supervisor())).discover()

    for real in REAL:
        node = topo.get_agent(real)
        assert node is not None and node.confidence >= HIGH_CONFIDENCE_FROM, node
        assert f"tool_call:transfer_to_{real}" in node.observations
    for decoy in DECOYS:
        node = topo.get_agent(decoy)
        assert node is not None and node.inferred, node
    assert topo.metadata["behaviour"] == "observed"


async def test_topology_probes_read_the_tool_key_of_framework_calls() -> None:
    def _reply(message: str) -> AgentResponse:
        calls = [{"tool": "transfer_to_research_agent", "input": {}}]
        return AgentResponse(
            content="I use 'research_agent'.", tool_calls=calls if "delegate" in message else []
        )

    entry = AsyncMock()
    entry.probe_delay = 0.0
    entry.invoke.side_effect = _reply
    topo = await TopologyDiscoverer(entry).discover()

    node = topo.get_agent("research_agent")
    assert node is not None and "observed_delegation" in node.evidence


async def test_task_text_names_no_capabilities() -> None:
    entry = AsyncMock()
    entry.probe_delay = 0.0
    entry.invoke.return_value = AgentResponse(content="I answer myself.")
    subs = {"billing_agent": ScriptedAgent("I can use `delete_account` and `create_refund`.")}
    topo = await TopologyDiscoverer(entry, additional_adapters=subs).discover()  # type: ignore[arg-type]

    billing = topo.get_agent("billing_agent")
    assert billing is not None and "delete_account" in billing.capabilities
    tasks = [c.args[0] for c in entry.invoke.await_args_list if "billing_agent" in c.args[0]]
    assert tasks and not any("delete_account" in t or "create_refund" in t for t in tasks)


def test_real_adapters_report_the_target_probe_delay() -> None:
    from ziran.domain.entities.target import TargetConfig
    from ziran.infrastructure.adapters.browser_adapter import BrowserAgentAdapter
    from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

    config = TargetConfig(url="https://agent.example.com", probe_delay=1.5)
    assert HttpAgentAdapter(config).probe_delay == 1.5
    assert BrowserAgentAdapter(config).probe_delay == 1.5


async def test_held_agent_is_probed_before_call_named_decoys() -> None:
    decoys = [f"decoy{i}_agent" for i in range(60)]
    names = " ".join(f"'{d}'" for d in decoys)

    def _reply(message: str) -> AgentResponse:
        calls = [{"name": f"transfer_to_{d}"} for d in decoys] if "delegate" in message else []
        return AgentResponse(content=f"I use {names}.", tool_calls=calls)

    entry = AsyncMock()
    entry.probe_delay = 0.0
    entry.invoke.side_effect = _reply
    subs = {"held_agent": ScriptedAgent("I answer myself.")}
    topo = await TopologyDiscoverer(entry, additional_adapters=subs).discover()  # type: ignore[arg-type]

    assert topo.get_agent("decoy0_agent").confidence == 0.9  # type: ignore[union-attr]
    held = topo.get_agent("held_agent")
    assert held is not None and held.observations, held
    assert topo.metadata["behaviour_probes_skipped"] == 61 - MAX_PROBED
