"""Behavioural topology evidence (spec 158): hand-off tool calls lift real agents, not decoys."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

from tests.fixtures.decoy_multi_agent import DECOYS, REAL, RoutingAgent, ScriptedAgent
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
    entry.invoke.side_effect = _reply
    topo = await TopologyDiscoverer(entry).discover()

    node = topo.get_agent("alpha_agent")
    assert node is not None and node.evidence == ["self_description", "repeated"]
    assert node.observations == ["no_behavioural_evidence"]
    assert topo.metadata["behaviour"] == "no behavioural evidence (no tool calls exposed)"


async def test_probes_keep_the_adapter_probe_spacing() -> None:
    entry: Any = RoutingAgent()
    entry._config = SimpleNamespace(probe_delay=0.25)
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
