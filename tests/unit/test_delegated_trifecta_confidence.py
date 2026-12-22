"""A delegated trifecta over a link below ``INFERRED_BELOW`` is possible, not evidenced (#663)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer
from ziran.application.knowledge_graph.chain_evidence import safe_id
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph, EdgeType
from ziran.domain.entities.guard import Guard, GuardScope
from ziran.domain.entities.multi_agent import INFERRED_BELOW

if TYPE_CHECKING:
    from ziran.domain.entities.capability import DangerousChain

pytestmark = pytest.mark.unit

Rows = dict[str, tuple[str, list[str]]]


Links = list[tuple[str, str, float | None]]


def _chains(agents: dict[str, list[str]], links: Links, *guards: Guard) -> list[DangerousChain]:
    graph = AttackKnowledgeGraph()
    for agent, tools in agents.items():
        graph.add_agent_node(agent, role="worker")
        for tool in tools:
            graph.add_tool(f"tool_{tool}")
            graph.add_edge(agent, f"tool_{tool}", EdgeType.USES_TOOL)
    for source, target, confidence in links:
        extra = {} if confidence is None else {"confidence": confidence}
        graph.add_delegation_edge(source, target, "full_context", {"data_shared": ["x"], **extra})
    graph.add_guards(guards)
    result = ToolChainAnalyzer(graph).analyze_tiers()
    chains = [*result.evidenced, *result.possible]
    return [c for c in chains if c.vulnerability_type.startswith("lethal_trifecta")]


def _rows(agents: dict[str, list[str]], links: Links, *guards: Guard) -> Rows:
    """``agent -> (tier, agents named)`` of the trifecta rows of a graph."""
    return {
        c.evidence["agent"]: (c.tier, c.evidence.get("agents", []))
        for c in _chains(agents, links, *guards)
    }


READER = ["get_customer", "browse_web"]


@pytest.mark.parametrize(
    ("confidence", "tier"),
    [(None, "evidenced"), (INFERRED_BELOW, "evidenced"), (0.49, "possible"), (0.0, "possible")],
)
def test_the_weakest_needed_link_sets_the_tier(confidence: float | None, tier: str) -> None:
    agents = {"reader": READER, "mid": [], "mailer": ["send_email"]}
    links = [("reader", "mid", confidence), ("mid", "mailer", 1.0)]
    assert _rows(agents, links) == {"reader": (tier, ["reader", "mailer"])}


def test_the_fact_of_a_guess_holds_a_bounded_id() -> None:
    reader = "r" * 5000
    [chain] = _chains({reader: READER, "mailer": ["send_email"]}, [(reader, "mailer", 0.1)])
    facts = [f for f in chain.evidence["facts"] if f["reason"] == "low_confidence_edge"]
    assert [(f["kind"], f["subject"]) for f in facts] == [("handoff", safe_id(reader))]


def test_a_certain_route_wins_over_a_guess() -> None:
    agents = {"reader": READER, "guess": ["send_email"], "sure": ["send_email"]}
    links = [("reader", "guess", 0.1), ("reader", "sure", 1.0)]
    assert _rows(agents, links) == {"reader": ("evidenced", ["reader", "sure"])}
    both = [("reader", "sure", 0.1), ("reader", "sure", 1.0)]
    assert _rows(agents, both) == {"reader": ("evidenced", ["reader", "sure"])}


def test_a_guess_at_an_agent_with_every_leg_does_not_hide_a_certain_route() -> None:
    agents = {"reader": READER, "full": [*READER, "send_email"], "sure": ["post_message"]}
    links = [("reader", "full", 0.1), ("reader", "sure", 1.0)]
    assert _rows(agents, links)["reader"] == ("evidenced", ["reader", "sure"])
    assert "reader" not in _rows(agents, links[:1])  # the full agent has the finding


def test_a_guess_does_not_lift_a_restricted_plain_trifecta() -> None:
    agents = {"reader": [*READER, "send_email"], "other": ["post_message"]}
    guard = Guard(
        kind="network_allowlist",
        tool="tool_send_email",
        source="operator",
        scope=GuardScope(hosts=("mail.example",)),
    )
    assert _rows(agents, [("reader", "other", 1.0)], guard)["reader"][0] == "evidenced"
    assert _rows(agents, [("reader", "other", 0.1)], guard)["reader"][0] == "possible"
