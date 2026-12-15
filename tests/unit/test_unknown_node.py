import pytest

from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph, EdgeType
from ziran.domain.entities.guard import Guard
from ziran.domain.entities.tool_inventory import ToolInventory

pytestmark = pytest.mark.unit


def test_gaps():
    g = AttackKnowledgeGraph()
    analyzer = ToolChainAnalyzer(g)
    assert analyzer.analyze_tiers().warnings
    g.tool_inventories = (ToolInventory.from_records("x", {}, "partial", "", reason_code="probe"),)
    assert not analyzer.analyze_tiers().possible
    for i in range(10):
        g.add_tool(f"send_email_{i}")
    (c,) = analyzer.analyze_tiers().possible
    assert c.tools == c.graph_path == ["unknown:x:probe"]
    assert c.risk_level == "medium" and not c.typed
    assert c.vulnerability_type == "incomplete_inventory"
    assert c.evidence["counts"]["possible_sinks"] == 10
    g.add_tool("send_email_z")
    (d,) = analyzer.analyze_tiers().possible
    assert d.evidence["member_digest"] != c.evidence["member_digest"]
    assert d.evidence["possible_sinks"] == c.evidence["possible_sinks"]
    g.add_guards([Guard(kind="deny", tool="*", source="operator")])
    assert not analyzer.analyze_tiers().possible


def test_scopes_and_collision():
    g = AttackKnowledgeGraph()
    for agent in ["x", "y"]:
        g.add_agent_node(agent, metadata={"name": agent + "-name"})
        g.add_tool("read_" + agent)
        g.add_edge(agent, "read_" + agent, EdgeType.USES_TOOL)
    g.add_tool("unknown:x:probe")
    g.tool_inventories = tuple(
        ToolInventory.from_records(
            a, {}, "unresolved", "", reason_code="probe" if a == "x" else None
        )
        for a in ["x", "y-name", "flat"]
    )
    rows = ToolChainAnalyzer(g).analyze_tiers()
    assert not rows.evidenced
    gap = {c.tools[0]: c.evidence for c in rows.possible}
    assert gap["unknown:x:probe"]["possible_sources"] == ["read_x"]
    assert gap["unknown:y-name:unresolved"]["possible_sources"] == ["read_y"]
    assert gap["unknown:flat:unresolved"]["counts"]["possible_sinks"] == 1


def test_trace_inventory_has_no_unknown_participant() -> None:
    graph = AttackKnowledgeGraph()
    graph.add_tool("read_file")
    graph.tool_inventories = (
        ToolInventory.from_records("x", {}, "partial", "", reason_code="trace"),
    )
    assert not ToolChainAnalyzer(graph).analyze_tiers().possible
