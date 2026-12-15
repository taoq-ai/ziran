import subprocess

import pytest

from benchmarks.chain_flows import OUTPUT, metrics, scoring_rows
from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.domain.entities.tool_inventory import ToolInventory

pytestmark = pytest.mark.unit


def test_scores():
    scores = metrics({"a", "b"}, {"a"}, {"b", "c"})
    assert scores["all"]["recall"] == 1
    assert scores["all"]["precision"] == 2 / 3
    assert scores["possible"]["precision_denominator"] == 2
    assert scores["evidenced"]["recall_denominator"] == 2
    assert metrics(set(), set(), set())["possible"]["precision"] is None
    subprocess.run(["git", "check-ignore", "-q", str(OUTPUT)], check=True)


def test_feed():
    graph = AttackKnowledgeGraph()
    for i in range(12):
        graph.add_tool(f"send_email_{i}")
    graph.tool_inventories = (
        ToolInventory.from_records("a", {}, "partial", "", reason_code="probe"),
    )
    analyzer = ToolChainAnalyzer(graph)
    assert len(scoring_rows(analyzer)) == 12
    with pytest.raises(ValueError):
        scoring_rows(analyzer, truncated=True)


def test_skipped_graph_and_grouped_input_are_refused():
    from benchmarks.chain_flows import score

    g = AttackKnowledgeGraph()
    g.warnings.append("Tool chains between tools of one agent were not analysed: over the cap")
    with pytest.raises(ValueError):
        scoring_rows(ToolChainAnalyzer(g))
    with pytest.raises(ValueError):
        score([dict(adapter="fixture", expected=[], rows=[], truncated=True)])
    with pytest.raises(ValueError):
        score(
            [
                dict(
                    adapter="fixture",
                    expected=[],
                    rows=[
                        dict(id="gap", tier="possible", vulnerability_type="incomplete_inventory")
                    ],
                )
            ]
        )
