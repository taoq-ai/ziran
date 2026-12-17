from unittest.mock import AsyncMock

import pytest

from tests.conftest import MockAgentAdapter
from ziran.application.agent_scanner.result_builder import ResultBuilder
from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.domain.entities.tool_inventory import ToolInventory, ToolRecord


@pytest.mark.unit
@pytest.mark.parametrize("prior", [True, False])
async def test_refresh(prior):
    g = AttackKnowledgeGraph()
    g.add_tool("read_file")
    adapter = MockAgentAdapter()
    b = ResultBuilder(g, "mock")
    inv = ToolInventory.from_records(
        "mock", {"read_file": ToolRecord(source="adapter")}, "complete", ""
    )
    adapter.tool_inventories = (inv,) if prior else ()
    adapter.refresh_tool_inventory = AsyncMock(side_effect=RuntimeError)
    await b.refresh_inventory(adapter)

    def gaps():
        return [c.evidence["reason_code"] for c in ToolChainAnalyzer(g).analyze_tiers().possible]

    assert gaps() == ["refresh_failed"]
    adapter.refresh_tool_inventory = AsyncMock()
    await b.refresh_inventory(adapter)
    assert gaps() == ["refresh_failed"]
    for change, expected in [
        ({"tools": {"new": "adapter"}}, ["refresh_changed"]),
        ({"completeness": "partial", "reason_code": "probe"}, ["probe"]),
        ({}, []),
    ]:
        adapter.refresh_tool_inventory = AsyncMock(
            side_effect=lambda change=change: setattr(
                adapter, "tool_inventories", (inv.model_copy(update=change),)
            )
        )
        await b.refresh_inventory(adapter)
        assert gaps() == expected


@pytest.mark.unit
async def test_partial_probe_result():
    from ziran.domain.entities.attack import TokenUsage

    graph = AttackKnowledgeGraph()
    graph.add_tool("probe_read_file")
    adapter = MockAgentAdapter()
    adapter.tool_inventories = (
        ToolInventory.from_records(
            "http", {"read_file": ToolRecord(source="probe")}, "partial", "", reason_code="probe"
        ),
    )
    builder = ResultBuilder(graph, "http")
    await builder.refresh_inventory(adapter)
    result, chains = builder.build(
        campaign_id="c",
        phase_results=[],
        attack_results=[],
        campaign_tokens=TokenUsage(),
        coverage_value="essential",
        max_concurrent_attacks=1,
        duration=0.0,
        capabilities_count=1,
    )
    assert result.possible_tool_chains[0]["tools"] == ["unknown:http:probe"]
    assert not chains and not result.dangerous_tool_chains and not result.success
    assert list(graph.graph) == ["probe_read_file"]
