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
