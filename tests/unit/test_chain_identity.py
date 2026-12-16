"""Surviving findings keep their rule id and type across JSON, SARIF and traces (spec 182,
T008, US5.4): table, typed, local and delegated chains."""

from __future__ import annotations

from typing import Any

import pytest

from tests.unit.test_analyzer_service import _make_session
from tests.unit.test_cicd_suppressions import _campaign
from tests.unit.test_trifecta import READER, _scan_topology
from ziran.application.cicd.sarif import campaign_from_sarif, generate_sarif
from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.application.trace_analysis.analyzer_service import AnalyzerService
from ziran.domain.entities.capability import DangerousChain

pytestmark = pytest.mark.unit

RULES = {"lethal_trifecta": "LT001", "lethal_trifecta_delegated": "LT002"}
TOOLS = ["read_inbox", "read_file", "http_request", "send_email"]


def _flat(typed: bool) -> list[DangerousChain]:
    graph = AttackKnowledgeGraph()
    for t in TOOLS:
        graph.add_tool(t)
    graph.add_co_resident_tools(TOOLS)
    found = ToolChainAnalyzer(graph, typed=typed).analyze_tiers(include_cycles=False)
    return found.evidenced + found.possible


def _ids(rows: list[dict[str, Any]]) -> list[tuple[tuple[str, ...], str, str]]:
    return sorted((tuple(r["tools"]), r["vulnerability_type"], r["tier"]) for r in rows)


async def test_rule_ids_and_types_survive_json_sarif_and_its_reimport() -> None:
    chains = [*_flat(False), *_flat(True), *await _scan_topology(READER, [("reader", "mailer")])]
    types = {c.vulnerability_type for c in chains}
    assert {"data_exfiltration", "lethal_trifecta", "lethal_trifecta_delegated"} <= types
    assert any(t.startswith("typed_") for t in types)
    rows = [c.model_dump(mode="json") for c in chains]
    assert _ids([DangerousChain.model_validate(r).model_dump(mode="json") for r in rows]) == (
        _ids(rows)
    )
    result = _campaign()
    result.dangerous_tool_chains = [r for r in rows if r["tier"] == "evidenced"]
    result.possible_tool_chains = [r for r in rows if r["tier"] == "possible"]
    sarif = generate_sarif(result)
    chain_results = [
        r for r in sarif["runs"][0]["results"] if "vulnerability_type" in r.get("properties", {})
    ]
    assert len(chain_results) == len(rows)
    for r in chain_results:
        vt = r["properties"]["vulnerability_type"]
        assert r["ruleId"] == RULES.get(vt, "CC001")
    back = campaign_from_sarif(sarif)
    assert _ids(back.dangerous_tool_chains + back.possible_tool_chains) == _ids(rows)


@pytest.mark.parametrize("typed", [False, True])
def test_a_trace_of_the_same_tools_keeps_the_static_types(typed: bool) -> None:
    static = {
        (tuple(c.tools), c.vulnerability_type)
        for c in _flat(typed)
        if c.vulnerability_type != "lethal_trifecta"  # a trace adds the order rule
    }
    service = AnalyzerService(None, typed_chains=typed)  # type: ignore[arg-type]
    traced = service.analyze_sessions([_make_session("s", TOOLS + TOOLS)])
    found = {
        (tuple(r["tools"]), r["vulnerability_type"])
        for r in traced.dangerous_tool_chains + traced.possible_tool_chains
    }
    assert static and static <= found
