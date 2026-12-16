"""Each limit of spec 182 through every output (T024, US5.5): the scan result, ``ziran ci``,
SARIF and its re-import, the audit report and its SARIF, and the version 2 baseline."""

from __future__ import annotations

import pytest

from tests.unit.application.test_structure_import import _build
from tests.unit.test_claude_code_baseline import BUILDER_TOOLS, RESEARCHER_TOOLS, _agent, _scan
from ziran.application.cicd.gate import QualityGate
from ziran.application.cicd.sarif import (
    campaign_from_sarif,
    generate_audit_sarif,
    generate_sarif,
)
from ziran.application.knowledge_graph import chain_analyzer, flow_search
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.application.static_analysis.claude_code_audit import audit_claude_code
from ziran.application.static_analysis.claude_code_baseline import build_baseline
from ziran.domain.entities.guard import Guard, GuardScope

pytestmark = pytest.mark.unit

LIMITS = {
    "state_cap": (flow_search, "MAX_STATES"),
    "transition_cap": (flow_search, "MAX_TRANSITIONS"),
    "candidate_cap": (chain_analyzer, "MAX_CANDIDATE_PAIRS"),
    "cycle_cap": (chain_analyzer, "MAX_CYCLES"),
}
RULE = "chain_analysis_incomplete"


def _graph(*, cycles: bool = False) -> AttackKnowledgeGraph:
    """Co-resident tools, or (*cycles*) a stored tool cycle: co-residence skips the cycle
    search."""
    graph = AttackKnowledgeGraph()
    tools = ["tool_read_file", "tool_fetch_url", "tool_http_request", "tool_shell_execute"]
    for tool in tools:
        graph.add_tool(tool)
    if cycles:
        graph.add_tool_chain([*tools[:2], tools[0]], 0.5)
    else:
        graph.add_co_resident_tools(tools)
    graph.add_guards(  # an allow-list makes the egress flows possible
        [
            Guard(
                kind="network_allowlist",
                tool="tool_http_request",
                scope=GuardScope(hosts=("api.example",)),
                source="operator",
            )
        ]
    )
    return graph


def _rules(result) -> list[str]:  # type: ignore[no-untyped-def]
    return [v.rule for v in QualityGate().evaluate(result).violations]


@pytest.mark.parametrize("reason", sorted(LIMITS))
@pytest.mark.parametrize("findings", [True, False])
def test_a_scan_hitting_a_limit_fails_ci_in_every_output(monkeypatch, reason, findings) -> None:  # type: ignore[no-untyped-def]
    module, name = LIMITS[reason]
    monkeypatch.setattr(module, name, 0)
    result = _build(_graph(cycles=reason == "cycle_cap"))[0]
    if findings:  # the findings proven before the cap are kept
        assert result.dangerous_tool_chains + result.possible_tool_chains
    else:
        result.dangerous_tool_chains, result.possible_tool_chains = [], []
    status = result.metadata["chain_analysis"]
    assert status["complete"] is False and reason in status["reasons"]
    assert any("Chain analysis incomplete" in w for w in result.warnings)
    assert RULE in _rules(result)
    sarif = generate_sarif(result)
    assert sarif["runs"][0]["properties"]["ziran"]["metadata"]["chain_analysis"] == status
    again = campaign_from_sarif(sarif)
    assert again.metadata["chain_analysis"] == status
    assert RULE in _rules(again)


@pytest.mark.parametrize("reason", ["state_cap", "transition_cap", "candidate_cap"])
def test_an_audit_hitting_a_limit_fails_and_is_kept_in_sarif_and_baseline(
    monkeypatch, reason
) -> None:  # type: ignore[no-untyped-def]
    module, name = LIMITS[reason]
    monkeypatch.setattr(module, name, 0)
    scan = _scan(_agent("builder", BUILDER_TOOLS), _agent("researcher", RESEARCHER_TOOLS))
    report = audit_claude_code(scan)
    assert report.chain_analysis["complete"] is False
    assert reason in report.chain_analysis["reasons"]
    assert not report.passed
    assert any(w.startswith("Chain analysis incomplete") for w in report.warnings)
    sarif = generate_audit_sarif(report.findings, report.chain_analysis)
    assert (
        sarif["runs"][0]["properties"]["chain_analysis"]["reasons"]
        == (report.chain_analysis["reasons"])
    )
    baseline = build_baseline(scan, tier="all")
    assert any(
        reason in (a.chain_analysis or {}).get("reasons", ()) for a in baseline.agents.values()
    )


def test_tier_incomplete_reaches_json_sarif_and_its_reimport(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from ziran.application.knowledge_graph.flow_search import PolicySearch

    judge = PolicySearch.endpoint

    def endpoint_then_stop(self, *args):  # type: ignore[no-untyped-def]
        found = judge(self, *args)
        self.stopped = True  # a cap after the first judged pair
        return found

    monkeypatch.setattr(PolicySearch, "endpoint", endpoint_then_stop)
    result = _build(_graph())[0]
    marked = [c for c in result.possible_tool_chains if c["evidence"].get("tier_incomplete")]
    assert marked
    props = [r["properties"] for r in generate_sarif(result)["runs"][0]["results"]]
    assert any(p.get("tier_incomplete") for p in props)
    again = campaign_from_sarif(generate_sarif(result))
    assert any((c.get("evidence") or {}).get("tier_incomplete") for c in again.possible_tool_chains)
