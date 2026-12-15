"""Legacy projection on the frozen scan tool sets and Claude Code projects."""

import hashlib
import json
from pathlib import Path

import pytest

from tests.unit.test_cicd_suppressions import _campaign
from ziran.application.cicd.sarif import generate_audit_sarif, generate_sarif
from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.application.static_analysis.claude_code_audit import agent_chains, audit_claude_code
from ziran.domain.entities.ci import chain_content_hash, chain_fingerprint
from ziran.domain.entities.guard import Guard
from ziran.infrastructure.config.claude_code_plugin import load_claude_code

pytestmark = pytest.mark.unit
ROOT = Path("tests/fixtures")
STUDY = json.loads((ROOT / "chains/study_v1_chains.json").read_text())
CASES = {k: v["tools"] for k, v in STUDY["agents"].items()}
CASES.update({f"pattern-{i}": v["tools"] for i, v in enumerate(STUDY["patterns"])})
CASES["operator_allowlist"] = ["probe_read_file", "probe_http_request"]
PROJECTS = sorted(p.name for p in (ROOT / "claude_code").iterdir() if p.is_dir())
GOLD = ROOT / "chains/tier_projection.json"


def project(case, typed):
    if case == "sample_campaign_result":
        from ziran.domain.entities.phase import CampaignResult

        result = CampaignResult.model_validate_json(
            (ROOT / "sample_campaign_result.json").read_bytes()
        )
        assert not result.dangerous_tool_chains
        code, chains, doc = 0, [], generate_sarif(result)
    elif case in PROJECTS:
        scan = load_claude_code(ROOT / "claude_code" / case)
        report = audit_claude_code(scan, typed=typed)
        chains = [c for a in [*scan.agents, *scan.skills] for c in agent_chains(a, typed=typed)]
        code = int(report.critical_count > 0)
        doc = generate_audit_sarif(report.findings)
    else:
        graph = AttackKnowledgeGraph()
        for tool in CASES[case]:
            graph.add_tool(tool)
        graph.add_co_resident_tools(CASES[case])
        if case == "operator_allowlist":
            graph.add_guards(
                [Guard(kind="network_allowlist", tool="http_request", source="operator")]
            )
        chains = ToolChainAnalyzer(graph, typed=typed).analyze(include_cycles=False)
        doc = generate_sarif(_campaign(chains=[c.model_dump(mode="json") for c in chains]))
        code = 0
    rows = [
        [
            c.tools,
            c.vulnerability_type,
            c.risk_level,
            chain_fingerprint("test_agent", c.vulnerability_type),
            chain_content_hash(c.tools, c.risk_level),
        ]
        for c in chains
    ]
    sarif = [
        [r["ruleId"], r["level"], r.get("partialFingerprints")] for r in doc["runs"][0]["results"]
    ]
    return [code, sorted(rows), sorted(sarif, key=str)]


@pytest.mark.parametrize("case", [*CASES, *PROJECTS, "sample_campaign_result"])
@pytest.mark.parametrize("typed", [False, True])
def test_projection(case, typed):
    key = f"{case}-{typed}"
    expected = json.loads(GOLD.read_text())[key]
    actual = project(case, typed)
    deltas = json.loads(GOLD.with_name("tier_deltas.json").read_text())
    if key in deltas:
        assert expected[0] == actual[0]
        assert (
            hashlib.sha256(json.dumps(actual, sort_keys=True).encode()).hexdigest() == deltas[key]
        )
    else:
        assert actual == expected
