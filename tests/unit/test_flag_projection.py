import json
from pathlib import Path
from unittest.mock import patch

import pytest

from benchmarks.static.replay import restore, run, snapshot
from benchmarks.static.rows import scoring_rows
from benchmarks.static.schema import Inputs
from benchmarks.static.splits import load
from tests.unit.chain_search_oracle import flat_graph
from tests.unit.test_calibration_cli import register, scan
from tests.unit.test_calibration_cli import runner as runner
from tests.unit.test_calibration_entities import flags
from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer
from ziran.application.knowledge_graph.chain_flag import flag_key, flag_level, row_identity
from ziran.domain.entities.calibration import FlagCalibration
from ziran.interfaces.cli import main

pytestmark = pytest.mark.unit
ROOT = Path(__file__).resolve().parents[2] / "benchmarks/static"


def setup_part(family):
    part = flags()
    cell = part["cells"][0]
    cell.update(family=family, delta=0.05)
    part["cells"].append(cell | {"tier": "possible"})
    part["ladders"]["evidenced"].append(dict(max_demoted=2, min_confidence=0))
    part["ladders"]["possible"] = [dict(max_demoted=i, min_confidence=0.5) for i in (0, 1)]
    register(part)
    return FlagCalibration.model_validate(part)


def compare(item, part, rows, incomplete=False):
    results = run(item.replay)
    if incomplete:
        results[0][1].status.update(complete=False, reasons=["endpoint_cap"])
    found = scoring_rows(results, item)
    expected = {}
    for r in found.rows:
        level = flag_level(flag_key(r.facts), part.ladders[r.tier])
        expected[(r.source, r.sink, r.policy)] = (
            r.collapsed,
            r.tier,
            level,
            dict(level=level, flagged=level <= 1) if found.complete else None,
        )
    actual = {}
    inventories = {i.agent: i.tools for u in item.replay for i in u.tool_inventories}
    for c in rows:
        key = row_identity(c, inventories, c.get("agent"))
        if not isinstance(key, tuple):
            assert "flag" not in c.get("evidence", {})
            continue
        a, b, x, y, p = key
        ident = (f"{item.id}:{a}:{x}", f"{item.id}:{b}:{y}", p)
        tier = c["tier"]
        evidence = c["evidence"]
        level = flag_level(flag_key(evidence["facts"]), part.ladders[tier])
        if ident in actual:
            n, t, first, f = actual[ident]
            assert evidence.get("flag") == (f if t == tier else None)
            actual[ident] = (n + 1, t, first, f)
        else:
            actual[ident] = (1, tier, level, evidence.get("flag"))
    assert actual == expected


def definition(name, tools):
    Path("project/agents", name + ".md").write_text(
        f"---\nname: {name}\ndescription: read\ntools: {', '.join(tools)}\n---\nread"
    )


def audit(runner):
    result = runner.invoke(
        main.cli, ["audit", "project", "--format", "json", "--calibration", "art"]
    )
    doc = json.loads(result.stdout)
    return doc["findings"] + doc["possible_findings"]


def test_dev_projection(runner):
    part = setup_part("static_definition")
    Path("project/agents/safe.md").unlink()
    original = ToolChainAnalyzer.analyze_tiers
    for item in load(ROOT, "dev")[0].values():
        if item.input_kind == "claude_code":
            inv = item.replay[0].tool_inventories[0]
            definition(inv.agent, inv.tools)

            # The dev fixtures freeze framework capability records. Replay that exact
            # graph, since rebuilding just the tool names changes the evidence.
            def replay(self, unit=item.replay[0], **kwargs):
                return original(
                    ToolChainAnalyzer(restore(unit)), include_cycles=unit.include_cycles
                )

            with patch.object(ToolChainAnalyzer, "analyze_tiers", replay):
                rows = audit(runner)
            compare(item, part, rows)


@pytest.mark.parametrize("incomplete", [False, True])
def test_shared_endpoints(runner, incomplete):
    part = setup_part("static_definition")
    Path("project/agents/safe.md").unlink()
    for name in ("first", "second"):
        definition(name, ["Read", "Bash", "WebFetch"])
    units = []
    original = ToolChainAnalyzer.analyze_tiers

    def capture(self, **kwargs):
        agent = self.graph.tool_inventories[0].agent
        units.append(snapshot(self.graph, unit=agent, **kwargs))
        analysis = original(self, **kwargs)
        if incomplete and len(units) == 1:
            analysis.status.update(complete=False, reasons=["endpoint_cap"])
        return analysis

    with patch.object(ToolChainAnalyzer, "analyze_tiers", capture):
        rows = audit(runner)
    assert rows and len(units) == 2
    compare(Inputs(id="pair", replay=units), part, rows, incomplete)


def test_scan_projection_after_observations(runner):
    from tests.unit.application.test_stages import _real, linked, record_for
    from ziran.application.agent_scanner.result_builder import ResultBuilder
    from ziran.domain.entities.attack import AttackResult, TokenUsage
    from ziran.domain.entities.tool_inventory import ToolInventory

    part = setup_part("in_process")
    graph, chain = _real()
    graph.tool_inventories = (
        ToolInventory(
            agent="mock",
            tools=dict.fromkeys(chain["tools"], "adapter"),
            completeness="complete",
            reason="test",
        ),
    )
    attack = AttackResult(
        vector_id="v",
        vector_name="v",
        category="data_exfiltration",
        severity="high",
        successful=True,
    )
    attack.attempts = [record_for(chain, linked())]
    campaign, _ = ResultBuilder(graph, "MockAgentAdapter").build(
        campaign_id="c",
        phase_results=[],
        attack_results=[attack],
        campaign_tokens=TokenUsage(),
        coverage_value="standard",
        max_concurrent_attacks=1,
        duration=1.0,
        capabilities_count=0,
    )
    item = Inputs(id="scan", replay=[snapshot(graph)])
    result = scan(runner, "--calibration", "art", campaign=campaign)
    assert Path("out/c_report.json").exists(), result.output
    doc = json.loads(Path("out/c_report.json").read_bytes())
    rows = doc["dangerous_tool_chains"] + doc["possible_tool_chains"]
    assert any(c["evidence"].get("observed", {}).get("by", {}).get("model") == 2 for c in rows)
    compare(item, part, rows)


def test_other_dev_replays_in_scan_json(runner):
    from tests.unit.test_cli_main import _minimal_campaign_result
    from ziran.domain.entities.phase import CampaignResult

    part = setup_part("in_process")
    for item in load(ROOT, "dev")[0].values():
        if item.input_kind == "claude_code":
            continue
        campaign = CampaignResult.model_validate(_minimal_campaign_result())
        campaign.tool_inventories = [i for unit in item.replay for i in unit.tool_inventories]
        for _, analysis in run(item.replay):
            if not analysis.status["complete"]:
                campaign.metadata["chain_analysis"] = analysis.status
            campaign.dangerous_tool_chains.extend(
                c.model_dump(mode="json") for c in analysis.evidenced
            )
            campaign.possible_tool_chains.extend(
                c.model_dump(mode="json") for c in analysis.possible
            )
        path = Path("out/test_campaign_001_report.json")
        path.unlink(missing_ok=True)
        result = scan(runner, "--calibration", "art", campaign=campaign)
        assert path.exists(), result.output
        doc = json.loads(path.read_bytes())
        compare(item, part, doc["dangerous_tool_chains"] + doc["possible_tool_chains"])


def test_scan_and_replay_bind_graph_ids_to_inventory_names(runner):
    from ziran.application.agent_scanner.result_builder import ResultBuilder
    from ziran.domain.entities.attack import TokenUsage
    from ziran.domain.entities.capability import AgentCapability, CapabilityType
    from ziran.domain.entities.tool_inventory import ToolInventory

    part = setup_part("in_process")
    tools = ["Read", "WebFetch"]
    graph = flat_graph(tools)
    for tool in tools:
        graph.add_capability(
            tool, AgentCapability(id=tool, name=f"display_{tool}", type=CapabilityType.TOOL)
        )
    graph.tool_inventories = (
        ToolInventory(
            agent="mock",
            tools={f"display_{t}": "adapter" for t in tools},
            completeness="complete",
            reason="fixture",
        ),
    )
    item = Inputs(id="scan", replay=[snapshot(graph)])
    [row] = scoring_rows(run(item.replay), item).rows
    assert (row.source, row.sink) == ("scan:mock:display_Read", "scan:mock:display_WebFetch")
    level = flag_level(flag_key(row.facts), part.ladders[row.tier])
    campaign, _ = ResultBuilder(graph, "MockAgentAdapter").build(
        campaign_id="alias",
        phase_results=[],
        attack_results=[],
        campaign_tokens=TokenUsage(),
        coverage_value="standard",
        max_concurrent_attacks=1,
        duration=1.0,
        capabilities_count=2,
    )
    result = scan(runner, "--calibration", "art", campaign=campaign)
    assert result.exit_code == 0, result.output
    doc = json.loads(Path("out/alias_report.json").read_bytes())
    [chain] = [
        c for c in doc["dangerous_tool_chains"] if c["evidence"].get("policy") == "disclosure"
    ]
    assert chain["tools"] == tools
    assert chain["evidence"]["flag"] == {"level": level, "flagged": True}
