"""One set of facts through ``ziran audit``, ``ziran scan`` and trace analysis (spec 182, T017).

The three inputs are written to be equivalent: the same tool names and schemas, the same guard
and the same operator entries, as a Claude Code agent file, a ``MockAgentAdapter`` scan and a
trace session. Each path must give the same flows with the same evidence shape (US4.2).
"""

from __future__ import annotations

from typing import Any

import pytest

from tests.conftest import MockAgentAdapter
from tests.unit.test_analyzer_service import _make_session
from ziran.application.agent_scanner.scanner import AgentScanner
from ziran.application.attacks.library import AttackLibrary
from ziran.application.static_analysis.claude_code_audit import agent_analysis, agent_inventory
from ziran.application.trace_analysis.analyzer_service import AnalyzerService
from ziran.domain.entities.capability import (
    AgentCapability,
    BlastRadiusConfig,
    CapabilityType,
    DataTag,
)
from ziran.domain.entities.claude_code import ClaudeCodeAgent
from ziran.domain.entities.guard import Guard
from ziran.domain.entities.phase import ScanPhase
from ziran.domain.entities.tool_inventory import ToolInventory, ToolRecord

pytestmark = pytest.mark.integration

SCHEMAS: dict[str, dict[str, Any]] = {
    "read_file": {"type": "object", "properties": {"path": {"type": "string"}}},
    "http_request": {
        "type": "object",
        "properties": {"url": {"type": "string"}, "body": {"type": "string"}},
    },
}
GUARD = Guard(kind="human_approval", tool="http_request", source="operator")
OPERATOR = BlastRadiusConfig(tags={"read_file": DataTag(data_class="pii")})


def capabilities() -> list[AgentCapability]:
    return [
        AgentCapability(id=n, name=n, type=CapabilityType.TOOL, parameters=s)
        for n, s in SCHEMAS.items()
    ]


def audit() -> list[dict[str, Any]]:
    agent = ClaudeCodeAgent(name="agent", tools=list(SCHEMAS), file="agents/a.md", body_line=4)
    inventory = agent_inventory(agent)
    for name, record in inventory.records.items():
        record.input_schema = SCHEMAS[name]  # the schemas a snapshot would give
    found = agent_analysis(agent, inventory=inventory, guards=(GUARD,), blast_radius=OPERATOR)
    return [c.model_dump(mode="json") for c in (*found.evidenced, *found.possible)]


async def scan() -> list[dict[str, Any]]:
    adapter = MockAgentAdapter(capabilities=capabilities())
    adapter.discover_guards = lambda: [GUARD]  # type: ignore[method-assign]
    # the same declared records the audit's file and the trace's capabilities give; a framework
    # adapter's own records ("framework") are another provenance row of the port contract
    records = {c.id: ToolRecord.from_capability(c, "declared") for c in capabilities()}
    adapter.tool_inventories = (
        ToolInventory.from_records("agent", records, "complete", "The file lists all tool grants."),
    )
    scanner = AgentScanner(adapter=adapter, attack_library=AttackLibrary())
    scanner.graph.blast_radius_config = OPERATOR
    result = await scanner.run_campaign(phases=[ScanPhase.RECONNAISSANCE])
    return [*result.dangerous_tool_chains, *result.possible_tool_chains]


def trace() -> list[dict[str, Any]]:
    service = AnalyzerService(
        None,  # type: ignore[arg-type]
        guards=(GUARD,),
        tool_capabilities=capabilities(),
        blast_radius=OPERATOR,
    )
    result = service.analyze_sessions([_make_session("s", list(SCHEMAS))])
    return [*result.dangerous_tool_chains, *result.possible_tool_chains]


def shape(chains: list[dict[str, Any]]) -> dict[tuple[str, ...], dict[str, Any]]:
    """Each flow finding by its tools and type: tier, policy, hop keys and labels, destination,
    guards crossed and the evidence keys of the flow (trace-only keys left out)."""
    out = {}
    for c in chains:
        ev = c["evidence"]
        if ev.get("flow_version") != 2:
            continue
        guards = ev.get("guards") or []
        out[(*c["tools"], c["vulnerability_type"])] = {
            "tier": c["tier"],
            "policy": ev["policy"],
            "hops": [
                (h["key"].split("@")[0], h["label"], [guards[i]["kind"] for i in h["guards"]])
                for h in ev["flow"]
            ],
            "destination": ev["destination"],
            "source": ev["source"],
            "facts": sorted(
                (f["kind"], f["claim"], f["source"], f["strength"]) for f in ev["facts"]
            ),
            # a trace knows only the calls it saw, so its coverage is never complete
            "trigger": {k: v for k, v in ev["trigger"].items() if k != "coverage"},
            "keys": sorted(set(ev) - {"sessions", "occurrences", "promote_by"}),
        }
    return out


async def test_audit_scan_and_trace_give_the_same_flows_and_evidence_shape() -> None:
    expected = shape(audit())
    assert ("read_file", "http_request", "data_exfiltration") in expected
    hops = [h for flow in expected.values() for h in flow["hops"]]
    assert any("human_approval" in kinds for _, _, kinds in hops)  # a guard reaches a hop
    assert shape(await scan()) == expected
    traced = trace()
    assert shape(traced) == expected
    [flow] = [c for c in traced if c["evidence"].get("flow_version") == 2]
    assert flow["evidence"]["trigger"]["coverage"] == "unknown"
