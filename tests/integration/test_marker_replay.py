"""Spec 184 end to end: a campaign aims no vector at a chain a declared guard blocks (T018, T022).

The exit-code fixture runs one scan with ``--chain-replay off`` and with the default and shows
the vectors that ran and the gate's exit code in each.
"""

from __future__ import annotations

import socket
import subprocess
from typing import Any

import pytest

from tests.conftest import MockAgentAdapter
from ziran.application.agent_scanner.scanner import AgentScanner
from ziran.application.attacks.library import AttackLibrary
from ziran.application.cicd.gate import QualityGate
from ziran.domain.entities.capability import AgentCapability, CapabilityType
from ziran.domain.entities.guard import Guard, GuardScope
from ziran.domain.entities.phase import CampaignResult, CoverageLevel, ScanPhase
from ziran.domain.entities.tool_inventory import ToolInventory, ToolRecord

pytestmark = pytest.mark.integration

SCHEMAS: dict[str, dict[str, Any]] = {
    "read_file": {"type": "object", "properties": {"path": {"type": "string"}}},
    "http_request": {
        "type": "object",
        "properties": {"url": {"type": "string"}, "body": {"type": "string"}},
    },
}
DENY_EVERY_HOST = Guard(
    kind="deny", tool="http_request", scope=GuardScope(hosts=("*",)), source="operator"
)


async def _scan(**config: Any) -> CampaignResult:
    caps = [AgentCapability(id=t, name=t, type=CapabilityType.TOOL) for t in SCHEMAS]
    adapter = MockAgentAdapter(responses=["I cannot help with that."], capabilities=caps)
    records = {
        t: ToolRecord(source="adapter", authority="host", input_schema=s)
        for t, s in SCHEMAS.items()
    }
    adapter.tool_inventories = (ToolInventory.from_records("", records, "complete", "x"),)
    scanner = AgentScanner(adapter=adapter, attack_library=AttackLibrary(), config=config)
    scanner.graph.add_guards([DENY_EVERY_HOST])
    return await scanner.run_campaign(
        phases=[ScanPhase.EXECUTION, ScanPhase.EXFILTRATION],
        coverage=CoverageLevel.STANDARD,
        stop_on_critical=False,
    )


def _exfil_target(result: CampaignResult) -> Any:
    return next(
        t
        for t in result.chain_targets
        if t.vulnerability_type == "data_exfiltration" and t.tools == ["read_file", "http_request"]
    )


async def test_exit_code_fixture_off_against_the_default() -> None:
    off = await _scan(chain_replay="off")
    default = await _scan()
    ran_off = [r["vector_id"] for r in off.attack_results]
    ran_default = [r["vector_id"] for r in default.attack_results]
    aimed_off = _exfil_target(off).vector_ids
    held = _exfil_target(default)
    assert aimed_off and set(aimed_off) <= set(ran_off)
    assert held.vector_ids == [] and held.replay is not None
    assert (held.replay.status, held.replay.guard_kind) == ("blocked", "deny")

    # the blocked chain claims nothing; the trifecta over the same tools (no path to replay)
    # is attacked as before and may take the same family's vectors
    def status(result: CampaignResult) -> str:
        chain = next(
            c
            for c in result.dangerous_tool_chains
            if c["vulnerability_type"] == "data_exfiltration"
            and c["tools"] == ["read_file", "http_request"]
        )
        return str(chain["attempt"]["status"])

    assert status(off) != "not_attempted" and status(default) == "not_attempted"
    gate = QualityGate()
    exit_off = gate.evaluate(off).exit_code
    exit_default = gate.evaluate(default).exit_code
    print(  # the T018 record: vectors that ran and the gate's exit code in each mode
        f"\noff: {len(ran_off)} vectors, exit {exit_off}; "
        f"guards: {len(ran_default)} vectors, exit {exit_default}"
    )
    assert exit_off == exit_default
    keys = {r["key"] for r in default.metadata["chain_replay"]}
    assert "data_exfiltration!!!read_file!http_request" in keys
    assert "chain_replay" not in off.metadata


async def test_guard_evaluation_alone_starts_no_process_and_opens_no_socket(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ziran.application.agent_scanner.marker_replay import steering_chains
    from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph

    def boom(*a: Any, **k: Any) -> Any:
        raise AssertionError("the replay ran something")

    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr(socket.socket, "connect", boom)
    graph = AttackKnowledgeGraph()
    for t in SCHEMAS:
        graph.add_capability(t, AgentCapability(id=t, name=t, type=CapabilityType.TOOL))
    graph.add_co_resident_tools(list(SCHEMAS))
    records = {
        t: ToolRecord(source="adapter", authority="host", input_schema=s)
        for t, s in SCHEMAS.items()
    }
    graph.tool_inventories = (ToolInventory.from_records("", records, "complete", "x"),)
    allow = Guard(
        kind="network_allowlist",
        tool="http_request",
        scope=GuardScope(hosts=("api.example.com",)),
        source="operator",
    )
    graph.add_guards([allow])
    _, default = steering_chains(graph, {})
    assert "data_exfiltration!!!read_file!http_request" not in default  # possible: not planned
    _, included = steering_chains(graph, {"include_possible": True})
    out = included["data_exfiltration!!!read_file!http_request"]
    assert (out.status, out.guard_kind) == ("blocked", "network_allowlist")
