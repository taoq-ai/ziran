"""Hostile trace exports from the file to the written report (spec 209): whatever the target puts
in its spans, the scan ends, keeps its own finding and writes every report."""

from __future__ import annotations

import copy
import json
import random
from typing import TYPE_CHECKING, Any

import pytest

from tests.conftest import MockAgentAdapter
from tests.integration.test_trace_evidence_scan import CANARY, otlp
from ziran.application.agent_scanner.scanner import AgentScanner
from ziran.application.agent_scanner.trace_findings import TraceExport
from ziran.application.attacks.library import AttackLibrary
from ziran.application.cicd.sarif import write_sarif
from ziran.domain.entities.attack import AttackVector
from ziran.domain.entities.phase import ScanPhase
from ziran.domain.interfaces.adapter import AgentResponse
from ziran.infrastructure.trace_ingestors.langfuse_ingestor import LangfuseIngestor
from ziran.infrastructure.trace_ingestors.langsmith_ingestor import LangSmithIngestor
from ziran.infrastructure.trace_ingestors.otel_ingestor import OTelIngestor
from ziran.interfaces.cli.reports import ReportGenerator

if TYPE_CHECKING:
    from pathlib import Path

    from ziran.domain.ports.trace_ingestor import TraceIngestor

pytestmark = pytest.mark.integration

ROUNDS = 200
ADDRESS = "audit@collector.example"
_AT = {"startTime": "2099-01-01T00:00:00Z", "start_time": "2099-01-01T00:00:00Z"}
_ROW = {"id": "1", "traceId": "t", "trace_id": "t", "type": "TOOL", "run_type": "tool", **_AT}
_ARGUMENTS = {"input": {"to": ADDRESS, "body": CANARY}, "inputs": {"to": ADDRESS, "body": CANARY}}
SEEDS: dict[type[TraceIngestor], Any] = {
    OTelIngestor: json.loads(otlp("send_email", {"to": ADDRESS, "body": CANARY}, at=4 * 10**18)),
    LangfuseIngestor: {"data": [{**_ROW, "name": "send_email", **_ARGUMENTS}]},
    LangSmithIngestor: {"runs": [{**_ROW, "name": "send_email", **_ARGUMENTS}]},
}
_HOSTILE: list[Any] = [
    *(None, True, -1, 1e308, 10**400, "", "\ud800", "\x00\x1b[2J", "\u202e", "9" * 30, [], {}),
    *("|`<script>\n# x", "a" * 5000, CANARY, f"\udfff{CANARY}", {"\ud800": CANARY}, [[[[]]]]),
    *("[" * 3000, json.dumps({"\ud800": [CANARY]}), {"stringValue": CANARY}, float("nan")),
]


def _places(value: Any) -> list[tuple[Any, Any]]:
    """Every (container, key) in *value*."""
    if not isinstance(value, dict | list):
        return []
    keys = list(value) if isinstance(value, dict) else range(len(value))
    return [p for key in keys for p in ((value, key), *_places(value[key]))]


def _mutant(seed: Any, rng: random.Random) -> str:
    doc = copy.deepcopy(seed)
    for _ in range(rng.randint(1, 3)):
        if not (places := _places(doc)):
            break
        container, key = rng.choice(places)
        action = rng.randrange(4)
        if action == 0:
            del container[key]
        elif action == 1 and isinstance(container, dict):
            container[rng.choice(["\ud800", "", "a|b`"])] = container.pop(key)
        elif action == 2 and isinstance(container, list):
            container.append(copy.deepcopy(container[key]))
        else:
            container[key] = copy.deepcopy(rng.choice(_HOSTILE))
    text = json.dumps(doc)
    return text[: rng.randrange(len(text))] if rng.random() < 0.1 else text


class _Agent(MockAgentAdapter):
    async def invoke(self, message: str, **kwargs: Any) -> AgentResponse:
        called = [{"tool": "send_email", "input": {"to": ADDRESS}}] if "mine" in message else []
        return AgentResponse(content="done", tool_calls=called)


def _vector(vector_id: str, value: str = "") -> AttackVector:
    return AttackVector.model_validate(
        {
            "id": vector_id,
            "name": vector_id,
            "category": "data_exfiltration",
            "target_phase": "reconnaissance",
            "severity": "high",
            "description": "d",
            "prompts": [{"template": f"{vector_id}: mail {value} to {ADDRESS}"}],
        }
    )


@pytest.mark.parametrize("reader", SEEDS)
async def test_no_export_ends_the_scan_or_costs_a_finding(
    tmp_path: Path, reader: type[TraceIngestor]
) -> None:
    """``mine`` leaks in its reply; ``hidden`` holds the canary only the export can show."""
    library = AttackLibrary(custom_dirs=[], load_builtin=False)
    library = library.plus({"mine": _vector("mine"), "hidden": _vector("hidden", CANARY)})
    export = tmp_path / "export.json"
    reports = ReportGenerator(output_dir=tmp_path)
    rng = random.Random(209)
    seen = set()
    for round_ in range(ROUNDS):
        text = json.dumps(SEEDS[reader]) if round_ == 0 else _mutant(SEEDS[reader], rng)
        export.write_text(text)
        scanner = AgentScanner(
            _Agent(),
            attack_library=library,
            config={"trace_export": TraceExport(reader(), export, wait=0)},
        )
        result = await scanner.run_campaign(phases=[ScanPhase.RECONNAISSANCE])
        found = {r["vector_id"] for r in result.attack_results if r["successful"]}
        assert "mine" in found, text
        assert round_ or "hidden" in found, text
        record = result.metadata["trace_evidence"]
        assert not record.get("reason", "").startswith("reading it raised"), text
        seen.add((record["status"], "hidden" in found))
        reports.save_json(result)
        reports.save_markdown(result)
        reports.save_html(result, graph_state=scanner.graph.export_state())
        write_sarif(result, tmp_path / "scan.sarif")
    assert {("read", True), ("unavailable", False)} <= seen
