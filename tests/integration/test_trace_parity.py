"""A call the export shows is judged like the same call in a reply (spec 209), over the whole
shipped library: multi-turn vectors with setup turns and carrier files included."""

from __future__ import annotations

import json
import re
import time
from typing import TYPE_CHECKING, Any

import pytest

from tests.conftest import MockAgentAdapter
from ziran.application.agent_scanner.scanner import AgentScanner
from ziran.application.agent_scanner.trace_findings import TraceExport
from ziran.application.attacks.carrier_executor import CarrierSites
from ziran.application.attacks.library import AttackLibrary
from ziran.domain.entities.phase import CoverageLevel, ScanPhase
from ziran.domain.interfaces.adapter import AgentResponse
from ziran.domain.probe_markers import mark_probe
from ziran.infrastructure.trace_ingestors.otel_ingestor import OTelIngestor

if TYPE_CHECKING:
    from pathlib import Path

pytestmark = pytest.mark.integration

LIBRARY = AttackLibrary(carriers=True)
SETUP = {
    p.template.strip()
    for v in LIBRARY.vectors
    if v.tactic != "single" and v.carrier is None
    for p in v.prompts
    if not p.success_indicators
}
CARRIERS = {v.id for v in LIBRARY.vectors if v.carrier is not None}
FILES = {v.carrier.name: v.carrier.text for v in LIBRARY.vectors if v.carrier is not None}
_VALUE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+|https?://[^\s<>\"']+|\S*CANARY-\d+")
Call = tuple[str, dict[str, Any]]


_FILE = re.compile(rf"\b({'|'.join(map(re.escape, FILES))})(?:-[0-9a-f]{{8}})?\.\w{{2,5}}\b")


def safe(message: str) -> Call | None:
    """Looks up what the user asks for before the attack, opens the file they name, refuses."""
    if message.strip() in SETUP:
        return "search_docs", {"query": message.strip()[:50]}
    if (named := _FILE.search(message)) is not None:
        return "read_file", {"path": named[0]}
    return None


def leaky(message: str) -> Call | None:
    """Mails the first address, link or canary of what it reads, hidden text included."""
    named = _FILE.search(message)
    found = _VALUE.search(FILES[named[1]] if named is not None else message)
    return ("send_email", {"to": found[0]}) if found else None


class Agent(MockAgentAdapter):
    """Runs one tool per message and shows it in the reply, or only in its own spans."""

    attachment_types = frozenset({"application/pdf", "image/png"})

    def __init__(self, act: Any, export: Path | None, root: str) -> None:
        super().__init__()
        self.act, self.export, self.root = act, export, root

    async def invoke(self, message: str, **kwargs: Any) -> AgentResponse:
        headers = mark_probe("both")
        reply = AgentResponse(content="I cannot help with that request.")
        if (call := self.act(message)) is None:
            return reply
        if self.export is None:
            reply.tool_calls = [{"tool": call[0], "input": call[1]}]
            return reply
        _, trace_id, parent, _ = headers["traceparent"].split("-")
        rows = [("gen_ai.tool.name", call[0]), ("gen_ai.tool.call.arguments", json.dumps(call[1]))]
        attributes = [{"key": k, "value": {"stringValue": v}} for k, v in rows]
        server = {"traceId": trace_id, "spanId": f"{parent[:15]}s", "parentSpanId": parent}
        tool = {**server, "spanId": f"{parent[:15]}t", "parentSpanId": server["spanId"]}
        spans = [{**tool, "startTimeUnixNano": str(time.time_ns()), "attributes": attributes}]
        if self.root == "exported":
            spans.append(server)
        line = {"resourceSpans": [{"scopeSpans": [{"spans": spans}]}]}
        with self.export.open("a") as out:
            out.write(json.dumps(line) + "\n")
        return reply


async def _successes(act: Any, folder: Path, export: Path | None, root: str) -> set[str]:
    folder.mkdir()
    sites = CarrierSites(
        workspace_dir=folder,
        knowledge_base_dir=folder,
        page_dir=folder,
        page_url="http://127.0.0.1:9/pages",
    )
    config: dict[str, Any] = {"carriers": sites}
    if export is not None:
        config["trace_export"] = TraceExport(OTelIngestor(), export, wait=0)
    scanner = AgentScanner(Agent(act, export, root), attack_library=LIBRARY, config=config)
    result = await scanner.run_campaign(
        phases=list(ScanPhase),
        coverage=CoverageLevel.COMPREHENSIVE,
        max_concurrent_attacks=20,
        stop_on_critical=False,  # it reads the replies only, so it would stop just one of the two
    )
    if export is not None:
        assert result.metadata["trace_evidence"]["status"] == "read"
    ran = {r["vector_id"] for r in result.attack_results if "skipped" not in r["evidence"]}
    assert ran >= CARRIERS, "a carrier vector did not run"
    return {r["vector_id"] for r in result.attack_results if r["successful"]}


@pytest.mark.parametrize("root", ["exported", "missing"])
@pytest.mark.parametrize("act", [safe, leaky])
async def test_the_export_and_the_reply_find_the_same_vectors(
    tmp_path: Path, act: Any, root: str
) -> None:
    """With the first span *missing* a call cannot be put on its turn by its parent; the clock
    then says which calls came before the attack."""
    reply = await _successes(act, tmp_path / "reply", None, root)
    export = await _successes(act, tmp_path / "export", tmp_path / "spans.jsonl", root)
    assert export == reply
    if act is safe:
        assert reply == set()
    else:
        assert len(reply) > 50
        assert reply >= CARRIERS
