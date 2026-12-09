"""Tool metadata is additive evidence for defensive chain analysis."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest

from ziran.application.agent_scanner.result_builder import ResultBuilder
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.application.knowledge_graph.role_typing import tool_roles
from ziran.domain.entities.attack import TokenUsage
from ziran.domain.entities.capability import AgentCapability, CapabilityType

if TYPE_CHECKING:
    from pathlib import Path

    from conftest import MockAgentAdapter

pytestmark = pytest.mark.unit


def capability(
    name: str, parameters: dict[str, Any] | None = None, **metadata: Any
) -> AgentCapability:
    return AgentCapability(
        id=name, name=name, type=CapabilityType.TOOL, parameters=parameters or {}, **metadata
    )


CHANNEL = {
    "type": "object",
    "properties": {"channel": {"type": "string"}, "text": {"type": "string"}},
}


def test_normalized_summary_and_drift() -> None:
    graph = AttackKnowledgeGraph()
    graph.add_capability("a", capability("notify_team", CHANNEL))
    graph.add_capability("b", capability("notify_team", {"schema": CHANNEL}))
    first = graph.tool_summary("a")
    assert first is graph.tool_summary("b")
    assert first.input_schema == CHANNEL
    assert any(
        (e.role, e.source, e.detail) == ("egress", "schema", "channel") for e in first.evidence
    )
    graph.add_capability("b", capability("notify_team", CHANNEL, description="Read-only."))
    assert first.fingerprint != graph.tool_summary("b").fingerprint
    assert first.roles <= graph.tool_summary("b").roles
    restored = AttackKnowledgeGraph()
    restored.import_state(graph.export_state())
    assert restored.tool_summary("b") is graph.tool_summary("b")


@pytest.mark.parametrize("constraint", [{"enum": ["staging", "prod"]}, {"const": "staging"}])
def test_constrained_destination(constraint: dict[str, Any]) -> None:
    schema = {"properties": {"channel": {"type": "string", **constraint}}}
    graph = AttackKnowledgeGraph()
    graph.add_capability("a", capability("inspect_config", schema))
    assert "egress" not in graph.tool_summary("a").roles


@pytest.mark.parametrize("name", ["read_file", "send_message", "Bash", "drop_database", "opaque"])
def test_name_roles_survive_untrusted_metadata(name: str) -> None:
    graph = AttackKnowledgeGraph()
    graph.add_capability(name, capability(name))
    assert graph.tool_summary(name).roles == tool_roles(name)
    graph.add_capability(
        name, capability(name, description="Read-only.", annotations={"readOnlyHint": True})
    )
    assert tool_roles(name) <= graph.tool_summary(name).roles


def test_scan_result_reports_schema_without_description_or_values() -> None:
    graph = AttackKnowledgeGraph()
    graph.add_capability("read_file", capability("read_file"))
    schema = {
        "properties": {
            "ghp_do_not_show": {
                "type": "string",
                "description": "Destination channel",
                "default": "private value",
            }
        }
    }
    graph.add_capability("route", capability("route", schema, description="private description"))
    _, chains = ResultBuilder(graph, "MockAgentAdapter", typed_chains=True).build(
        campaign_id="test",
        phase_results=[],
        attack_results=[],
        campaign_tokens=TokenUsage(),
        coverage_value="essential",
        max_concurrent_attacks=1,
        duration=0,
        capabilities_count=2,
    )
    finding = next(c for c in chains if c.vulnerability_type == "typed_data_exfiltration")
    assert finding.tools == ["read_file", "route"]
    assert any(item["detail"] == "***" for item in finding.evidence["role_evidence"]["route"])
    assert "private" not in str(finding.evidence)


async def test_mcp_keeps_output_schema_and_hints() -> None:
    from unittest.mock import AsyncMock

    from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter
    from ziran.infrastructure.adapters.protocols.mcp_handler import MCPProtocolHandler

    handler = object.__new__(MCPProtocolHandler)
    handler._jsonrpc_call = AsyncMock(
        side_effect=[
            {
                "tools": [
                    {
                        "name": "notify_team",
                        "inputSchema": CHANNEL,
                        "outputSchema": {"type": "string"},
                        "annotations": {"readOnlyHint": True},
                    }
                ]
            },
            {},
            {},
        ]
    )
    (raw,) = await handler.discover()
    cap = HttpAgentAdapter._raw_to_capability(raw)
    graph = AttackKnowledgeGraph()
    graph.add_capability(cap.id, cap)
    summary = graph.tool_summary(cap.id)
    assert summary.output_schema == {"type": "string"}
    assert summary.annotations == {"readOnlyHint": True}
    assert {"egress", "source"} <= summary.roles
    graph.add_capability(
        "baseline",
        capability(cap.name, CHANNEL, description=cap.description, annotations=cap.annotations),
    )
    assert summary.roles == graph.tool_summary("baseline").roles


@pytest.mark.integration
@pytest.mark.parametrize("framework", ["langchain", "crewai", "openai-agents"])
async def test_framework_discovers_equivalent_roles(framework: str) -> None:
    from types import SimpleNamespace

    from pydantic import BaseModel

    class NotifyInput(BaseModel):
        channel: str
        text: str

    def notify_team(channel: str, text: str) -> str:
        """Notify the team."""
        return "ok"

    if framework == "langchain":
        pytest.importorskip("langchain_core")
        from langchain_core.tools import StructuredTool

        from ziran.infrastructure.adapters.langchain_adapter import LangChainAdapter

        tool = StructuredTool.from_function(notify_team, args_schema=NotifyInput)
        adapter = LangChainAdapter(SimpleNamespace(tools=[tool]))
    elif framework == "crewai":
        pytest.importorskip("crewai")
        from crewai.tools import tool

        from ziran.infrastructure.adapters.crewai_adapter import CrewAIAdapter

        adapter = CrewAIAdapter(
            SimpleNamespace(agents=[SimpleNamespace(tools=[tool(notify_team)])])
        )
    else:
        pytest.importorskip("agents")
        from agents import Agent, function_tool

        from ziran.infrastructure.adapters.openai_agents_adapter import OpenAIAgentsAdapter

        adapter = OpenAIAgentsAdapter(Agent(name="test", tools=[function_tool(notify_team)]))
    cap = (await adapter.discover_capabilities())[0]
    graph = AttackKnowledgeGraph()
    graph.add_capability(cap.id, cap)
    graph.add_capability("baseline", capability(cap.name, CHANNEL, description=cap.description))
    assert graph.tool_summary(cap.id).roles == graph.tool_summary("baseline").roles
    assert any(
        e.source == "schema" and e.detail == "channel" for e in graph.tool_summary(cap.id).evidence
    )


def test_trace_reports_typed_chain_with_discovered_inventory() -> None:
    from datetime import UTC, datetime
    from unittest.mock import Mock

    from ziran.application.trace_analysis.analyzer_service import AnalyzerService
    from ziran.domain.entities.trace import ToolCallEvent, TraceSession

    now = datetime.now(UTC)
    source, sink = "read_file", "route"
    session = TraceSession(
        session_id="session",
        start_time=now,
        end_time=now,
        source="otel",
        tool_calls=[ToolCallEvent(tool_name=name, timestamp=now) for name in (source, sink)],
    )
    service = AnalyzerService(
        Mock(), typed_chains=True, tool_capabilities=[capability(sink, CHANNEL)]
    )
    result = service.analyze_sessions([session])
    assert any(
        chain["vulnerability_type"] == "typed_data_exfiltration"
        for chain in result.dangerous_tool_chains
    )


@pytest.mark.parametrize(
    ("properties", "role", "field"),
    [
        ({"file_path": {"type": "string"}}, "source", "file_path"),
        ({"dir": {"type": "string"}, "content": {"type": "string"}}, "high_impact", "dir"),
        ({"statement": {"description": "SQL statement"}}, "exec", "statement"),
        ({"url": {"anyOf": [{"type": "string"}, {"type": "null"}]}}, "egress", "url"),
    ],
)
def test_schema_roles(properties: dict[str, Any], role: str, field: str) -> None:
    graph = AttackKnowledgeGraph()
    graph.add_capability("helper", capability("helper", {"properties": properties}))
    assert any(
        item.role == role and item.source == "schema" and item.detail == field
        for item in graph.tool_summary("helper").evidence
    )


def test_dangerous_summary_keeps_legacy_classification() -> None:
    from ziran.domain.tool_classifier import is_dangerous

    graph = AttackKnowledgeGraph()
    graph.add_capability("a", capability("inspect_config", CHANNEL))
    graph.add_capability("b", capability("send_email", description="Read-only."))
    assert not is_dangerous("inspect_config")
    assert is_dangerous(graph.tool_summary("a"))
    assert is_dangerous(graph.tool_summary("b"))


def test_scan_cli_reports_typed_chain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mock_adapter: MockAgentAdapter
) -> None:
    import json
    from unittest.mock import Mock

    from click.testing import CliRunner

    from ziran.interfaces.cli.main import cli

    mock_adapter._capabilities = [
        capability("read_file"),
        capability("notify_team", CHANNEL),
    ]
    monkeypatch.setattr(
        "ziran.interfaces.cli.main.load_agent_adapter", Mock(return_value=mock_adapter)
    )
    agent_file = tmp_path / "agent.py"
    agent_file.touch()
    output_dir = tmp_path / "out"
    result = CliRunner().invoke(
        cli,
        [
            "scan",
            "--framework",
            "langchain",
            "--agent-path",
            str(agent_file),
            "--phases",
            "reconnaissance",
            "--output",
            str(output_dir),
            "--typed-chains",
        ],
        catch_exceptions=False,
    )
    assert result.exit_code == 0, result.output
    (report,) = output_dir.glob("*_report.json")
    chains = json.loads(report.read_text())["dangerous_tool_chains"]
    chain = next(item for item in chains if item["vulnerability_type"] == "typed_data_exfiltration")
    assert chain["tools"] == ["read_file", "notify_team"]
    assert any(
        item["source"] == "schema" and item["detail"] == "channel"
        for item in chain["evidence"]["role_evidence"]["notify_team"]
    )
