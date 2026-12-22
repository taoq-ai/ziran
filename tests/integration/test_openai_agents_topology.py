"""OpenAI agents with colliding names, Codex workers and broken tools (specs/663-topology-robust)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any
from unittest.mock import AsyncMock, Mock

import pytest
from structlog.testing import capture_logs

pytest.importorskip("agents")

from agents import Agent, FunctionTool, InputGuardrail, function_tool, handoff
from agents.extensions.experimental.codex import codex_tool
from agents.tool_guardrails import ToolInputGuardrail

from tests.integration.test_flow_adapters import analyse, exfil
from ziran.application.agent_scanner.scanner import AgentScanner
from ziran.domain.entities.multi_agent import DelegationPattern
from ziran.infrastructure.adapters.openai_agents_adapter import OpenAIAgentsAdapter

if TYPE_CHECKING:
    from ziran.application.attacks.library import AttackLibrary
    from ziran.domain.entities.multi_agent import MultiAgentTopology

pytestmark = pytest.mark.integration


def _tool(name: str, **kw: Any) -> FunctionTool:
    def run(path: str) -> str:
        """Run."""
        return path

    return function_tool(run, name_override=name, **kw)


def _tools(topology: MultiAgentTopology) -> dict[str, list[str]]:
    return {agent.id: agent.capabilities for agent in topology.agents}


async def test_same_name_agents_keep_their_own_ids_tools_and_chains() -> None:
    reader = Agent(name="worker", tools=[_tool("read_file")])
    sender = Agent(name="worker", tools=[_tool("send_email")])
    adapter = OpenAIAgentsAdapter(Agent(name="entry", handoffs=[reader, sender]))
    graph, result = await analyse(adapter)

    topology = await adapter.discover_structure()
    assert _tools(topology) == {
        "openai_agents:entry": [],
        "openai_agents:worker#1": ["tool_read_file"],
        "openai_agents:worker#2": ["tool_send_email"],
    }
    assert [agent.name for agent in topology.agents] == ["entry", "worker", "worker"]
    assert [edge.target_id for edge in topology.edges] == [
        "openai_agents:worker#1",
        "openai_agents:worker#2",
    ]
    assert {i.agent: list(i.records) for i in adapter.tool_inventories} == {
        "entry": [],
        "openai_agents:worker#1": ["read_file"],
        "openai_agents:worker#2": ["send_email"],
    }
    # Nothing leads from the reader to the sender, so their tools make no chain.
    assert exfil(result.evidenced) == exfil(result.possible) == []
    assert not graph.has_co_resident_tools()

    reader.handoffs.append(sender)
    _, linked = await analyse(adapter)
    [chain] = exfil(linked.evidenced)
    assert chain.tools == ["tool_read_file", "tool_send_email"]


async def test_ids_are_stable_and_follow_the_object() -> None:
    def build() -> Agent[Any]:
        entry = Agent(name="worker", tools=[_tool("read_file")])
        other = entry.clone(tools=[_tool("send_email")], handoffs=[entry])
        entry.handoffs = [other, handoff(other)]
        entry.tools.append(other.as_tool("ask", "d"))
        return entry

    agent = build()
    first = await OpenAIAgentsAdapter(agent).discover_structure()
    assert _tools(first) == {
        "openai_agents:worker#1": ["tool_read_file", "tool_ask"],
        "openai_agents:worker#2": ["tool_send_email"],
    }
    assert first.entry_point_id == "openai_agents:worker#1"
    assert [(e.source_id[-1], e.target_id[-1]) for e in first.edges] == [("1", "2")] * 3 + [
        ("2", "1")
    ]
    assert await OpenAIAgentsAdapter(agent).discover_structure() == first
    assert await OpenAIAgentsAdapter(build()).discover_structure() == first


async def test_numbered_ids_never_take_a_declared_name() -> None:
    names = ["worker", "worker#1", "worker", "openai_agents:worker#2", "solo"]
    entry = Agent(name="entry", handoffs=[Agent(name=name) for name in names])
    topology = await OpenAIAgentsAdapter(entry).discover_structure()
    assert [agent.id for agent in topology.agents[1:]] == [
        "openai_agents:worker#3",
        "openai_agents:worker#1",
        "openai_agents:worker#4",
        "openai_agents:openai_agents:worker#2",
        "openai_agents:solo",
    ]


async def test_an_ambiguous_unresolved_handoff_takes_no_agents_tools(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    link = handoff(Agent(name="worker"))
    monkeypatch.setattr(link, "_agent_ref", lambda: None, raising=False)
    workers = [Agent(name="worker", tools=[_tool(name)]) for name in ("read_file", "send_email")]
    adapter = OpenAIAgentsAdapter(Agent(name="entry", handoffs=[link, *workers]))
    await adapter.discover_capabilities()
    topology = await adapter.discover_structure()
    assert _tools(topology)[topology.edges[0].target_id] == []
    assert [i.completeness for i in adapter.tool_inventories] == [
        "complete",
        "unresolved",
        "complete",
        "complete",
    ]


async def test_a_guard_stays_with_its_owner() -> None:
    guarded = Agent(name="worker", tools=[_tool("send_email", needs_approval=True)])
    guarded.input_guardrails = [InputGuardrail(guardrail_function=Mock())]
    checked = _tool("send_email")
    checked.tool_input_guardrails = [ToolInputGuardrail(Mock(), name="check")]
    plain = Agent(name="worker", tools=[checked])
    solo = Agent(name="solo", tools=[_tool("send_email", needs_approval=True), _tool("read_file")])
    solo.tools.append(_tool("delete_file", needs_approval=True))
    entry = Agent(name="entry", tools=[_tool("read_file")], handoffs=[guarded, plain, solo])
    adapter = OpenAIAgentsAdapter(entry)
    assert [(g.tool, g.agent) for g in adapter.discover_guards()] == [
        ("openai_agents:worker#1", None),
        ("tool_send_email", "openai_agents:worker#1"),
        ("tool_send_email", "openai_agents:worker#2"),
        ("tool_send_email", "openai_agents:solo"),
        ("tool_delete_file", None),  # no agent with a shared name holds it: as before
    ]


async def test_codex_tool_is_an_opaque_worker() -> None:
    first, second = codex_tool(), codex_tool()
    named = Agent(name="codex", tools=[_tool("read_file"), first])
    entry = Agent(name="entry", handoffs=[named], tools=[first, second])
    adapter = OpenAIAgentsAdapter(entry)
    graph, _ = await analyse(adapter)
    topology = await adapter.discover_structure()
    # The agent keeps its id, and one tool object is one worker.
    assert _tools(topology) == {
        "openai_agents:entry": ["tool_codex", "tool_codex"],
        "openai_agents:codex": ["tool_read_file", "tool_codex"],
        "openai_agents:codex#1": [],
        "openai_agents:codex#2": [],
    }
    calls = [e for e in topology.edges if e.delegation == DelegationPattern.TOOL_CALL]
    assert [(e.source_id, e.target_id, e.via_tool, e.data_shared) for e in calls] == [
        ("openai_agents:entry", "openai_agents:codex#1", "codex", ["task"]),
        ("openai_agents:entry", "openai_agents:codex#2", "codex", ["task"]),
        ("openai_agents:codex", "openai_agents:codex#1", "codex", ["task"]),
    ]
    worker = adapter.tool_inventories[2]
    assert (worker.agent, worker.completeness) == ("openai_agents:codex#1", "unresolved")
    assert worker.reason_code is None and "Codex" in worker.reason
    assert graph.graph.has_edge("openai_agents:entry", "openai_agents:codex#1")
    adapter.intercept_tools("stub")  # a Codex tool is still wrapped, not refused


async def test_one_broken_agent_leaves_the_other_links(
    shared_attack_library: AttackLibrary,
) -> None:
    bad = _tool("send_email")
    bad.params_json_schema = "secret-token"  # type: ignore[assignment]
    sender = Agent(name="sender", tools=[bad])
    broken = Agent(name="broken", tools=[lambda: "secret-token"])  # type: ignore[list-item]
    server = Mock(tool_filter=None, list_tools=AsyncMock(side_effect=OSError("secret-token")))
    server.name = "files"
    remote = Agent(name="remote", mcp_servers=[server])
    guarded = _tool("read_file", needs_approval=True)
    reader = Agent(name="reader", tools=[guarded], handoffs=[broken, sender, remote])
    adapter = OpenAIAgentsAdapter(Agent(name="entry", handoffs=[reader]))
    scanner = AgentScanner(adapter=adapter, attack_library=shared_attack_library)
    with capture_logs() as logs:
        found = await scanner._discover_and_map_capabilities()
    assert [c.id for c in found] == ["tool_read_file", "tool_send_email"]
    graph = scanner.graph.graph
    for source, target in (("entry", "reader"), ("reader", "broken"), ("reader", "remote")):
        assert graph.has_edge(f"openai_agents:{source}", f"openai_agents:{target}")
    assert {i.agent: i.completeness for i in adapter.tool_inventories} == {
        "entry": "complete",
        "reader": "complete",
        "broken": "unresolved",
        "sender": "partial",
        "remote": "partial",
    }
    assert adapter.tool_inventories[3].records["send_email"].input_state == "unreadable"
    warned = [e["agent"] for e in logs if e["event"] == "openai_agents_inventory_incomplete"]
    assert warned == ["broken", "sender", "remote"]
    assert "secret-token" not in str(logs)
    assert [g.tool for g in scanner.graph.guards] == ["tool_read_file"]
