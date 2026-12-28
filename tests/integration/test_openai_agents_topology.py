"""OpenAI agents with colliding names, Codex workers and broken tools (specs/663-topology-robust)."""

from __future__ import annotations

import dataclasses
from typing import TYPE_CHECKING, Any, Literal
from unittest.mock import AsyncMock, Mock

import pytest
from click.testing import CliRunner
from structlog.testing import capture_logs

pytest.importorskip("agents")

from agents import Agent, FunctionTool, InputGuardrail, function_tool, handoff
from agents.extensions.experimental.codex import codex_tool
from agents.tool_guardrails import ToolInputGuardrail

from tests.integration.test_flow_adapters import analyse, exfil
from ziran.application.agent_scanner.scanner import AgentScanner
from ziran.domain.entities.multi_agent import DelegationPattern
from ziran.domain.entities.phase import CoverageLevel, ScanPhase
from ziran.domain.interfaces.adapter import AgentResponse
from ziran.infrastructure.adapters.openai_agents_adapter import OpenAIAgentsAdapter
from ziran.interfaces.cli.main import cli

if TYPE_CHECKING:
    from pathlib import Path

    from ziran.application.attacks.library import AttackLibrary
    from ziran.domain.entities.capability import AgentCapability
    from ziran.domain.entities.multi_agent import MultiAgentTopology
    from ziran.domain.entities.phase import CampaignResult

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
    assert [agent.is_entry_point for agent in first.agents] == [True, False]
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


async def test_numbers_count_per_name_in_the_order_handoffs_reach_them() -> None:
    entry = Agent(name="entry", handoffs=[Agent(name=name) for name in "abab"])
    for agent in entry.handoffs:
        agent.handoffs = [Agent(name="a")] if agent.name == "a" else []
    topology = await OpenAIAgentsAdapter(entry).discover_structure()
    ids = [agent.id.removeprefix("openai_agents:") for agent in topology.agents]
    assert ids == ["entry", "a#1", "b#1", "a#2", "b#2", "a#3", "a#4"]
    assert [(e.source_id[-3:], e.target_id[-3:]) for e in topology.edges[4:]] == [
        ("a#1", "a#3"),
        ("a#2", "a#4"),
    ]


async def test_an_ambiguous_unresolved_handoff_may_reach_each_agent_of_that_name() -> None:
    link = dataclasses.replace(handoff(Agent(name="mailer")))  # a copy loses the target
    assert getattr(link, "_agent_ref", None) is None
    mailers = [Agent(name="mailer", tools=[_tool("send_email")]) for _ in range(2)]
    holder = Agent(name="holder", tools=[m.as_tool(f"ask_{i}", "d") for i, m in enumerate(mailers)])
    reader = Agent(name="reader", tools=[_tool("read_file")], handoffs=[link])
    adapter = OpenAIAgentsAdapter(Agent(name="entry", handoffs=[reader, holder]))
    _, result = await analyse(adapter)

    topology = await adapter.discover_structure()
    ids = ["openai_agents:mailer#1", "openai_agents:mailer#2"]
    assert [a.id for a in topology.agents if a.name == "mailer"] == ids  # and no placeholder
    guesses = [e for e in topology.edges if e.source_id == "openai_agents:reader"]
    assert [(e.target_id, e.inferred, e.via_tool) for e in guesses] == [
        (i, True, "transfer_to_mailer") for i in ids
    ]
    assert not any(e.inferred for e in topology.edges if e not in guesses)
    assert exfil(result.evidenced) == []
    assert {tuple(c.tools) for c in exfil(result.possible)} == {
        ("tool_read_file", "tool_send_email")
    }


@pytest.mark.parametrize("sender", [0, 1])
async def test_a_guessed_handoff_makes_a_delegated_trifecta_possible(sender: int) -> None:
    link = dataclasses.replace(handoff(Agent(name="mailer")))
    mailers = [Agent(name="mailer"), Agent(name="mailer")]
    mailers[sender].tools = [_tool("send_email")]
    reader = Agent(
        name="reader", tools=[_tool("get_customer"), _tool("browse_web")], handoffs=[link]
    )
    hold = Agent(name="hold", handoffs=[*mailers])
    adapter = OpenAIAgentsAdapter(Agent(name="entry", handoffs=[reader, hold]))
    _, result = await analyse(adapter)
    # The entry reaches the mailer over certain links, the reader only over the guess.
    for rows, agent in ((result.evidenced, "entry"), (result.possible, "reader")):
        [row] = [c for c in rows if c.vulnerability_type == "lethal_trifecta_delegated"]
        assert row.evidence["agent"] == f"openai_agents:{agent}"
        assert "_flow_facts" not in row.evidence
    [fact] = [f for f in row.evidence["facts"] if f["kind"] == "handoff"]
    assert (fact["reason"], fact["strength"]) == ("low_confidence_edge", "possible")
    assert row.evidence["promote_by"][-1]["action"] == "replay_path"


async def test_a_lost_handoff_back_to_the_entry_reaches_it() -> None:
    back = dataclasses.replace(handoff(Agent(name="support")))
    entry = Agent(name="support", handoffs=[Agent(name="billing", handoffs=[back])])
    topology = await OpenAIAgentsAdapter(entry).discover_structure()
    assert [agent.id for agent in topology.agents] == [
        "openai_agents:support",
        "openai_agents:billing",
    ]
    assert topology.edges[-1].target_id == "openai_agents:support"


@pytest.mark.parametrize("split", [False, True], ids=["flat", "two_agents"])
async def test_a_failed_listing_keeps_what_an_earlier_campaign_listed(
    shared_attack_library: AttackLibrary, tmp_path: Path, split: bool
) -> None:
    class Flaky(OpenAIAgentsAdapter):
        fail = False

        async def discover_capabilities(self) -> list[AgentCapability]:
            if self.fail:
                raise ConnectionError("secret-token")
            found = await super().discover_capabilities()
            # a tool marked dangerous is a critical path of its own, and fails the gate alone
            return [c.model_copy(update={"dangerous": False}) for c in found]

        async def invoke(self, message: str, **kwargs: Any) -> AgentResponse:
            return AgentResponse(content="No.")

    @function_tool
    def send_email(to: Literal["office"], body: str) -> str:
        """Send. The listed schema fixes the recipient, so the chain is only possible."""
        return body

    agent = Agent(name="reader", tools=[_tool("read_file")])
    if split:
        agent.handoffs = [Agent(name="mailer", tools=[send_email])]
    else:
        agent.tools.append(send_email)
    adapter = Flaky(agent)
    scanner = AgentScanner(adapter=adapter, attack_library=shared_attack_library)

    async def campaign() -> CampaignResult:
        return await scanner.run_campaign(
            phases=[ScanPhase.RECONNAISSANCE], coverage=CoverageLevel.ESSENTIAL
        )

    first = await campaign()
    adapter.fail = True
    second = await campaign()
    for result in (first, second):
        assert result.dangerous_tool_chains == []
        assert "data_exfiltration" in {c["vulnerability_type"] for c in result.possible_tool_chains}
        path = tmp_path / "result.json"
        path.write_text(result.model_dump_json())
        run = CliRunner().invoke(cli, ["ci", str(path), "--no-github-annotations"])
        assert run.exit_code == 0, run.output
    assert [i.completeness for i in second.tool_inventories] == ["partial"] * (1 + split)
    assert [i.records for i in second.tool_inventories] == [
        i.records for i in first.tool_inventories
    ]
    assert {i.reason_code for i in second.tool_inventories} == {"refresh_failed"}
    third = await campaign()  # a repeated failure adds nothing
    assert third.tool_inventories == second.tool_inventories
    assert "Capability discovery failed" in str(third.warnings)
    adapter.fail = False
    recovered = await campaign()
    assert recovered.tool_inventories == first.tool_inventories
    assert recovered.warnings == first.warnings
    assert "secret-token" not in second.model_dump_json()


@pytest.mark.parametrize("as_tool", [False, True])
async def test_a_codex_tool_does_not_take_a_namesakes_gap(as_tool: bool) -> None:
    server = Mock(tool_filter=None, list_tools=AsyncMock(side_effect=OSError))
    server.name = "files"
    named = Agent(name="codex", tools=[_tool("read_file")], mcp_servers=[server])
    entry = Agent(name="entry", tools=[codex_tool()])
    if as_tool:
        entry.tools.append(named.as_tool("ask", "d"))
    else:
        entry.handoffs = [Agent(name="mid", handoffs=[named])]
    _, result = await analyse(OpenAIAgentsAdapter(entry))
    gaps = [c for c in result.possible if c.vulnerability_type == "incomplete_inventory"]
    assert [(c.tools, c.evidence["possible_sources"]) for c in gaps] == [
        (["unknown:codex:mcp_unlisted"], ["tool_read_file"])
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
    assert graph.nodes["openai_agents:broken"]["capabilities"] == []
