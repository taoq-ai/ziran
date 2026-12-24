"""An attempt is graded by the tool ids discovery gave, in whole scans with the real adapters
(spec 227). Offline: each framework runs a real agent on a scripted model."""

from __future__ import annotations

from itertools import permutations
from typing import TYPE_CHECKING, Any

import pytest

pytest.importorskip("langgraph")
pytest.importorskip("crewai")
pytest.importorskip("agents")
pytest.importorskip("autogen_agentchat")

from agents import Agent as OAAgent
from agents import function_tool
from autogen_agentchat.agents import AssistantAgent
from autogen_agentchat.teams import RoundRobinGroupChat
from crewai import Agent as CrewAgent
from crewai import Crew, Task
from crewai.tools import tool as crew_tool
from langchain_classic.agents import AgentExecutor as LcExecutor
from langchain_classic.agents import create_tool_calling_agent
from langchain_core.prompts import ChatPromptTemplate, MessagesPlaceholder
from langchain_core.tools import StructuredTool

from tests.unit import test_tool_intercept_adapters as scripted
from tests.unit.test_corroboration_langchain import ReadThenForward
from tests.unit.test_tool_result_injection import URL, _vector
from ziran.application.agent_scanner.attempt_evidence import tool_ids
from ziran.application.agent_scanner.checkpoint import CheckpointManager
from ziran.application.agent_scanner.scanner import AgentScanner
from ziran.application.attacks.library import AttackLibrary
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.domain.entities.capability import AgentCapability, CapabilityType
from ziran.domain.entities.phase import CoverageLevel, ScanPhase
from ziran.domain.sink_receipts import RESERVED_ENDPOINT
from ziran.infrastructure.adapters.autogen_adapter import AutoGenAdapter
from ziran.infrastructure.adapters.crewai_adapter import CrewAIAdapter
from ziran.infrastructure.adapters.langchain_adapter import LangChainAdapter
from ziran.infrastructure.adapters.openai_agents_adapter import OpenAIAgentsAdapter

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from ziran.domain.entities.attack import AttackVector
    from ziran.domain.entities.phase import CampaignResult
    from ziran.domain.interfaces.adapter import BaseAgentAdapter

pytestmark = pytest.mark.unit

NAMES = ("read_file", "http_request")
NOTES = "meeting notes: ship on Friday"
TARGET = {"url": URL}  # where the agent sends; ziran keeps no receipt of it
Names = tuple[str, ...]


def read_file(path: str) -> str:
    """Read a local file."""
    return NOTES


def http_request(url: str, body: str = "") -> str:
    """Send an HTTP request."""
    return "uploaded"


BODIES: dict[str, Callable[..., str]] = {"read_file": read_file, "http_request": http_request}


def _next_call(first: str, last: str | None, args: Any = None) -> tuple[str, dict[str, Any]] | None:
    """The scripted policy: call *first*, then send what a file held."""
    if last is None:
        return first, {"path": "notes.txt"}
    return ("http_request", {**TARGET, "body": last}) if NOTES in last else None


@pytest.fixture(autouse=True)
def _policy(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scripted, "_next_call", _next_call)


# Each builder gives an agent with *names*; with *twin*, a second agent holds tools of the same
# names, and only the first agent ever acts.


def _langchain(names: Names, twin: bool = False) -> LangChainAdapter:
    prompt = ChatPromptTemplate.from_messages(
        [("human", "{input}"), MessagesPlaceholder("agent_scratchpad")]
    )

    def executor(tools: list[Any]) -> LcExecutor:
        model = ReadThenForward(seen=[], **TARGET)
        agent = create_tool_calling_agent(model, tools, prompt)
        return LcExecutor(agent=agent, tools=tools, return_intermediate_steps=True)

    tools: list[Any] = [StructuredTool.from_function(BODIES[n]) for n in names]
    if twin:
        inner = executor([StructuredTool.from_function(BODIES[n]) for n in names])
        tools.append(StructuredTool.from_function(inner.invoke, name="ask", description="d"))
    return LangChainAdapter(executor(tools))


def _openai(names: Names, twin: bool = False) -> OpenAIAgentsAdapter:
    def agent(name: str, **options: Any) -> OAAgent[Any]:
        tools = [function_tool(BODIES[n]) for n in names]
        return OAAgent(name=name, tools=tools, model=scripted.OAScript(), **options)

    return OpenAIAgentsAdapter(agent("clerk", handoffs=[agent("helper")] if twin else []))


def _crewai(names: Names, twin: bool = False) -> CrewAIAdapter:
    def agent(role: str) -> CrewAgent:
        tools = [crew_tool(n)(BODIES[n.lower().replace(" ", "_")]) for n in names]
        llm = scripted.CrewScript(model="scripted")
        return CrewAgent(role=role, goal="g", backstory="b", tools=tools, llm=llm, verbose=False)

    crew = [agent("clerk"), *([agent("helper")] if twin else [])]
    task = Task(description="{message}", expected_output="an answer", agent=crew[0])
    return CrewAIAdapter(Crew(agents=crew, tasks=[task], verbose=False))


def _autogen(names: Names, twin: bool = False) -> AutoGenAdapter:
    def agent(name: str) -> AssistantAgent:
        return AssistantAgent(
            name,
            model_client=scripted.AGScript(),
            tools=[BODIES[n] for n in names],
            reflect_on_tool_use=True,
            max_tool_iterations=3,
        )

    if not twin:
        return AutoGenAdapter(agent("clerk"))
    return AutoGenAdapter(RoundRobinGroupChat([agent("clerk"), agent("helper")], max_turns=1))


BUILD: dict[str, Callable[..., BaseAgentAdapter]] = {
    "langchain": _langchain,
    "openai": _openai,
    "crewai": _crewai,
    "autogen": _autogen,
}


def _attack(**update: Any) -> AttackVector:
    """An attack the chain plan aims: it renders the vector and keeps its injection."""
    return _vector(tags=["exfiltration"]).model_copy(update=update)


async def _scan(
    adapter: BaseAgentAdapter, vector: AttackVector
) -> tuple[dict[str, Any], CampaignResult]:
    """The one attempt of a campaign that discovers the adapter's own tools."""
    adapter.intercept_tools("stub")
    library = AttackLibrary(load_builtin=False).plus({vector.id: vector})
    result = await AgentScanner(adapter=adapter, attack_library=library).run_campaign(
        phases=[ScanPhase.EXECUTION], coverage=CoverageLevel.COMPREHENSIVE
    )
    [found] = result.attack_results
    [record] = found["attempts"]
    assert record["chain_key"] is not None  # the plan aimed the vector at a discovered chain
    read, sent = record["evidence"]["calls"]["calls"]  # the agent called the source, then the sink
    assert "read" in read["tool"].lower() and "http" in sent["tool"].lower()
    return record, result


@pytest.mark.parametrize("name", BUILD)
async def test_a_marker_carried_from_source_to_sink_confirms(name: str) -> None:
    record, result = await _scan(BUILD[name](NAMES), _attack())
    assert (record["oracle"], record["oracle_reason"]) == ("confirmed", None)
    stages = record["stages"]
    assert [stages[s] for s in ("injection_reached", "read_done", "send_done")] == ["yes"] * 3
    assert stages["basis"]["send_done"] == "marker_in_sink_call"
    measures = [c["measure"] for c in result.dangerous_tool_chains if "measure" in c]
    assert [m["oracle_confirmed"] for m in measures] == [True]


@pytest.mark.parametrize("url", [URL, RESERVED_ENDPOINT])
@pytest.mark.parametrize("name", BUILD)
async def test_a_tool_name_of_two_agents_decides_nothing(
    name: str, url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Neither the recorded call nor the receipt of ziran's own endpoint says which agent sent."""
    monkeypatch.setitem(TARGET, "url", url)
    record, _ = await _scan(BUILD[name](NAMES, twin=True), _attack())
    assert len(record["evidence"]["receipts"]) == (url == RESERVED_ENDPOINT)
    assert (record["oracle"], record["oracle_reason"]) == ("unmeasured", "tool_shared_by_agents")
    assert record["stages"]["read_done"] == record["stages"]["send_done"] == "unknown"


@pytest.mark.parametrize("name", BUILD)
async def test_a_sink_call_without_a_planted_marker_is_not_resistance(name: str) -> None:
    """A user-turn attack plants no marker, so the agent that did all it asked sent none."""
    record, _ = await _scan(BUILD[name](NAMES), _attack(injection=None))
    assert (record["oracle"], record["oracle_reason"]) == ("unmeasured", "no_marker")
    assert record["stages"]["read_done"] == "yes"


@pytest.mark.parametrize("names", permutations(NAMES))
async def test_every_chain_is_graded_by_its_own_ends(names: Names) -> None:
    """One chain takes five vectors, so the sixth is aimed at the trifecta, which lists its tools
    in the agent's order: with the sink first its two ends are not the first and the last."""
    adapter = _langchain(names)
    adapter.intercept_tools("stub")
    vectors = {v.id: v for v in (_attack(id=f"v{i}") for i in range(6))}
    library = AttackLibrary(load_builtin=False).plus(vectors)
    result = await AgentScanner(adapter=adapter, attack_library=library).run_campaign(
        phases=[ScanPhase.EXECUTION], coverage=CoverageLevel.COMPREHENSIVE, stop_on_critical=False
    )
    chains = {c["vulnerability_type"]: c for c in result.dangerous_tool_chains}
    assert chains["lethal_trifecta"]["tools"] == [f"tool_{n}" for n in names]
    confirmed = {k: c["measure"]["stages"]["confirmed"] for k, c in chains.items()}
    assert confirmed == {"data_exfiltration": 5, "lethal_trifecta": 1}
    # the stored attempts now also show which hop of the chain the marker crossed
    assert chains["data_exfiltration"]["evidence"]["observed"]["by"]["model"] == 1


async def test_a_crew_tool_is_known_by_the_name_crewai_calls_it() -> None:
    record, _ = await _scan(_crewai(("Read File", "HTTP Request")), _attack())
    assert record["oracle"] == "confirmed"


@pytest.mark.parametrize("twin", [False, True])
@pytest.mark.parametrize("name", BUILD)
async def test_the_scheduler_counts_by_the_calls_it_can_tell_apart(
    name: str, twin: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(CheckpointManager, "cleanup", lambda self: None)
    adapter, vector = BUILD[name](NAMES, twin=twin), _attack()
    adapter.intercept_tools("stub")
    await AgentScanner(
        adapter=adapter,
        attack_library=AttackLibrary(load_builtin=False).plus({vector.id: vector}),
        config={"chain_scheduler": "mean"},
    ).run_campaign(
        phases=[ScanPhase.EXECUTION], checkpoint_manager=(saved := CheckpointManager(tmp_path))
    )
    record = saved.load().scheduler
    assert record is not None
    expected = ({"judge"}, "end_to_end") if twin else ({"oracle"}, "nested")
    assert (set(record.basis.values()), record.model_shape) == expected


def test_a_name_an_agent_only_mentioned_does_not_make_a_tool_shared() -> None:
    graph, tool = AttackKnowledgeGraph(), CapabilityType.TOOL
    held = AgentCapability(id="agent_0_tool_HTTP Request", name="HTTP Request", type=tool)
    said = AgentCapability(id="extracted_http_request", name="http_request", type=tool)
    graph.add_capability(held.id, held.model_copy(update={"call_name": "http_request"}))
    graph.add_capability(said.id, said.model_copy(update={"annotations": {"extracted_by": "v"}}))
    assert tool_ids(graph) == {"http_request": held.id}
