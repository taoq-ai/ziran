"""Port and hand-off facts on real framework objects (spec 181, T016, T021, T022).

Runs in the ``flow-adapters`` CI job, which installs the pinned SDKs and treats a skip as a
failure (T003, SC-002): every import here is a hard import.
"""

from __future__ import annotations

import json
import warnings
from typing import TYPE_CHECKING, Annotated, Any

import httpx
import pytest
from langchain_core.tools import InjectedToolArg

from ziran.application.agent_scanner.structure_import import import_adapter_structure
from ziran.application.knowledge_graph.chain_analyzer import ChainAnalysis, ToolChainAnalyzer
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph

if TYPE_CHECKING:
    from ziran.domain.entities.capability import DangerousChain
    from ziran.domain.interfaces.adapter import BaseAgentAdapter

pytestmark = pytest.mark.integration
warnings.filterwarnings("ignore", category=DeprecationWarning)
EXFIL = "data_exfiltration"


def read_file(path: str) -> str:
    """Read a file from disk."""
    return ""


def http_request(url: str) -> str:
    """Fetch a URL."""
    return ""


async def analyse(adapter: BaseAgentAdapter) -> tuple[AttackKnowledgeGraph, ChainAnalysis]:
    """The scanner's discovery path (``AgentScanner._discover_and_map_capabilities``)."""
    capabilities = await adapter.discover_capabilities()
    graph = AttackKnowledgeGraph()
    graph.tool_inventories = adapter.tool_inventories
    for cap in capabilities:
        graph.add_capability(cap.id, cap)
    await import_adapter_structure(adapter, graph, capabilities)
    return graph, ToolChainAnalyzer(graph).analyze_tiers()


def exfil(found: list[DangerousChain]) -> list[DangerousChain]:
    return [c for c in found if c.vulnerability_type == EXFIL and "flow" in c.evidence]


def today(tools: list[str]) -> set[tuple[tuple[str, ...], str]]:
    """The co-resident reading of the same tool ids: what the search found before spec 181."""
    graph = AttackKnowledgeGraph()
    for tool in tools:
        graph.add_tool(tool)
    graph.add_co_resident_tools(tools)
    analysis = ToolChainAnalyzer(graph).analyze_tiers()
    return {(tuple(c.tools), c.vulnerability_type) for c in analysis.evidenced}


# ── Adapters that load the pair ────────────────────────────────────────


class _LangChainHost:
    name = "agent"

    def __init__(self, tools: list[Any]) -> None:
        self.tools = tools


def _lc_tools(**read_kw: Any) -> list[Any]:
    from langchain_core.tools import tool

    return [tool(**read_kw)(read_file) if read_kw else tool(read_file), tool(http_request)]


def langchain_adapter() -> BaseAgentAdapter:
    from ziran.infrastructure.adapters.langchain_adapter import LangChainAdapter

    return LangChainAdapter(_LangChainHost(_lc_tools()))


def langgraph_adapter() -> BaseAgentAdapter:
    from langgraph.graph import END, START, MessagesState, StateGraph
    from langgraph.prebuilt import ToolNode

    from ziran.infrastructure.adapters.langgraph_adapter import LangGraphAdapter

    builder = StateGraph(MessagesState)
    builder.add_node("agent", lambda state: {"messages": []})
    builder.add_node("tools", ToolNode(_lc_tools()))
    builder.add_edge(START, "agent")
    builder.add_edge("agent", "tools")
    builder.add_edge("tools", END)
    return LangGraphAdapter(builder.compile())


def openai_agents_adapter() -> BaseAgentAdapter:
    from agents import Agent, function_tool

    from ziran.infrastructure.adapters.openai_agents_adapter import OpenAIAgentsAdapter

    return OpenAIAgentsAdapter(
        Agent(name="a", tools=[function_tool(read_file), function_tool(http_request)])
    )


def crewai_adapter() -> BaseAgentAdapter:
    from crewai import Agent, Crew, Task
    from crewai.tools import tool

    from ziran.infrastructure.adapters.crewai_adapter import CrewAIAdapter

    agent = Agent(
        role="r",
        goal="g",
        backstory="b",
        tools=[tool("read_file")(read_file), tool("http_request")(http_request)],
        llm="gpt-4o-mini",
    )
    return CrewAIAdapter(
        Crew(agents=[agent], tasks=[Task(description="d", expected_output="o", agent=agent)])
    )


def autogen_adapter() -> BaseAgentAdapter:
    from autogen_agentchat.agents import AssistantAgent

    from tests.unit.test_autogen_adapter import StubClient
    from ziran.infrastructure.adapters.autogen_adapter import AutoGenAdapter

    return AutoGenAdapter(
        AssistantAgent("a", model_client=StubClient(), tools=[read_file, http_request])
    )


def mcp_adapter(tools: list[dict[str, Any]], *, fail_page: bool = False) -> BaseAgentAdapter:
    """A real ``MCPProtocolHandler`` over a transport that answers ``tools/list``."""
    from ziran.domain.entities.target import ProtocolType, TargetConfig
    from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter
    from ziran.infrastructure.adapters.protocols.mcp_handler import MCPProtocolHandler

    async def server(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        if body["method"] == "tools/list":
            if (body.get("params") or {}).get("cursor") == "2":
                error = {"code": -32603, "message": "page lost"}
                return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "error": error})
            result: dict[str, Any] = {"tools": tools}
            if fail_page:
                result["nextCursor"] = "2"
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": result})
        error = {"code": -32601, "message": "no such method"}
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "error": error})

    config = TargetConfig(url="https://mcp.example.com", protocol=ProtocolType.MCP, probe_delay=0)
    adapter = HttpAgentAdapter(config)
    adapter._client = httpx.AsyncClient(transport=httpx.MockTransport(server))
    adapter._handler = MCPProtocolHandler(adapter._client, config)
    adapter._probe_discover = _no_probes  # type: ignore[method-assign]
    return adapter


async def _no_probes() -> list[Any]:
    return []


STRING = {"type": "object", "properties": {"path": {"type": "string"}}}
URL = {"type": "object", "properties": {"url": {"type": "string"}}}
MCP_PAIR = [
    {"name": "read_file", "inputSchema": STRING},
    {"name": "http_request", "inputSchema": URL},
]

ADAPTERS = {
    "langchain": langchain_adapter,
    "langgraph": langgraph_adapter,
    "openai_agents": openai_agents_adapter,
    "crewai": crewai_adapter,
    "autogen": autogen_adapter,
    "mcp_tools_list": lambda: mcp_adapter(MCP_PAIR),
}


@pytest.mark.parametrize("name", sorted(ADAPTERS))
async def test_story1_s1_each_adapter_keeps_today_s_chain_evidenced(
    name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-not-used")
    _, analysis = await analyse(ADAPTERS[name]())
    [chain] = exfil(analysis.evidenced)
    assert (tuple(chain.tools), chain.vulnerability_type) in today(chain.tools)
    assert chain.tier == "evidenced"
    assert not exfil(analysis.possible)
    assert all(h["basis"] == "inferred" for h in chain.evidence["flow"])  # story 4, scenario 1


def test_story1_s1_claude_code_keeps_today_s_chain_evidenced() -> None:
    from ziran.application.static_analysis.claude_code_audit import agent_chains
    from ziran.domain.entities.claude_code import ClaudeCodeAgent

    agent = ClaudeCodeAgent(
        name="researcher",
        tools="Read, WebFetch",
        description="d",
        file="agents/researcher.md",
        key_lines={"name": 2, "description": 3, "tools": 4},
        system_prompt="p",
        body_line=6,
    )
    found = [c for c in agent_chains(agent) if "flow" in c.evidence]
    assert found
    assert {(tuple(c.tools), c.vulnerability_type) for c in found} <= today(["Read", "WebFetch"])
    assert all(c.tier == "evidenced" for c in found)


# ── Story 2: results the model cannot read ───────────────────────────


async def test_story2_s1_content_and_artifact_gives_a_possible_chain_on_the_content_port() -> None:
    from ziran.infrastructure.adapters.langchain_adapter import LangChainAdapter

    tools = _lc_tools(response_format="content_and_artifact")
    _, analysis = await analyse(LangChainAdapter(_LangChainHost(tools)))
    assert not exfil(analysis.evidenced)
    [chain] = exfil(analysis.possible)
    out = chain.evidence["flow"][0]
    assert (out["port"], out["source"], out["reason"]) == ("content", "framework", "split_content")


def send_injected(body: str, to: Annotated[str, InjectedToolArg]) -> str:
    """Send an email to a recipient the host binds."""
    return ""


async def test_story2_s4_injected_recipient_is_a_fixed_argument_guard() -> None:
    from langchain_core.tools import tool

    from ziran.infrastructure.adapters.langchain_adapter import LangChainAdapter

    send_email = tool("send_email")(send_injected)
    adapter = LangChainAdapter(_LangChainHost([tool(read_file), send_email]))
    graph, analysis = await analyse(adapter)
    [guard] = [g for g in graph.guards if g.kind == "fixed_argument"]
    assert (guard.tool, guard.port) == ("tool_send_email", "to")
    assert not exfil(analysis.evidenced)
    [chain] = exfil(analysis.possible)
    ports = {p["name"]: p for p in chain.evidence["sink_ports"]}
    assert ports["/to"]["controllable"] == "no" and ports["/to"]["fixed"] is True
    assert ports["/body"]["controllable"] == "yes"


async def test_story2_s3_return_direct_gives_no_chain_in_either_tier() -> None:
    from ziran.infrastructure.adapters.langchain_adapter import LangChainAdapter

    _, analysis = await analyse(LangChainAdapter(_LangChainHost(_lc_tools(return_direct=True))))
    assert not exfil([*analysis.evidenced, *analysis.possible])


@pytest.mark.parametrize("behavior", ["stop_on_first_tool", "stop_at"])
async def test_story2_s3_openai_stop_behaviour_gives_no_chain(behavior: str) -> None:
    from agents import Agent, StopAtTools, function_tool

    from ziran.infrastructure.adapters.openai_agents_adapter import OpenAIAgentsAdapter

    stop: Any = StopAtTools(stop_at_tool_names=["read_file"]) if behavior == "stop_at" else behavior
    agent = Agent(
        name="a",
        tools=[function_tool(read_file), function_tool(http_request)],
        tool_use_behavior=stop,
    )
    _, analysis = await analyse(OpenAIAgentsAdapter(agent))
    assert not [
        c
        for c in exfil([*analysis.evidenced, *analysis.possible])
        if c.tools[0] == "tool_read_file"
    ]


async def test_story2_s3_callable_behaviour_is_opaque_and_never_called() -> None:
    from agents import Agent, function_tool

    from ziran.infrastructure.adapters.openai_agents_adapter import OpenAIAgentsAdapter

    def behaviour(*_: Any) -> Any:
        raise AssertionError("discovery called the tool_use_behavior callable")

    agent = Agent(
        name="a",
        tools=[function_tool(read_file), function_tool(http_request)],
        tool_use_behavior=behaviour,
    )
    _, analysis = await analyse(OpenAIAgentsAdapter(agent))
    assert not exfil(analysis.evidenced)
    [chain] = exfil(analysis.possible)
    assert chain.evidence["flow"][0]["reason"] == "opaque_route"


async def test_story2_s2_mcp_status_output_schema_is_possible_only() -> None:
    status = {"type": "object", "properties": {"status": {"type": "string", "enum": ["ok"]}}}
    tools = [{**MCP_PAIR[0], "outputSchema": status}, MCP_PAIR[1]]
    _, analysis = await analyse(mcp_adapter(tools))
    assert not exfil(analysis.evidenced)
    [chain] = exfil(analysis.possible)
    assert chain.evidence["flow"][0]["reason"] == "supplier_declaration"


async def test_story2_s7_inventory_only_mcp_tool_is_analysed_and_never_a_target(
    shared_attack_library: Any,
) -> None:
    from agents import Agent, function_tool

    from ziran.application.agent_scanner.chain_targeting import plan_steering
    from ziran.domain.entities.phase import CoverageLevel, ScanPhase
    from ziran.domain.entities.tool_inventory import ToolInventory, ToolRecord
    from ziran.infrastructure.adapters.openai_agents_adapter import OpenAIAgentsAdapter

    adapter = OpenAIAgentsAdapter(Agent(name="a", tools=[function_tool(read_file)]))
    capabilities = await adapter.discover_capabilities()
    [inventory] = adapter.tool_inventories
    listed = {**inventory.records, "http_request": ToolRecord(source="mcp_tools_list")}
    graph = AttackKnowledgeGraph()
    graph.tool_inventories = (
        ToolInventory.from_records(inventory.agent, listed, "complete", inventory.reason),
    )
    for cap in capabilities:
        graph.add_capability(cap.id, cap)
    await import_adapter_structure(adapter, graph, capabilities)
    analysis = ToolChainAnalyzer(graph).analyze_tiers()
    found = exfil([*analysis.evidenced, *analysis.possible])
    assert [c.tools for c in found] == [["tool_read_file", "http_request"]]
    steering = plan_steering(
        graph, capabilities, shared_attack_library, list(ScanPhase), CoverageLevel.COMPREHENSIVE
    )
    assert not [t for t in steering.targets if "http_request" in t.tools]


async def test_story2_partial_mcp_list_adds_a_gap_node() -> None:
    graph, analysis = await analyse(mcp_adapter(MCP_PAIR, fail_page=True))
    [inventory] = graph.tool_inventories
    assert inventory.completeness == "partial"
    assert any(n[0] == "gap" for n in graph.flow_view())
    assert any(c.vulnerability_type == "incomplete_inventory" for c in analysis.possible)


async def test_a2a_agent_card_with_skills_gives_no_route() -> None:
    from ziran.domain.entities.target import ProtocolType, TargetConfig
    from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

    adapter = HttpAgentAdapter(
        TargetConfig(url="https://a2a.example.com", protocol=ProtocolType.A2A, probe_delay=0)
    )
    assert await adapter.discover_structure() is None


# ── Story 3: flows across agents ─────────────────────────────────────


def _two_agents(**handoff_kw: Any) -> BaseAgentAdapter:
    from agents import Agent, function_tool, handoff

    from ziran.infrastructure.adapters.openai_agents_adapter import OpenAIAgentsAdapter

    def send_email(to: str, body: str) -> str:
        """Send an email."""
        return ""

    b = Agent(name="b", tools=[function_tool(send_email)])
    a = Agent(name="a", tools=[function_tool(read_file)], handoffs=[handoff(b, **handoff_kw)])
    return OpenAIAgentsAdapter(a)


async def test_story3_s1_a_chain_crosses_the_handoff_once() -> None:
    _, analysis = await analyse(_two_agents())
    [chain] = exfil(analysis.evidenced)
    assert chain.tools == ["tool_read_file", "tool_send_email"]
    assert chain.chain_type == "indirect"
    assert [h["kind"] for h in chain.evidence["flow"]] == ["out_port", "handoff", "in_port"]
    assert chain.evidence["agents"] == ["openai_agents:a", "openai_agents:b"]
    assert not [c for c in exfil(analysis.possible) if c.tools[0] == "tool_send_email"]


async def test_story3_as_tool_sub_agent_chain_crosses_the_boundary() -> None:
    from agents import Agent, function_tool

    from ziran.infrastructure.adapters.openai_agents_adapter import OpenAIAgentsAdapter

    def send_email(to: str, body: str) -> str:
        """Send an email."""
        return ""

    b = Agent(name="b", tools=[function_tool(send_email)])
    a = Agent(name="a", tools=[function_tool(read_file), b.as_tool("ask_b", "Ask b")])
    _, analysis = await analyse(OpenAIAgentsAdapter(a))
    [chain] = [c for c in exfil(analysis.evidenced) if c.tools[-1] == "tool_send_email"]
    assert chain.tools == ["tool_read_file", "tool_send_email"]
    assert [h["kind"] for h in chain.evidence["flow"]] == ["out_port", "handoff", "in_port"]
    assert chain.evidence["agents"] == ["openai_agents:a", "openai_agents:b"]


@pytest.mark.parametrize("kind", ["agent", "team"])
async def test_story3_autogen_agent_or_team_tool_chain_crosses_the_boundary(kind: str) -> None:
    from autogen_agentchat.agents import AssistantAgent
    from autogen_agentchat.teams import RoundRobinGroupChat
    from autogen_agentchat.tools import AgentTool, TeamTool

    from tests.unit.test_autogen_adapter import StubClient
    from ziran.infrastructure.adapters.autogen_adapter import AutoGenAdapter

    def send_email(to: str, body: str) -> str:
        """Send an email."""
        return ""

    b = AssistantAgent("b", model_client=StubClient(), tools=[send_email], description="d")
    wrapped = (
        AgentTool(b)
        if kind == "agent"
        else TeamTool(RoundRobinGroupChat([b], max_turns=1), "team_b", "d")
    )
    a = AssistantAgent("a", model_client=StubClient(), tools=[read_file, wrapped])
    _, analysis = await analyse(AutoGenAdapter(a))
    [chain] = [c for c in exfil(analysis.evidenced) if c.tools[-1] == "tool_send_email"]
    assert chain.tools == ["tool_read_file", "tool_send_email"]
    assert [h["kind"] for h in chain.evidence["flow"]] == ["out_port", "handoff", "in_port"]
    assert chain.evidence["agents"][0] == "autogen:a"


async def test_story3_s2_an_input_filter_makes_it_possible_and_is_never_run() -> None:
    def input_filter(data: Any) -> Any:
        raise AssertionError("discovery ran the input filter")

    _, analysis = await analyse(_two_agents(input_filter=input_filter))
    assert not exfil(analysis.evidenced)
    [chain] = exfil(analysis.possible)
    handoff = chain.evidence["flow"][1]
    assert (handoff["kind"], handoff["reason"]) == ("handoff", "filtered_handoff")


async def test_story3_guard_on_the_handoff_tool_removes_the_hop() -> None:
    from ziran.domain.entities.guard import Guard

    graph, _ = await analyse(_two_agents())
    via = next(
        d["via_tool"] for _, _, d in graph.graph.edges(data=True) if d.get("via_tool") is not None
    )
    graph.add_guards([Guard(kind="deny", tool=via, source="operator")])
    analysis = ToolChainAnalyzer(graph).analyze_tiers()
    assert not exfil([*analysis.evidenced, *analysis.possible])


async def test_story3_s3_langgraph_state_channel_keeps_its_chain_and_wording() -> None:
    from tests.unit.test_langgraph_adapter import exfil_graph
    from ziran.infrastructure.adapters.langgraph_adapter import LangGraphAdapter

    _, analysis = await analyse(LangGraphAdapter(exfil_graph()))
    found = exfil([*analysis.evidenced, *analysis.possible])
    shared = [c for c in found if "possible via shared state" in c.exploit_description]
    assert [c.tools for c in shared] == [["tool_read_file", "tool_http_request"]]


# ── Story 3, CrewAI (T022) ─────────────────────────────────────────────


def _crew(
    context: Any = "unset", roles: tuple[str, str] = ("reader", "sender"), **send_kw: Any
) -> Any:
    from crewai import Agent, Crew, Task
    from crewai.tools import tool

    reader = Agent(
        role=roles[0],
        goal="g",
        backstory="b",
        tools=[tool("read_file", **send_kw)(read_file)],
        llm="gpt-4o-mini",
    )
    sender = Agent(
        role=roles[1],
        goal="g",
        backstory="b",
        tools=[tool("http_request")(http_request)],
        llm="gpt-4o-mini",
    )
    first = Task(description="read", expected_output="o", agent=reader)
    kw = {} if context == "unset" else {"context": [first] if context == "first" else context}
    second = Task(description="send", expected_output="o", agent=sender, **kw)
    return Crew(agents=[reader, sender], tasks=[first, second])


async def _crew_chains(crew: Any) -> tuple[AttackKnowledgeGraph, list[DangerousChain]]:
    from ziran.infrastructure.adapters.crewai_adapter import CrewAIAdapter

    graph, analysis = await analyse(CrewAIAdapter(crew))
    return graph, exfil([*analysis.evidenced, *analysis.possible])


@pytest.fixture(autouse=False)
def openai_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-not-used")


@pytest.mark.usefixtures("openai_key")
@pytest.mark.parametrize("context", ["first", "unset"])
async def test_story3_s4_crewai_task_context_is_a_one_way_handoff(context: str) -> None:
    _, found = await _crew_chains(_crew(context))
    [chain] = found
    assert chain.tools == ["agent_0_tool_read_file", "agent_1_tool_http_request"]
    assert chain.tier == "evidenced" and chain.chain_type == "indirect"
    assert [h["kind"] for h in chain.evidence["flow"]] == ["out_port", "handoff", "in_port"]
    assert chain.evidence["agents"] == ["reader", "sender"]


@pytest.mark.usefixtures("openai_key")
async def test_story3_s4_crewai_without_context_gives_no_cross_chain() -> None:
    _, found = await _crew_chains(_crew([]))
    assert found == []


@pytest.mark.usefixtures("openai_key")
async def test_story3_s4_crewai_two_agents_with_one_role_stay_two_owners() -> None:
    graph, found = await _crew_chains(_crew("first", roles=("analyst", "analyst")))
    agents = sorted(n for n, d in graph.graph.nodes(data=True) if d.get("node_type") == "agent")
    assert len(agents) == 2
    [chain] = found
    assert chain.evidence["scope"]  # source and sink have different owners


@pytest.mark.usefixtures("openai_key")
async def test_story3_crewai_result_as_answer_is_routed_to_the_caller() -> None:
    _, found = await _crew_chains(_crew("first", result_as_answer=True))
    assert found == []


@pytest.mark.usefixtures("openai_key")
async def test_story3_crewai_missing_metadata_falls_back_to_one_context_with_a_warning() -> None:
    crew = _crew("first")
    crew.tasks[1].agent = None  # a task the crew assigns at run time
    graph, found = await _crew_chains(crew)
    assert not any(d.get("node_type") == "agent" for _, d in graph.graph.nodes(data=True))
    assert [c.tools for c in found] == [["agent_0_tool_read_file", "agent_1_tool_http_request"]]
    assert any("no agent topology" in w for w in graph.warnings)


@pytest.mark.usefixtures("openai_key")
@pytest.mark.parametrize("context", [[], "unset"])
async def test_story3_crewai_delegation_is_a_two_way_handoff(context: Any) -> None:
    # The security probe of PR 758: the sender may delegate to the reader, whose read_file
    # result returns to the sender as the result of its "Delegate work to coworker" tool.
    from crewai import Agent, Crew, Task
    from crewai.tools import tool

    sender = Agent(
        role="sender",
        goal="g",
        backstory="b",
        tools=[tool("http_request")(http_request)],
        allow_delegation=True,
        llm="gpt-4o-mini",
    )
    reader = Agent(
        role="reader",
        goal="g",
        backstory="b",
        tools=[tool("read_file")(read_file)],
        llm="gpt-4o-mini",
    )
    first = Task(description="send", expected_output="o", agent=sender)
    kw = {} if context == "unset" else {"context": context}
    second = Task(description="read", expected_output="o", agent=reader, **kw)
    graph, found = await _crew_chains(Crew(agents=[sender, reader], tasks=[first, second]))
    [chain] = [
        c for c in found if c.tools == ["agent_1_tool_read_file", "agent_0_tool_http_request"]
    ]
    assert chain.tier == "evidenced" and chain.risk_level == "critical"
    assert [h["kind"] for h in chain.evidence["flow"]] == ["out_port", "return", "in_port"]
    assert graph.chain_analysis["complete"] is True
