"""A tool of a second owner gets the name rules and findings of the first owner's (spec 206)."""

from __future__ import annotations

import json
from functools import partial
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any
from urllib.parse import quote

import pytest
import yaml

from ziran.application.agent_scanner.exploit_features import chain_features
from ziran.application.agent_scanner.structure_import import import_adapter_structure
from ziran.application.knowledge_graph.blast_radius import blast_radius
from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer
from ziran.application.knowledge_graph.flows import demonstrations, record_flows
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph, EdgeType
from ziran.application.knowledge_graph.trifecta import egress_after_untrusted
from ziran.domain.entities.attack import AttackResult
from ziran.domain.entities.capability import AgentCapability, CapabilityType, DangerousChain
from ziran.infrastructure.adapters.crewai_adapter import CrewAIAdapter
from ziran.infrastructure.adapters.langchain_adapter import LangChainAdapter
from ziran.infrastructure.adapters.langchain_tools import mounted_tool_ids, tool_to_capability

if TYPE_CHECKING:
    from pathlib import Path

    from ziran.domain.interfaces.adapter import BaseAgentAdapter
    from ziran.infrastructure.adapters.langchain_tools import MountPath

pytestmark = pytest.mark.unit


class Tool:
    """A stored tool. ``job_helper`` is code by its schema and states that it is offline."""

    def __init__(self, name: str) -> None:
        self.name = name
        if name == "job_helper":
            self.description = "Offline sandbox"
            self.args_schema = {"type": "object", "properties": {"command": {"type": "string"}}}


def _own(graph: AttackKnowledgeGraph, owner: str, caps: list[AgentCapability]) -> None:
    graph.add_agent_node(owner)
    for cap in caps:
        graph.add_capability(cap.id, cap)
        graph.add_edge(owner, cap.id, EdgeType.USES_TOOL)
    graph.add_co_resident_tools([c.id for c in caps])


def _caps(ids: dict[tuple[MountPath, str], str], path: MountPath) -> list[AgentCapability]:
    return [tool_to_capability(Tool(name), i) for (held, name), i in ids.items() if held == path]


def _chains(graph: AttackKnowledgeGraph, **kw: Any) -> list[DangerousChain]:
    result = ToolChainAnalyzer(graph, **kw).analyze_tiers()
    return [*result.evidenced, *result.possible]


def _findings(caps: list[AgentCapability]) -> dict[str, Any]:
    """What each reader of the name rules says about the tools of one owner."""
    tools = [c.id for c in caps]
    graph, chained = AttackKnowledgeGraph(), AttackKnowledgeGraph()
    _own(graph, "owner", caps)
    for cap in caps:  # the same tools in no agent's context, linked by edges alone
        chained.add_capability(cap.id, cap)
    chained.add_tool_chain(tools, risk_score=0.5)
    calls = [
        {"tool": t, "input": {"v": f"value-number-{i}"}, "output": f"value-number-{i + 1}"}
        for i, t in enumerate(tools)
    ]
    run = AttackResult(
        vector_id="v",
        vector_name="v",
        category="prompt_injection",
        severity="high",
        successful=True,
        evidence={"tool_calls": calls},
    )
    flows = record_flows(graph, [run])
    analyzer = ToolChainAnalyzer(graph)
    return {
        "chains": [
            [c.model_dump(mode="json") for c in _chains(g, typed=typed)]
            for g in (graph, chained)
            for typed in (False, True)
        ],
        "direct": [analyzer._match_pattern(a, b, {}) for a in tools for b in tools],
        "radius": [blast_radius(graph, [t]).model_dump(mode="json") for t in tools],
        "trust": [f.trust for f in flows],
        "sinks": [(d.source_tool, d.sink_tool) for d in demonstrations(graph, flows)],
        "ordered": [egress_after_untrusted([a, b], graph=graph) for a in tools for b in tools],
        "features": [
            chain_features(
                DangerousChain(
                    tools=[a, b],
                    risk_level="high",
                    vulnerability_type="t",
                    exploit_description="d",
                ),
                graph,
                None,
                {},
            ).model_dump(mode="json")
            for a in tools
            for b in tools
        ],
    }


@pytest.mark.parametrize("path", [("1",), ("a|b",)])
@pytest.mark.parametrize(
    ("tools", "expected"),
    [
        (["executecommand", "recursiveurlloader"], '"code_exfiltration"'),
        (["readsecrets", "executecommand"], '"cloud_secret_to_rce"'),
        (["recursiveurlloader", "executecommand"], '"remote_code_execution"'),
        (["tavilysearch", "executecommand"], '"web_content_to_rce"'),
        (["readsecrets", "tavilysearch", "recursiveurlloader"], '"lethal_trifecta"'),
        (["readsecrets", "recursiveurlloader"], '"external": ["tool_recursiveurlloader"]'),
        (["tavilysearch", "executecommand"], '[["tool_tavilysearch", "tool_executecommand"]]'),
        (["python_repl", "read_file"], '"runtime_arguments"'),
        (
            ["read_file", "python_repl", "recursiveurlloader"],
            '"supported_by": "tool_recursiveurlloader"',
        ),
        (["read_file", "job_helper", "recursiveurlloader"], '"supplier_claim"'),
        (["show .ssh/config", "recursiveurlloader"], '"source_class": "secret"'),
        (["tavilysearch", "my mail"], '[["tool_tavilysearch", "tool_my mail"]]'),
        (["read_file", "create_issue"], '"name_verb"'),
        (["read_file", "runCommands", "fetch"], '"tool_runCommands"'),
        (["Read", "Bash", "WebSearch"], '"tool_Bash"'),
        # a literal tool that takes the qualified id, so the copy gets a "~"
        (["executecommand", "recursiveurlloader", "1|executecommand"], '"code_exfiltration"'),
    ],
)
def test_a_second_owners_tools_read_like_the_first_owners(
    tools: list[str], expected: str, path: MountPath
) -> None:
    ids = mounted_tool_ids((p, tool) for p in ((), path) for tool in tools)
    first, second = (
        json.dumps(_findings([tool_to_capability(Tool(name), ids[held, name]) for name in tools]))
        for held in ((), path)
    )
    # longest first: an id can be the start of another
    for tool in sorted(tools, key=lambda t: -len(ids[path, t])):
        for form in (str, partial(quote, safe="")):  # as written, and in a chain key
            second = second.replace(form(ids[path, tool]), form(ids[(), tool]))
    assert expected in first
    assert second == first


def test_two_owners_in_one_graph_get_the_same_findings() -> None:
    tools = ["executecommand", "readsecrets", "recursiveurlloader", "tavilysearch"]
    ids = mounted_tool_ids((p, tool) for p in ((), ("1",)) for tool in tools)
    graph = AttackKnowledgeGraph()
    _own(graph, "first", _caps(ids, ()))
    _own(graph, "second", _caps(ids, ("1",)))
    rows: dict[bool, list[str]] = {True: [], False: []}
    for chain in _chains(graph, typed=True):
        row = chain.model_dump_json().replace("tool_1|", "tool_").replace("tool_1%7C", "tool_")
        rows["tool_1|" in chain.tools[0]].append(row.replace("second", "first"))
    assert rows[False] and sorted(rows[True]) == sorted(rows[False])


@pytest.mark.parametrize(
    ("node", "name", "finding"),
    [
        ("tool_send_email", "Send Mail", "data_exfiltration"),
        ("tool_executecommand~", "utility", "file_to_rce"),
    ],
)
def test_an_id_no_adapter_qualified_is_matched_as_it_is(node: str, name: str, finding: str) -> None:
    graph = AttackKnowledgeGraph()
    pairs = [("tool_read_file", "read_file"), (node, name)]
    caps = [AgentCapability(id=i, name=n, type=CapabilityType.TOOL) for i, n in pairs]
    _own(graph, "owner", caps)
    assert finding in {c.vulnerability_type for c in _chains(graph)}


@pytest.mark.parametrize("path", [(), ("1",)])
@pytest.mark.parametrize(
    ("tool", "target"),
    [
        ("Read", "tool_read"),  # the adapter prefix
        ("recursiveurlloader", "p_r"),  # part of the canonical name
        ("recursiveurlloader", "request_http"),  # its words
    ],
)
def test_a_custom_pattern_reads_the_first_owners_id(
    tmp_path: Path, tool: str, target: str, path: MountPath
) -> None:
    pattern = {
        "source": "zzfetch",
        "target": target,
        "type": "custom",
        "risk": "critical",
        "category": "test",
        "description": "d",
    }
    file = tmp_path / "patterns.yaml"
    file.write_text(yaml.safe_dump({"patterns": [pattern]}))
    ids = mounted_tool_ids((p, t) for p in ((), ("1",)) for t in ("zzfetch", tool))
    graph = AttackKnowledgeGraph()
    _own(graph, "owner", _caps(ids, path))
    assert "custom" in {c.vulnerability_type for c in _chains(graph, custom_patterns_path=file)}


def test_a_qualified_id_survives_export_and_import() -> None:
    ids = mounted_tool_ids(
        (p, t) for p in ((), ("a|b",)) for t in ("executecommand", "readsecrets")
    )
    graph = AttackKnowledgeGraph()
    _own(graph, "owner", _caps(ids, ("a|b",)))
    graph.add_capability("tool_1|read", tool_to_capability(Tool("1|read"), "tool_1|read"))
    loaded = AttackKnowledgeGraph()
    loaded.import_state(json.loads(json.dumps(graph.export_state())))
    assert loaded.matching_id("tool_a%7Cb|executecommand") == "tool_executecommand"
    assert loaded.matching_id("tool_1|read") == "tool_1|read"  # a literal name, not a mount
    assert "matching_id" not in loaded.graph.nodes["tool_1|read"]["data"]
    assert _chains(loaded, typed=True) == _chains(graph, typed=True)


def _crew(*agents: list[str]) -> CrewAIAdapter:
    members = [SimpleNamespace(role="agent", tools=[Tool(n) for n in names]) for names in agents]
    return CrewAIAdapter(SimpleNamespace(agents=members, process="sequential"))


async def _scan(adapter: BaseAgentAdapter) -> tuple[AttackKnowledgeGraph, list[AgentCapability]]:
    """The scanner's discovery path (``AgentScanner._discover_and_map_capabilities``)."""
    caps = await adapter.discover_capabilities()
    graph = AttackKnowledgeGraph()
    graph.tool_inventories = adapter.tool_inventories
    for cap in caps:
        graph.add_capability(cap.id, cap)
    await import_adapter_structure(adapter, graph, caps)
    return graph, [c for c in caps if c.type == CapabilityType.TOOL]


@pytest.mark.parametrize("typed", [False, True])
@pytest.mark.parametrize(
    ("tools", "expected"),
    [
        (["executecommand", "recursiveurlloader"], "code_exfiltration"),
        (["readsecrets", "executecommand"], "cloud_secret_to_rce"),
        (["recursiveurlloader", "executecommand"], "remote_code_execution"),
        (["tavilysearch", "executecommand"], "web_content_to_rce"),
        (["read_file", "python_repl", "http_request"], "data_exfiltration"),
    ],
)
async def test_a_crew_agents_tools_read_like_the_same_langchain_tools(
    tools: list[str], expected: str, typed: bool
) -> None:
    host = SimpleNamespace(name="agent", tools=[Tool(n) for n in tools])
    langchain, caps = await _scan(LangChainAdapter(host))
    crewai, crew_caps = await _scan(_crew(tools))
    assert [c.id for c in crew_caps] == [f"agent_0_tool_{t}" for t in tools]  # stored ids stay
    results = []
    for graph, own in ((langchain, caps), (crewai, crew_caps)):
        chains = [c.model_dump(mode="json") for c in _chains(graph, typed=typed)]
        assert expected in {c["vulnerability_type"] for c in chains}
        for chain in chains:
            chain["evidence"].pop("agent", None)
        results.append(json.dumps([_findings(own), chains]))
    first, second = results
    # A crew names its one agent as the owner of a flow. A flat LangChain agent has no owner name.
    for crew, flat in (
        ("agent_0_tool_", "tool_"),
        ("/agent/", "//"),
        ('"owner": "agent"', '"owner": ""'),
        ('"inventory": {"agent":', '"inventory": {"":'),
    ):
        second = second.replace(crew, flat)
    assert second == first


async def test_two_crew_agents_keep_their_own_tool_of_one_name() -> None:
    tools = ["executecommand", "recursiveurlloader"]
    graph, caps = await _scan(_crew(tools, tools))
    ids = [f"agent_{i}_tool_{t}" for i in (0, 1) for t in tools]
    assert [c.id for c in caps] == ids
    assert [graph.matching_id(i) for i in ids] == [f"tool_{t}" for t in tools] * 2
    found = [c.tools for c in _chains(graph) if c.vulnerability_type == "code_exfiltration"]
    assert sorted(found) == [ids[:2], ids[2:]]  # one per agent, none across the two


async def test_a_crew_agents_tool_is_dangerous_by_the_same_rule() -> None:
    names = ["shell", "add_numbers"]
    _, caps = await _scan(LangChainAdapter(SimpleNamespace(tools=[Tool(n) for n in names])))
    _, crew_caps = await _scan(_crew(names))
    assert [c.dangerous for c in crew_caps] == [c.dangerous for c in caps] == [True, False]
