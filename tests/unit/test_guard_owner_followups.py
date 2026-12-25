"""Rows per guard group, guards for unknown agents and literal approval guards (spec 254)."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest
from click.testing import CliRunner

from tests.unit.application.test_structure_import import _StructureAdapter
from tests.unit.test_flow_graph import READ, SEND, agents, cap, cyclic, edge, fixed
from ziran.application.agent_scanner.structure_import import import_adapter_structure
from ziran.application.knowledge_graph import chain_analyzer
from ziran.application.knowledge_graph.chain_analyzer import ChainAnalysis, ToolChainAnalyzer
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph, EdgeType
from ziran.application.knowledge_graph.guards import guard_matches
from ziran.domain.entities.capability import DangerousChain, chain_key
from ziran.domain.entities.ci import left_out
from ziran.domain.entities.guard import Guard
from ziran.domain.entities.multi_agent import AgentNode, MultiAgentTopology
from ziran.interfaces.cli.main import cli

if TYPE_CHECKING:
    from pathlib import Path

pytestmark = pytest.mark.unit

NOTE = "format_note"


def approval(tool: str, agent: str | None) -> Guard:
    return Guard(kind="human_approval", tool=tool, agent=agent, source="operator")


def analyse(graph: AttackKnowledgeGraph) -> tuple[ChainAnalysis, list[DangerousChain]]:
    found = ToolChainAnalyzer(graph).analyze_tiers(include_cycles=True)
    return found, [c for c in found.evidenced + found.possible if c.chain_type == "cycle"]


def loop(graph: AttackKnowledgeGraph, *tools: str) -> AttackKnowledgeGraph:
    for source, target in zip(tools, tools[1:] + tools[:1], strict=True):
        graph.add_edge(source, target, EdgeType.CAN_CHAIN_TO)
    return graph


def ring(n: int, *tools: str) -> AttackKnowledgeGraph:
    """*n* agents that hand off in a ring and share *tools*."""
    names = [f"w{i}" for i in range(n)]
    links = [edge(a, b) for a, b in zip(names, names[1:] + names[:1], strict=True)]
    return loop(agents({a: list(tools) for a in names}, links), *tools)


def scopes(rows: list[DangerousChain]) -> dict[str, list[str]]:
    return {
        c.evidence.get("scope", ""): [g["agent"] for g in c.evidence.get("guards", [])]
        for c in rows
        if c.vulnerability_type == "data_exfiltration"
    }


def test_a_ring_is_split_only_between_owner_pairs_whose_guards_differ() -> None:
    graph = ring(30, READ, SEND, NOTE)
    _, plain = analyse(graph)
    graph.add_guards([approval(SEND, "w3")])
    found, rows = analyse(graph)
    assert found.status["complete"]
    # the pairs that end in w3 are one row; the others keep the key they had without a guard
    assert scopes(rows) == {"": [], "|w3": ["w3"]}
    assert {chain_key(c) for c in plain} < {chain_key(c) for c in rows}
    assert len(rows) <= 2 * len(plain)


def test_a_guard_on_every_tool_splits_by_the_end_it_reads() -> None:
    graph = ring(4, READ, SEND, NOTE)
    graph.add_guards([approval("*", "w0")])
    _, rows = analyse(graph)
    assert scopes(rows) == {"": [], "w0|": ["w0"], "|w0": ["w0"], "w0|w0": ["w0"]}


def test_a_group_reports_the_strongest_member(tmp_path: Path) -> None:
    """Only b and c hold a network tool beside the code tool, so only theirs is evidenced."""
    code, net = "python_repl", "WebFetch"
    pattern = {"source": READ, "target": code, "type": "data_exfiltration", "risk": "high"}
    pattern |= {"category": "custom", "description": "d"}
    file = tmp_path / "patterns.yaml"
    file.write_text(json.dumps({"patterns": [pattern]}))
    every = [READ, code, NOTE]
    owned = {"a": every, "b": [*every, net], "c": [*every, net], "d": every}
    graph = loop(agents(owned), READ, code, NOTE)

    def tiers() -> dict[str, tuple[str, list[str]]]:
        found = ToolChainAnalyzer(graph, custom_patterns_path=file).analyze_tiers()
        rows = [c for c in found.evidenced + found.possible if NOTE in c.tools]
        rows = [c for c in rows if c.vulnerability_type == "data_exfiltration"]
        return {k: (c.tier, v) for c in rows for k, v in scopes([c]).items()}

    graph.add_guards([approval(READ, "d")])
    assert tiers() == {"": ("evidenced", []), "d|d": ("possible", ["d"])}
    # a guard on the network tool behind the egress counts for its owner only
    graph.add_guards([approval(net, "b")])
    assert tiers() == {
        "": ("evidenced", []),
        "b|b": ("evidenced", ["b"]),
        "d|d": ("possible", ["d"]),
    }


def test_groups_that_differ_at_a_middle_tool_keep_their_rows() -> None:
    """Both groups span the same owners. The unguarded one keeps the key without a scope."""
    links = [edge(x, y) for x in "abcd" for y in "abcd" if x != y]
    owned = {o: [READ, SEND, *([NOTE] if o in "ad" else [])] for o in "abcd"}
    graph = loop(agents(owned, links), READ, SEND, NOTE)
    graph.add_guards([approval(NOTE, "a")])
    _, rows = analyse(graph)
    assert scopes(rows) == {"": [], "a|a": ["a"]}


@pytest.mark.parametrize(("limit", "split"), [(2, True), (1, False)])
def test_a_split_that_fits_the_limit_exactly_is_made(
    monkeypatch: pytest.MonkeyPatch, limit: int, split: bool
) -> None:
    graph = cyclic(agents({o: [READ, SEND] for o in "abc"}))
    graph.add_guards([fixed("a"), fixed("b")])  # three groups, so two added rows
    monkeypatch.setattr(ToolChainAnalyzer, "_find_flow_chains", lambda *_: [])
    monkeypatch.setattr(chain_analyzer, "MAX_ENDPOINTS", limit)
    found, rows = analyse(graph)
    assert found.status["complete"] is split
    assert set(scopes(rows)) == ({"a|a", "b|b", "c|c"} if split else {""})
    said = [w for w in found.warnings if w.startswith("Chain analysis incomplete")]
    assert bool(said) is not split
    for warning in said:
        assert "(endpoint_cap)" in warning and "row limit" in warning
        assert "left out" not in warning


def test_ci_names_the_cap_of_an_owner_split() -> None:
    from tests.unit.test_gate_tiers import _campaign
    from ziran.application.cicd.gate import QualityGate

    result = _campaign()
    status = {"complete": False, "reasons": ["endpoint_cap"], "dropped": 0}
    result.metadata["chain_analysis"] = status
    [violation] = QualityGate().evaluate(result).violations
    assert "endpoint_cap" in violation.message and "row limit" in violation.message
    assert "left out" not in violation.message
    assert left_out({**status, "dropped": 3}, "findings left out") == "3 findings left out"
    # no other limit is explained by the split
    assert left_out({"reasons": ["cycle_cap"], "dropped": 0}, "x") == "0 x"


async def imported(structure: MultiAgentTopology | None, *asks: str) -> AttackKnowledgeGraph:
    tools = {t for a in structure.agents for t in a.capabilities} if structure else set(asks)
    caps = [cap(t).model_copy(update={"requires_permission": t in asks}) for t in sorted(tools)]
    graph = AttackKnowledgeGraph()
    for c in caps:
        graph.add_capability(c.id, c)
    await import_adapter_structure(_StructureAdapter(structure, caps), graph, caps)
    return graph


def topology(**owned: list[str]) -> MultiAgentTopology:
    return MultiAgentTopology(
        agents=[AgentNode(id=a, name=a, capabilities=t) for a, t in owned.items()], edges=[]
    )


async def test_a_permission_flag_guards_its_own_tool_only() -> None:
    glob, other = "tool_send_*", "tool_send_email"
    graph = await imported(topology(left=[READ, glob], right=[READ, other]), glob)
    [guard] = graph.guards
    assert (guard.agent, guard.tool) == ("left", "tool_send_[*]")
    found = ToolChainAnalyzer(graph).analyze_tiers()
    rows = [c for c in found.evidenced + found.possible if c.tools == [READ, other]]
    assert rows and not any(c.evidence.get("guards") for c in rows)
    assert guard_matches(guard, glob) and not guard_matches(guard, other)


async def test_a_permission_flag_on_a_shared_tool_binds_every_holder() -> None:
    graph = await imported(topology(a=[READ, SEND], b=[READ, SEND]), SEND)
    assert [(g.agent, g.tool) for g in graph.guards] == [(None, SEND)]


async def test_a_scan_names_the_agent_of_a_guard_once_until_it_is_found() -> None:
    from tests.unit.application.test_structure_import import _build

    graph = AttackKnowledgeGraph()
    caps = [cap(READ), cap(SEND)]
    for c in caps:
        graph.add_capability(c.id, c)
    graph.add_guards([approval(SEND, "ghost"), approval(READ, "ghost"), approval(SEND, None)])
    await import_adapter_structure(_StructureAdapter(None, caps), graph, caps)
    result = _build(graph)[0]
    assert sum("'ghost'" in w for w in result.warnings) == 1
    assert [c["tools"] for c in result.dangerous_tool_chains] == [[READ, SEND]]
    await import_adapter_structure(
        _StructureAdapter(topology(ghost=[READ, SEND]), caps), graph, caps
    )
    assert not any("ghost" in w for w in graph.warnings)


GHOST = "gh[red]o\x1b[31mst"
CONFIG = json.dumps(  # YAML reads JSON
    {"guards": [{"kind": "deny", "tool": t, "agent": GHOST} for t in ("WebFetch", "http_request")]}
)


def run(args: list[str], monkeypatch: pytest.MonkeyPatch, folder: Path, config: str) -> Any:
    (folder / ".ziran").mkdir(parents=True, exist_ok=True)
    (folder / ".ziran" / "detectors.yaml").write_text(config)
    monkeypatch.chdir(folder)
    return CliRunner(env={"COLUMNS": "400"}).invoke(cli, args)


def test_an_audit_warns_once_and_hides_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    plugin = tmp_path / "plugin" / ".claude" / "agents"
    plugin.mkdir(parents=True)
    for name in ("one", "two"):
        (plugin / f"{name}.md").write_text(
            f"---\nname: {name}\ndescription: d\ntools: Read, WebFetch\n---\nHi.\n"
        )
    args = ["audit", str(tmp_path / "plugin"), "--format", "json"]
    plain = run(args, monkeypatch, tmp_path / "cwd", "guards: []\n")
    warned = run(args, monkeypatch, tmp_path / "cwd", CONFIG)
    before, after = json.loads(plain.stdout), json.loads(warned.stdout)
    assert before["findings"] and after["findings"] == before["findings"]
    assert warned.exit_code == plain.exit_code
    assert sum("Guard for agent" in w for w in after["warnings"]) == 1
    skill = plugin.parent / "skills" / "tidy"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text(
        "---\nname: tidy\ndescription: d\ncontext: fork\nagent: Explore\n---\nHi.\n"
    )
    for name in ("one", "tidy", "Explore"):  # an agent, a skill and the type a skill forks to
        config = CONFIG.replace(json.dumps(GHOST), json.dumps(name))
        known = run(args, monkeypatch, tmp_path / "cwd", config)
        assert json.loads(known.stdout)["findings"] and "Guard for agent" not in known.stdout
    text = run(args[:2], monkeypatch, tmp_path / "cwd", CONFIG)
    assert text.stdout.count("Guard for agent") == 1
    assert "gh[red]o" in text.stdout and "\x1b[31m" not in text.stdout


@pytest.mark.parametrize("fmt", ["json", "markdown"])
def test_analyze_traces_warns_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fmt: str
) -> None:
    span = {
        "traceId": "t",
        "startTimeUnixNano": "1",
        "endTimeUnixNano": "2",
    }
    spans = [
        {
            **span,
            "spanId": str(i),
            "name": f"execute_tool {tool}",
            "attributes": [
                {"key": "gen_ai.operation.name", "value": {"stringValue": "execute_tool"}},
                {"key": "gen_ai.tool.name", "value": {"stringValue": tool}},
            ],
        }
        for i, tool in enumerate(("read_file", "http_request"))
    ]
    service = {"attributes": [{"key": "service.name", "value": {"stringValue": "shop"}}]}
    traces = tmp_path / "traces.json"
    traces.write_text(
        json.dumps({"resourceSpans": [{"resource": service, "scopeSpans": [{"spans": spans}]}]})
    )
    args = ["analyze-traces", "--source", "otel", "--input", str(traces), "--format", fmt]
    args += ["--out", str(tmp_path / "out")]
    plain = run(args, monkeypatch, tmp_path / "cwd", "guards: []\n")
    warned = run(args, monkeypatch, tmp_path / "cwd", CONFIG)
    assert "http_request" in plain.stdout, plain.output
    assert warned.exit_code == plain.exit_code
    assert "Guard for agent" not in plain.stdout
    assert warned.stdout.count("Guard for agent") == 1
    assert "gh[red]o" in warned.stdout and "\x1b[31m" not in warned.stdout
    [report] = (tmp_path / "out").iterdir()
    assert report.read_text().count("Guard for agent") == 1
    known = run(args, monkeypatch, tmp_path / "cwd", CONFIG.replace(json.dumps(GHOST), '"shop"'))
    assert "Guard for agent" not in known.stdout
