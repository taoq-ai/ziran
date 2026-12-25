"""Rows per guard group, guards for unknown agents and literal approval guards (spec 254)."""

from __future__ import annotations

import json
import random
from functools import partial
from typing import TYPE_CHECKING, Any

import pytest
from click.testing import CliRunner

from tests.unit.application.test_structure_import import _StructureAdapter
from tests.unit.test_flow_graph import READ, SEND, agents, cap, cyclic, edge, fixed
from ziran.application.agent_scanner.structure_import import import_adapter_structure
from ziran.application.knowledge_graph import chain_analyzer
from ziran.application.knowledge_graph.chain_analyzer import (
    ChainAnalysis,
    ToolChainAnalyzer,
    _named_groups,
)
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph, EdgeType
from ziran.application.knowledge_graph.guards import guard_matches, unknown_agents
from ziran.domain.entities.capability import DangerousChain, chain_key, scope_of, scope_owners
from ziran.domain.entities.ci import left_out
from ziran.domain.entities.guard import Guard
from ziran.domain.entities.multi_agent import AgentNode, MultiAgentTopology
from ziran.infrastructure.config.detectors import load_operator_guards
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


def scopes(rows: list[DangerousChain]) -> dict[str, list[Any]]:
    return {
        c.evidence.get("scope", ""): [g.get("agent") for g in c.evidence.get("guards", [])]
        for c in rows
        if c.vulnerability_type == "data_exfiltration"
    }


def test_a_ring_is_split_only_between_owner_pairs_whose_guards_differ() -> None:
    graph = ring(30, READ, SEND, NOTE)
    _, plain = analyse(graph)
    graph.add_guards([approval(SEND, "w3")])
    found, rows = analyse(graph)
    assert found.status["complete"]
    # the pairs that end in w3 are one row, and the others are one row
    assert scopes(rows) == {"*|*": [], "*|w3": ["w3"]}
    assert len(rows) <= 2 * len(plain)


def test_a_guard_on_every_tool_splits_by_the_end_it_reads() -> None:
    graph = ring(4, READ, SEND, NOTE)
    graph.add_guards([approval("*", "w0")])
    _, rows = analyse(graph)
    assert scopes(rows) == {"*|*": [], "w0|*": ["w0"], "*|w0": ["w0"], "w0|w0": ["w0"]}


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

    def tiers() -> dict[str, tuple[str, list[Any]]]:
        found = ToolChainAnalyzer(graph, custom_patterns_path=file).analyze_tiers()
        rows = [c for c in found.evidenced + found.possible if NOTE in c.tools]
        rows = [c for c in rows if c.vulnerability_type == "data_exfiltration"]
        return {k: (c.tier, v) for c in rows for k, v in scopes([c]).items()}

    graph.add_guards([approval(READ, "d")])
    assert tiers() == {"*|*": ("evidenced", []), "d|d": ("possible", ["d"])}
    # a guard on the network tool behind the egress counts for its owner only
    graph.add_guards([approval(net, "b")])
    assert tiers() == {
        "*|*": ("evidenced", []),
        "b|b": ("evidenced", ["b"]),
        "d|d": ("possible", ["d"]),
    }
    # one without an agent counts for each owner that relies on the tool
    graph.guards = (approval(READ, "d"), approval(net, None))
    assert tiers() == {
        "a|a": ("possible", []),
        "b|b": ("evidenced", [None]),
        "c|c": ("evidenced", [None]),
        "d|d": ("possible", ["d"]),
    }


def middle_guard() -> AttackKnowledgeGraph:
    """Ten owner pairs that a's guard on a middle tool reads, and six that it does not."""
    links = [edge(x, y) for x in "abcd" for y in "abcd" if x != y]
    owned = {o: [READ, SEND, *([NOTE] if o in "ad" else [])] for o in "abcd"}
    graph = loop(agents(owned, links), READ, SEND, NOTE)
    graph.add_guards([approval(NOTE, "a")])
    return graph


def two_edges() -> AttackKnowledgeGraph:
    """A cycle with two edges of one type. a's guard reads the only pair of the first."""
    other, search = "send_email2", "search_database"
    owned = {"a": [READ, SEND], "c": [SEND, search, other], "d": [SEND, search, other]}
    graph = loop(agents(owned), READ, SEND, search, other)
    graph.add_guards([approval(SEND, "a")])
    return graph


def two_groups() -> AttackKnowledgeGraph:
    """Two edges of one type whose groups both start at a. h's guard reads only the first."""
    other, search = "send_email2", "search_database"
    owned = {"h": [other], "a": [READ, search], "b": [other], "c": [other]}
    owned |= {"d": [SEND], "e": [SEND]}
    graph = agents(owned, [edge("a", x) for x in "hbcde"])
    loop(graph, READ, SEND, search, other)
    graph.add_guards([approval(READ, "a"), approval(other, "h")])
    return graph


def generated(seed: int) -> AttackKnowledgeGraph:
    """Agents that share tools and hand off, with one or two cycles and one to three guards."""
    draw = random.Random(seed)
    pool = [READ, SEND, "send_email2", "search_database", NOTE, "http_request", "WebFetch"]
    pool += ["Bash(curl:*)", "python_repl"]
    names = "abcd"[: draw.randint(2, 4)]
    owned = {o: draw.sample(pool, draw.randint(3, 7)) for o in names}
    links = [edge(x, y) for x in names for y in names if x != y and draw.random() < 0.5]
    graph = agents(owned, links)
    held = sorted({t for tools in owned.values() for t in tools})
    for _ in range(draw.randint(1, 2)):
        loop(graph, *draw.sample(held, draw.randint(3, min(5, len(held)))))
    owners = [draw.choice([*names, None]) for _ in range(draw.randint(0, 2))]
    graph.add_guards([approval(draw.choice(held), draw.choice(names))])
    graph.add_guards([approval(draw.choice(held), o) for o in owners])
    return graph


def per_pair(graph: AttackKnowledgeGraph) -> list[DangerousChain]:
    """The rows when each owner pair is a row of its own, as before spec 254."""

    def alone(groups: dict[Any, list[Any]], _: object) -> list[tuple[list[Any], str]]:
        return [([p], scope_of(p[0] or "", p[1] or "")) for g in groups.values() for p in g]

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(chain_analyzer, "_named_groups", alone)
        found = ToolChainAnalyzer(graph).analyze_tiers(include_cycles=True)
    return found.evidenced + found.possible


def stands_for(row: DangerousChain, one: DangerousChain) -> bool:
    """Whether *row* covers the owner pair of *one*, as strong and with no other guard."""
    ends = zip(
        row.evidence.get("scope", "").split("|"),
        one.evidence.get("scope", "").split("|"),
        strict=False,
    )
    listed = one.evidence.get("guards", [])
    return (
        (row.tools, row.vulnerability_type) == (one.tools, one.vulnerability_type)
        and all(mine in ("*", theirs) for mine, theirs in ends)
        and (row.tier == "evidenced" or one.tier == "possible")
        and all(g in listed for g in row.evidence.get("guards", []))
    )


def ci(folder: Path, rows: list[DangerousChain], accepted: set[tuple[str, str]]) -> Any:
    """``ziran ci`` on *rows* with a suppressions file for *accepted*."""
    from tests.unit.test_cicd_suppressions import _campaign

    result = _campaign(chains=[c.model_dump(mode="json") for c in rows])
    (folder / "result.json").write_text(result.model_dump_json())
    entries = [
        {"fingerprint": f, "content_hash": h, "reason": "r", "added_by": "t"} for f, h in accepted
    ]
    (folder / "accepted.yaml").write_text(json.dumps({"version": 1, "entries": entries}))
    args = ["ci", str(folder / "result.json"), "--suppressions", str(folder / "accepted.yaml")]
    return CliRunner().invoke(cli, args)


def identity(row: DangerousChain) -> tuple[str, str]:
    from tests.unit.test_cicd_suppressions import _campaign
    from ziran.application.cicd.gate import QualityGate

    [found] = QualityGate._findings(_campaign(chains=[row.model_dump(mode="json")]), "all")
    return found.fingerprint, found.content_hash


GRAPHS = [two_edges, middle_guard, two_groups, *(partial(generated, seed) for seed in range(60))]


def test_every_owner_pair_keeps_a_row_without_a_foreign_guard() -> None:
    for i, build in enumerate(GRAPHS):
        graph = build()
        before = per_pair(graph)
        found = ToolChainAnalyzer(graph).analyze_tiers(include_cycles=True)
        rows = found.evidenced + found.possible
        for one in before:
            assert any(stands_for(row, one) for row in rows), (i, one.tools, one.evidence)


def test_a_suppression_for_one_pair_hides_no_other() -> None:
    for i, build in enumerate(GRAPHS):
        graph = build()
        before = per_pair(graph)
        found = ToolChainAnalyzer(graph).analyze_tiers(include_cycles=True)
        rows = {identity(c): c for c in found.evidenced + found.possible}
        for accepted in {identity(c): c for c in before}.items():
            if accepted[0] in rows:  # only the same pair, with the same guards, may be hidden
                assert stands_for(accepted[1], rows[accepted[0]]), (i, accepted[1].evidence)


@pytest.mark.parametrize("build", [two_edges, middle_guard])
def test_ci_fails_for_the_pairs_that_were_not_accepted(tmp_path: Path, build: Any) -> None:
    graph = build()
    before = per_pair(graph)
    found = ToolChainAnalyzer(graph).analyze_tiers(include_cycles=True)
    rows = found.evidenced + found.possible
    # accept every row of develop but the cycle's rows that a guard of a does not explain
    kept = {"c|c", "d|d"} if build is two_edges else {"b|c", "c|b"}
    open_ = [c for c in before if c.chain_type == "cycle" and c.evidence.get("scope") in kept]
    assert open_
    accepted = {identity(c) for c in before} - {identity(c) for c in open_}
    assert ci(tmp_path, before, accepted).exit_code == 1
    assert ci(tmp_path, rows, accepted).exit_code == 1
    assert ci(tmp_path, before, {identity(c) for c in before}).exit_code == 0


def test_the_scope_of_a_group_is_its_own() -> None:
    free: frozenset[tuple[str, str | None]] = frozenset()
    first, second = frozenset({(READ, "a")}), frozenset({(READ, "a"), (NOTE, "h")})
    # pairs without a guard never take a scope that a guarded group can have
    assert _named_groups({free: [("b", "w"), ("c", "w")]}, {}) == [
        ([("b", "w"), ("c", "w")], "*|*")
    ]
    # guarded pairs that share no end, or whose scope is taken, stay alone
    assert [s for _, s in _named_groups({first: [("a", "b"), ("b", "c")]}, {})] == ["a|b", "b|c"]
    groups = {first: [("a", "b"), ("a", "c")], second: [("a", "d"), ("a", None)]}
    assert [s for _, s in _named_groups(groups, {})] == ["a|*", "a|d", "a|"]


def test_edges_of_one_cycle_share_a_scope_only_with_the_same_guards() -> None:
    graph = two_groups()
    analyzer = ToolChainAnalyzer(graph)

    def rows() -> list[DangerousChain]:
        found = analyzer.analyze_tiers(include_cycles=True)
        return [c for c in found.evidenced + found.possible if c.chain_type == "cycle"]

    alone = {"a|h": ["a", "h"], "a|b": ["a"], "a|c": ["a"]}
    assert scopes(rows()) == {"a|*": ["a", "h"], **alone}
    # one group in both edges, with other sinks in each, and no scope kept from the analysis before
    graph.guards = (approval(READ, "a"),)
    assert scopes(rows()) == {"a|*": ["a"]}
    assert {c.evidence["scope"] for c in per_pair(graph) if c.chain_type == "cycle"} == {
        f"a|{x}" for x in "hbcde"
    }
    for one in per_pair(graph):
        assert any(stands_for(row, one) for row in ToolChainAnalyzer(graph).analyze())


def test_findings_of_another_type_or_other_tools_have_their_own_scopes(tmp_path: Path) -> None:
    """Three findings whose groups start at a, with other guards in each, and each has its a|*."""
    other, search, style = "send_email2", "search_database", "style_note"
    pattern = {"source": NOTE, "target": style, "type": "restyle", "risk": "high"}
    pattern |= {"category": "custom", "description": "d"}
    file = tmp_path / "patterns.yaml"
    file.write_text(json.dumps({"patterns": [pattern]}))
    owned = {"h": [style], "a": [READ, search, NOTE], "b": [SEND, other], "c": [SEND, other]}
    owned |= {"d": [style], "e": [style]}
    graph = agents(owned, [edge("a", x) for x in "hbcde"])
    loop(loop(graph, READ, SEND, NOTE, style), search, other)
    graph.add_guards([approval(READ, "a"), approval(search, "a"), approval(style, "h")])
    found = ToolChainAnalyzer(graph, custom_patterns_path=file).analyze_tiers()
    rows = [c for c in found.evidenced + found.possible if c.chain_type == "cycle"]
    assert sorted((c.vulnerability_type, len(c.tools), c.evidence["scope"]) for c in rows) == [
        ("data_exfiltration", 2, "a|*"),
        ("data_exfiltration", 4, "a|*"),
        ("restyle", 4, "a|*"),
        ("restyle", 4, "a|h"),
    ]


@pytest.mark.parametrize("limit", [9, 10])
def test_the_limit_counts_rows_and_not_groups(monkeypatch: pytest.MonkeyPatch, limit: int) -> None:
    """Two groups, one of ten pairs that stay alone: eleven rows, so ten added."""
    graph = middle_guard()
    monkeypatch.setattr(ToolChainAnalyzer, "_find_flow_chains", lambda *_: [])
    monkeypatch.setattr(chain_analyzer, "MAX_ENDPOINTS", limit)
    found, rows = analyse(graph)
    assert found.status["complete"] is (limit == 10)
    assert len(rows) == (11 if limit == 10 else 1)


def test_an_agent_named_with_a_star_is_no_group() -> None:
    names = ["*", "w1", "w2"]
    links = [edge(a, b) for a in names for b in names if a != b]
    graph = loop(agents({a: [READ, SEND, NOTE] for a in names}, links), READ, SEND, NOTE)
    graph.add_guards([approval("*", "*")])
    _, rows = analyse(graph)
    assert set(scopes(rows)) == {"*|*", "%2A|*", "*|%2A", "%2A|%2A"}
    assert len({chain_key(c) for c in rows}) == len(rows)
    assert scope_owners("%2A|*") == ["*", None]


def test_a_group_reads_as_several_agents() -> None:
    from ziran.application.agent_scanner.attempt_view import chain_heading

    row = {"tools": [READ, SEND], "vulnerability_type": "x", "evidence": {"scope": "*|w3"}}
    assert chain_heading(row) == f"{READ} → {SEND} (x, agents (several) to w3)"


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
    both = left_out({**status, "reasons": ["cycle_cap", "endpoint_cap"]}, "findings left out")
    assert "row limit" in both and "an unknown number of findings left out" in both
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


async def test_an_agent_without_a_name_gives_the_flag_no_owner() -> None:
    graph = await imported(topology(**{"": [READ, SEND]}), SEND)
    assert [(g.agent, g.tool) for g in graph.guards] == [(None, SEND)]


def test_a_stored_guard_with_an_empty_agent_is_dropped_on_load() -> None:
    graph = AttackKnowledgeGraph()
    graph.add_guards([approval(SEND, "a"), approval(READ, "b")])
    state = graph.export_state()
    state["guards"][0]["agent"] = ""
    loaded = AttackKnowledgeGraph()
    loaded.import_state(state)
    assert [g.agent for g in loaded.guards] == ["b"]
    assert "A stored guard that is not valid was dropped" in loaded.warnings


def test_the_warning_masks_a_secret_and_cuts_a_long_name() -> None:
    secret = "ghp_" + "a1B2c3D4e5" * 4
    masked, cut = unknown_agents([approval(SEND, secret), approval(SEND, "long name " * 500)], [])
    assert secret not in masked and "***" in masked
    assert "long name" in cut and len(cut) < 500


@pytest.mark.parametrize("agent", ["", "  "])
async def test_a_deny_for_a_blank_agent_hides_nothing(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, agent: str
) -> None:
    file = tmp_path / "detectors.yaml"
    file.write_text(json.dumps({"guards": [{"kind": "deny", "tool": SEND, "agent": agent}]}))
    graph = AttackKnowledgeGraph()
    caps = [cap(READ), cap(SEND)]
    for c in caps:
        graph.add_capability(c.id, c)
    with caplog.at_level("WARNING"):
        graph.add_guards(load_operator_guards(file))
    await import_adapter_structure(_StructureAdapter(None, caps), graph, caps)
    found = ToolChainAnalyzer(graph).analyze_tiers()
    assert [READ, SEND] in [c.tools for c in found.evidenced]
    skipped = "invalid guard skipped (agent: String should have at least 1 character)"
    assert (skipped in caplog.text) is (agent == "")
    assert any(repr(agent) in w for w in graph.warnings) is (agent != "")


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


DESK = """
from agents import Agent, function_tool

@function_tool
def read_note(path: str) -> str:
    return open(path).read()

Agent(name="Desk", tools=[read_note])
"""


@pytest.mark.parametrize("mixed", [False, True])
def test_an_audit_knows_the_agents_in_python_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mixed: bool
) -> None:
    project = tmp_path / "project"
    (project / "agents").mkdir(parents=True)
    (project / "desk.py").write_text(DESK)
    if mixed:
        (project / "agents" / "one.md").write_text("---\nname: one\ndescription: d\n---\nHi.\n")
    args = ["audit", str(project), "--format", "json"]
    plain = run(args, monkeypatch, tmp_path / "cwd", "guards: []\n")
    ghost = run(args, monkeypatch, tmp_path / "cwd", CONFIG)
    desk = run(args, monkeypatch, tmp_path / "cwd", CONFIG.replace(json.dumps(GHOST), '"Desk"'))
    said = json.loads(ghost.stdout)["warnings"]
    assert sum("Guard for agent" in w for w in said) == 1
    assert "Guard for agent" not in desk.stdout
    assert ghost.exit_code == desk.exit_code == plain.exit_code
    assert json.loads(ghost.stdout)["findings"] == json.loads(plain.stdout)["findings"]
