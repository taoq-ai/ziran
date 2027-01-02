"""Dangerous combinations of the tools of a Python agent (spec 229).

Each thing a tool does becomes a node with the keyword the chain patterns know, and the existing
chain analysis finds the combinations. The rows are those of a Claude Code agent: ``CC001`` and
``LT001`` with the severity of the chain, and a possible row for an agent that was not read in full.
"""

from __future__ import annotations

import itertools
import json
from collections import Counter, defaultdict
from dataclasses import replace
from typing import TYPE_CHECKING, Any

from ziran.application.knowledge_graph.chain_analyzer import (
    CHAIN_RULE_ID,
    DANGEROUS_PATTERNS,
    ToolChainAnalyzer,
)
from ziran.application.knowledge_graph.chain_evidence import safe_id
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.application.knowledge_graph.trifecta import RULE_ID as LT001
from ziran.application.knowledge_graph.trifecta import VULNERABILITY_TYPE as TRIFECTA
from ziran.application.knowledge_graph.trifecta import tool_legs
from ziran.application.static_analysis.claude_code_audit import _finding
from ziran.application.static_analysis.python_agents import find_agents
from ziran.domain.entities.answers import FACTS, place_name
from ziran.domain.entities.capability import AgentCapability, CapabilityType, DangerousChain
from ziran.domain.entities.tool_inventory import ToolInventory, ToolRecord
from ziran.domain.tool_aliases import canonical_tool_name
from ziran.domain.tool_words import tokens

if TYPE_CHECKING:
    import ast
    from collections.abc import Iterable, Iterator
    from pathlib import Path

    from ziran.application.static_analysis.analyzer import StaticFinding
    from ziran.application.static_analysis.python_agents import Kind, PythonAgent
    from ziran.application.static_analysis.python_imports import Folder
    from ziran.application.static_analysis.python_scopes import When
    from ziran.application.static_analysis.python_tools import PythonTool
    from ziran.domain.entities.answers import Answers

_MAX_ALIKE = 10  # tools of one agent that do the same: more of them make no new kind of chain
_MAX_PICKS = 50_000  # of one agent: tools that are looked at together, with their sides
_MAX_NODES = 100  # of one agent; the chain analysis is quadratic in them
_MAX_COST = 60_000  # over all agents of a file, a few seconds
_SHOWN_GAPS = 3
_NO_ARGUMENTS = {"type": "object", "properties": {}, "additionalProperties": False}
TOO_LARGE = "too_large"
_REC_CHAIN = "Remove one tool of the chain, give it to another agent, or limit what it can reach."
_REC_GAP = "Read the named tools by hand, or keep them in the file of the agent."
# The chains whose harm is that someone reads what was sent: an answer can remove only these.
_LEAKS = {p["type"] for p in DANGEROUS_PATTERNS.values() if p.get("policy") == "disclosure"} | {
    TRIFECTA,
    "session_hijacking",
    "mcp_file_to_email",
}

_Nodes = dict[str, tuple["PythonTool", str, int | str]]  # id -> the tool, what it does, where
_ALWAYS: frozenset[When] = frozenset({frozenset()})  # the way to a tool without an if around it
_Picked = tuple[tuple[str, ...], "When"]  # nodes, and the sides of an if that they need


def python_agent_findings(
    tree: ast.Module,
    path: Path,
    agents: list[PythonAgent] | None = None,
    names: set[str] | None = None,
    folder: Folder | None = None,
) -> list[StaticFinding]:
    """The rows for the agents in *tree*; those of the possible tier are the unread agents.

    *agents* gets the agents that were read, and *names* the name of each. Their tools can
    stand in other files of *folder*, which only ever add to what the file shows alone.
    """
    names = set() if names is None else names
    read = find_agents(tree, path.stem, folder, path)
    own = find_agents(tree, path.stem) if any(agent.followed for agent in read) else []
    called = {agent.call: agent.name for agent in own}
    for agent in read:  # one can reach the limit of the file before it has its name
        agent.name = called.get(agent.call, agent.name)
    rows = _read(read, path, names)
    if own:
        rows = _with_own(rows, read, _read(own, path, names), own)
    if agents is not None:
        agents += read
    return rows


def _with_own(
    rows: list[StaticFinding],
    read: list[PythonAgent],
    own_rows: list[StaticFinding],
    own: list[PythonAgent],
) -> list[StaticFinding]:
    """*rows*, with each one that the file gives alone. Its own limits alone fail the audit."""

    def what(row: StaticFinding) -> tuple[object, ...]:
        kind = row.vulnerability_type  # an agent has one trifecta row, whatever tools it names
        limit = row.evidence.get("reason_code")
        return kind, row.severity, limit, () if kind == TRIFECTA else row.tools

    found = {agent.call: agent for agent in read}
    alone = {agent.call: agent for agent in own}
    for agent in read:
        same = alone.get(agent.call)
        if agent.too_large and same:  # it ended before the tools that stand in the file
            names = {tool.name for tool in agent.tools}
            agent.tools += [tool for tool in same.tools if tool.name not in names]
        agent.too_large = bool(same and same.too_large)
    kept = []
    there: defaultdict[int, set[object]] = defaultdict(set)  # by the call of the agent
    for row in rows:
        assert row.python_agent
        there[row.python_agent.call].add(what(row))
        if row.tier == "possible" and not row.python_agent.too_large:
            row = replace(row, evidence={"completeness": "partial"})
        kept.append(row)
    for row in own_rows:
        assert row.python_agent
        call = row.python_agent.call
        if row.tier == "possible" and not row.python_agent.too_large:
            continue  # other files explain it, or the row of the followed agent says it
        if what(row) in there[call]:
            continue
        if call not in found:  # with other files it had the same tools as another one
            found[call] = row.python_agent
            read.append(row.python_agent)
        kept.append(replace(row, python_agent=found[call]))
        found[call].clean = False
    return kept


def _read(agents: list[PythonAgent], path: Path, names: set[str]) -> list[StaticFinding]:
    rows: list[StaticFinding] = []
    cost = 0
    for agent in agents:
        before = len(rows)
        names.add(agent.name)
        nodes = _nodes(agent) if cost < _MAX_COST else {}
        cost += 50 + len(nodes) ** 2 if len(nodes) > 1 else 0
        if cost > _MAX_COST:
            agent.gaps.append("the file has more agents than one analysis takes")
            agent.too_large = True
        name = safe_id(agent.name)
        for chain, tools in _chains(agent, nodes):
            does = [_does(*nodes[n]) for n in chain.tools]
            what = f"{chain.vulnerability_type} via {' -> '.join(does)}"
            if chain.vulnerability_type == TRIFECTA:
                private, untrusted, egress = (
                    ", ".join(chain.evidence[leg])
                    for leg in ("private_data", "untrusted_content", "egress")
                )
                what = (
                    f"{TRIFECTA}: private data from {private}; untrusted content from {untrusted}; "
                    f"egress via {egress}. See {', '.join(does)}"
                )
            rows.append(
                _finding(
                    str(path), agent.line, name,
                    LT001 if chain.vulnerability_type == TRIFECTA else CHAIN_RULE_ID,
                    chain.risk_level, f"Agent '{name}': {what}", _REC_CHAIN, tools, (),
                    chain, None, None,
                )
            )  # fmt: skip
            rows[-1] = replace(rows[-1], places=_places(chain, tools, agent, nodes))
        cost += agent.picks // 10
        gaps = [
            *map(safe_id, dict.fromkeys(agent.gaps)),
            *(_gap(t, g) for t in agent.tools for g in t.gaps),
        ]
        if gaps:
            shown = "; ".join(gaps[:_SHOWN_GAPS])
            more = f"; and {len(gaps) - _SHOWN_GAPS} more" if len(gaps) > _SHOWN_GAPS else ""
            rows.append(unread(path, agent.line, name, f"{shown}{more}", large=agent.too_large))
        rows[before:] = [replace(row, python_agent=agent) for row in rows[before:]]
        agent.file, agent.clean = str(path), len(rows) == before
    return rows


def _places(
    chain: DangerousChain, tools: tuple[str, ...], agent: PythonAgent, nodes: _Nodes
) -> tuple[tuple[str, str], ...]:
    """What a chain from a read to a send waits on: is its source private, is its send read.

    A chain ends in a send when its policy is disclosure or its last tool is a way out, as
    ``mcp_file_to_email`` and ``session_hijacking``, which have no policy. It stands for the tools
    that the limit of those alike left out as well, so it waits on them too.
    """
    first, last = (_kind(*nodes[n][:2]) for n in (chain.tools[0], chain.tools[-1]))
    if chain.vulnerability_type == TRIFECTA:
        sources, sends = list(chain.evidence["private_data"]), list(chain.evidence["egress"])
        for (keyword, _, closed, _), names in agent.alike.items():
            legs = tool_legs(keyword)
            sources += names if "private_data" in legs else []
            sends += names if "egress" in legs and not closed else []
    elif chain.evidence.get("policy") == "disclosure" or "egress" in tool_legs(last[0]):
        sources = [*tools[:1], *agent.alike.get(first, ())]
        sends = [*tools[-1:], *agent.alike.get(last, ())]
    else:
        return ()
    places = [(t, "private") for t in sources] + [(t, "outsider_reads") for t in sends]
    return tuple(dict.fromkeys((place_name(f"tool {t}"), fact) for t, fact in places))


def decide(
    rows: Iterable[StaticFinding], answers: Answers
) -> tuple[list[StaticFinding], list[dict[str, Any]]]:
    """*rows* as the answers leave them, and those the answers remove (spec 271, FR-006 to FR-009).

    When it is not clear that the answers rule a row out, the row stays.
    """
    kept, removed = [], []
    for row in rows:
        said = _said(row, answers)
        legs = [[a for a in said if a["fact"] == fact] for fact in FACTS]
        why = [a for leg in legs if all(a["answer"] in (False, "own") for a in leg) for a in leg]
        if why and row.vulnerability_type in _LEAKS:
            removed.append(
                {
                    "rule": row.check_id,
                    "severity": row.severity,
                    "file": row.file_path,
                    "line": row.line_number,
                    "message": row.message,
                    "agent": row.agent,
                    "tools": list(row.tools),
                    "tier": row.tier,
                    "vulnerability_type": row.vulnerability_type,
                    "evidence": {**row.evidence, "answers": why},
                }
            )
            continue
        # a low row is in test code, which the answers about the team do not make worse
        if row.severity != "low" and (pair := _leak(row, legs)):
            evidence = {**row.evidence, "answers": pair}
            row = replace(row, severity="critical", tier="evidenced", evidence=evidence)
        kept.append(row)
    return kept, removed


def _said(row: StaticFinding, answers: Answers) -> list[dict[str, Any]]:
    """The answer about each place of *row*, None where there is none."""

    def said(place: str, fact: str) -> dict[str, Any]:
        answer = getattr(answers.places.get(place), fact, None)
        return {"place": place, "fact": fact, "answer": answer}

    found = [said(place, fact) for place, fact in row.places]
    if row.vulnerability_type == TRIFECTA and row.python_agent:
        # an agent has one trifecta row, so a tool that only an answer makes a leg counts in it
        more = (said(_place(tool), fact) for tool in row.python_agent.tools for fact in FACTS)
        found += [a for a in more if a["answer"] is True and a not in found]
    return found


def _leak(row: StaticFinding, legs: list[list[dict[str, Any]]]) -> list[dict[str, Any]]:
    """A private place and a place an outsider reads that the agent has in one run, if any."""
    yes = [{a["place"]: a for a in leg if a["answer"] is True} for leg in legs]
    if not all(yes) or row.python_agent is None:
        return []
    nodes: _Nodes = {str(i): (tool, "", 0) for i, tool in enumerate(row.python_agent.tools)}
    at = {node: _place(tool) for node, (tool, _, _) in nodes.items()}
    agent = replace(row.python_agent, picks=0)  # a limit here says nothing about the agent
    picked, _ = _at_once(agent, nodes, [[n for n in nodes if at[n] in leg] for leg in yes])
    return [leg[at[node]] for leg, node in zip(yes, picked, strict=False)]


def _place(tool: PythonTool) -> str:
    return place_name(f"tool {safe_id(tool.name)}")


def owner_questions(
    rows: Iterable[StaticFinding], agents: Iterable[PythonAgent], answers: Answers | None
) -> dict[str, list[dict[str, Any]]]:
    """The open questions, those that decide most findings first, and the unused answers.

    A fact is asked once, however many findings wait on it (ADR 0011, spec 271 FR-004, FR-005).
    """
    given = answers.places if answers else {}
    counts = Counter(place for row in rows for place in row.places)  # each once in a row
    asked = [
        (place, fact, n)
        for (place, fact), n in counts.most_common()
        if getattr(given.get(place), fact, None) is None
    ]
    facts: defaultdict[str, list[str]] = defaultdict(list)
    for place, fact, _ in asked:
        facts[place].append(fact)
    # one line for all facts of a place, with those already given, since a place named twice is
    # refused; a character YAML cannot hold raw, such as C1 or DEL, is escaped
    copy = {}
    for place, open_facts in facts.items():
        known_facts = given[place].model_dump(exclude_none=True) if place in given else {}
        values = {f: known_facts.get(f, True) for f in FACTS if f in known_facts or f in open_facts}
        name = "".join(
            c if c.isprintable() else f"\\U{ord(c):08x}"
            for c in json.dumps(place, ensure_ascii=False)
        )
        copy[place] = (
            f"{name}: {{{', '.join(f'{f}: {str(v).lower()}' for f, v in values.items())}}}"
        )
    questions = [
        {"place": p, "fact": f, "answers": list(FACTS[f]), "findings": n, "copy": copy[p]}
        for p, f, n in asked
    ]
    known = {_place(tool) for agent in agents for tool in agent.tools}
    unused = [
        {"place": place, "fact": fact}
        for place, facts in given.items()
        if place not in known
        for fact in sorted(facts.model_fields_set)
    ]
    return {k: v for k, v in (("questions", questions), ("unused_answers", unused)) if v}


def _gap(tool: PythonTool, gap: str) -> str:
    if isinstance(tool.line, int):
        return safe_id(f"{tool.name}: {gap}")
    return f"{safe_id(tool.name)} (line {tool.line}): {safe_id(gap)}"  # with its file


def _does(tool: PythonTool, keyword: str, line: int | str) -> str:
    what = "" if keyword not in tool.effects else f"{keyword}, "  # else only its name says so
    return f"{safe_id(tool.name)} ({what}line {line})"


def unread(
    path: Path, line: int | None, agent: str, why: str, *, large: bool = False
) -> StaticFinding:
    """The possible row for an agent that must not read as clean.

    With *large* a limit was hit: as with the limits of the chain analysis, the audit then fails.
    """
    chain = DangerousChain(
        tools=[f"unknown:{agent}"],
        graph_path=[f"unknown:{agent}"],
        vulnerability_type="incomplete_inventory",
        risk_level="medium",
        exploit_description="",
        tier="possible",
        evidence={"completeness": "partial"} | ({"reason_code": TOO_LARGE} if large else {}),
    )
    message = f"Agent '{agent}' was not read in full, so a combination can be missing: {why}"
    return _finding(
        str(path), line or 1, agent, CHAIN_RULE_ID, "medium", message, _REC_GAP,
        tuple(chain.tools), (), chain, None, None,
    )  # fmt: skip


def _words(name: str) -> str:
    """The keyword a tool has by its name alone, as in a scan; ``FileReadTool`` in words."""
    known = canonical_tool_name(name)
    return known if known != name or "_" in name else "_".join(tokens(name))


def _kind(tool: PythonTool, keyword: str) -> Kind:
    return keyword, keyword in tool.effects, tool.closed, tool.selects


def _nodes(agent: PythonAgent) -> _Nodes:
    nodes: _Nodes = {}
    alike: Counter[tuple[object, ...]] = Counter()
    effects = (
        (tool, keyword, line) for tool in agent.tools for keyword, line in tool.effects.items()
    )
    names = ((t, name, t.line) for t in agent.tools if (name := _words(t.name)) not in t.effects)
    # names last, so that a limit cuts them first
    for tool, keyword, line in itertools.chain(effects, names):
        kind = _kind(tool, keyword)
        # one more on another side of an if is new
        there = *kind, frozenset(agent.when.get(id(tool), _ALWAYS))
        if not keyword:
            continue
        if alike[kind] >= _MAX_ALIKE and alike[there]:
            agent.alike.setdefault(kind, []).append(safe_id(tool.name))
            continue
        alike.update((kind, there))
        if len(nodes) >= _MAX_NODES:
            agent.gaps.append("it has more tools than one analysis takes")
            agent.too_large = True
            break
        nodes[f"{safe_id(tool.name)} [{len(nodes)}: {safe_id(keyword)}]"] = tool, keyword, line
    return nodes


def _chains(agent: PythonAgent, nodes: _Nodes) -> list[tuple[DangerousChain, tuple[str, ...]]]:
    if len(nodes) < 2:
        return []
    graph = AttackKnowledgeGraph()
    records = {}
    for node, (tool, keyword, _) in nodes.items():
        graph.add_capability(
            node,
            AgentCapability(id=node, name=node, matching_id=keyword, type=CapabilityType.TOOL),
        )
        records[node] = ToolRecord(source="declared", authority="host")
        if tool.closed:  # the model cannot hand it anything to send
            records[node] = ToolRecord(
                source="declared",
                authority="host",
                input_schema=_NO_ARGUMENTS,
                input_state="closed_empty",
            )
            graph.trifecta_roles[node] = tool_legs(keyword) - {"egress"}
    graph.add_co_resident_tools(nodes)
    graph.tool_inventories = (
        ToolInventory.from_records(agent.name, records, "complete", "Read from the source"),
    )
    analysis = ToolChainAnalyzer(graph).analyze_tiers(include_cycles=False)
    if not analysis.status["complete"]:
        agent.gaps.append("its tools make more combinations than one analysis takes")
        agent.too_large = True
    found: dict[tuple[str, tuple[str, ...]], DangerousChain] = {}
    for chain in analysis.evidenced + analysis.possible:
        legs = [[n] for n in chain.tools]
        if chain.vulnerability_type == TRIFECTA:
            legs = [chain.evidence[leg] for leg in ("private_data", "untrusted_content", "egress")]
        picked, why = _at_once(agent, nodes, legs)
        if picked and chain.vulnerability_type == TRIFECTA:
            chain.tools = [n for n in nodes if n in picked]
        tools = tuple(dict.fromkeys(safe_id(nodes[n][0].name) for n in chain.tools))
        # two lambdas on one line have one name; of two other tools with one name only one is there
        both = [nodes[n][0] for n in chain.tools]
        each = {(t.name, " at line " in t.name and id(t)) for t in both}
        if len(each) == 1 and not _sends_what_it_reads(chain, nodes):
            continue
        last, keyword, _ = nodes[chain.tools[-1]]
        if keyword == "database_query" and last.selects and "private_data" not in chain.evidence:
            continue
        if not picked:
            agent.gaps += why
            continue
        for leg in ("private_data", "untrusted_content", "egress"):
            if leg in chain.evidence:
                named = (safe_id(nodes[n][0].name) for n in chain.evidence[leg])
                chain.evidence[leg] = list(dict.fromkeys(named))
        found.setdefault((chain.vulnerability_type, tools), chain)
    return [(chain, tools) for (_, tools), chain in found.items()]


def _at_once(
    agent: PythonAgent, nodes: _Nodes, legs: list[list[str]]
) -> tuple[tuple[str, ...], list[str]]:
    """One node of each of *legs* that the agent has in one run, or else what keeps them apart."""
    apart: set[str] = set()

    def and_one_of(leg: list[str], found: Iterator[_Picked]) -> Iterator[_Picked]:
        for tools, sides in found:
            for node, when in (
                (n, w) for n in leg for w in agent.when.get(id(nodes[n][0]), _ALWAYS)
            ):
                agent.picks += 1 + (len(sides) + len(when)) // 8  # sides take time too
                if agent.picks > _MAX_PICKS:
                    return
                taken = Counter(choice for choice, _ in sides | when)
                either = [agent.choices[c] for c in taken if taken[c] > 1 or c in agent.unsure]
                apart.update(either)
                if not either:
                    yield (*tools, node), sides | when

    found: Iterator[_Picked] = iter([((), frozenset())])
    for leg in legs:
        found = and_one_of(leg, found)
    if picked := next(found, None):
        return picked[0], []
    if agent.picks > _MAX_PICKS:
        agent.too_large = True
        return (), ["its tools make more combinations than one analysis takes"]
    return (), [f"{what} has more than one value" for what in sorted(apart)]


def _sends_what_it_reads(chain: DangerousChain, nodes: _Nodes) -> bool:
    """Whether one tool alone takes a path or a name from the model, reads it and sends.

    What else a single tool does with two things is up to its code, not to the model.
    """
    first, last = (nodes[n] for n in (chain.tools[0], chain.tools[-1]))
    return (
        chain.vulnerability_type != TRIFECTA
        and first[1] in ("read_file", "read_env")
        and last[1] in ("http_request", "send_email")
        and all(tool.effects.get(keyword) for tool, keyword, _ in (first, last))
    )
