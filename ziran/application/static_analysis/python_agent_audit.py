"""Dangerous combinations of the tools of a Python agent (spec 229).

Each thing a tool does becomes a node with the keyword the chain patterns know, and the existing
chain analysis finds the combinations. The rows are those of a Claude Code agent: ``CC001`` and
``LT001`` with the severity of the chain, and a possible row for an agent that was not read in full.
"""

from __future__ import annotations

import itertools
from collections import Counter
from typing import TYPE_CHECKING

from ziran.application.knowledge_graph.chain_analyzer import CHAIN_RULE_ID, ToolChainAnalyzer
from ziran.application.knowledge_graph.chain_evidence import safe_id
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.application.knowledge_graph.trifecta import RULE_ID as LT001
from ziran.application.knowledge_graph.trifecta import VULNERABILITY_TYPE as TRIFECTA
from ziran.application.knowledge_graph.trifecta import tool_legs
from ziran.application.static_analysis.claude_code_audit import _finding
from ziran.application.static_analysis.python_agents import find_agents
from ziran.domain.entities.capability import AgentCapability, CapabilityType, DangerousChain
from ziran.domain.entities.tool_inventory import ToolInventory, ToolRecord
from ziran.domain.tool_aliases import canonical_tool_name
from ziran.domain.tool_words import tokens

if TYPE_CHECKING:
    import ast
    from pathlib import Path

    from ziran.application.static_analysis.analyzer import StaticFinding
    from ziran.application.static_analysis.python_agents import PythonAgent
    from ziran.application.static_analysis.python_tools import PythonTool

_MAX_ALIKE = 10  # tools of one agent that do the same: more of them make no new kind of chain
_MAX_NODES = 100  # of one agent; the chain analysis is quadratic in them
_MAX_COST = 60_000  # over all agents of a file, a few seconds
_SHOWN_GAPS = 3
_NO_ARGUMENTS = {"type": "object", "properties": {}, "additionalProperties": False}
TOO_LARGE = "too_large"
_REC_CHAIN = "Remove one tool of the chain, give it to another agent, or limit what it can reach."
_REC_GAP = "Read the named tools by hand, or keep them in the file of the agent."

_Nodes = dict[str, tuple["PythonTool", str, int]]  # id -> the tool, what it does, where


def python_agent_findings(
    tree: ast.Module, path: Path, agents: Counter[str] | None = None
) -> list[StaticFinding]:
    """The rows for the agents in *tree*; those of the possible tier are the unread agents.

    *agents* gets the number of agents that were read, and of those without a row.
    """
    rows: list[StaticFinding] = []
    cost = 0
    for agent in find_agents(tree, path.stem):
        before = len(rows)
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
        gaps = [*agent.gaps, *(f"{t.name}: {g}" for t in agent.tools for g in t.gaps)]
        if gaps:
            shown = "; ".join(map(safe_id, gaps[:_SHOWN_GAPS]))
            more = f"; and {len(gaps) - _SHOWN_GAPS} more" if len(gaps) > _SHOWN_GAPS else ""
            rows.append(unread(path, agent.line, name, f"{shown}{more}", large=agent.too_large))
        if agents is not None:
            agents.update(read=1, clean=len(rows) == before)
    return rows


def _does(tool: PythonTool, keyword: str, line: int) -> str:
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


def _nodes(agent: PythonAgent) -> _Nodes:
    nodes: _Nodes = {}
    alike: Counter[tuple[object, ...]] = Counter()
    effects = (
        (tool, keyword, line) for tool in agent.tools for keyword, line in tool.effects.items()
    )
    names = ((t, name, t.line) for t in agent.tools if (name := _words(t.name)) not in t.effects)
    # names last, so that a limit cuts them first
    for tool, keyword, line in itertools.chain(effects, names):
        kind = keyword, keyword in tool.effects, tool.closed, tool.selects
        alike[kind] += 1
        if not keyword or alike[kind] > _MAX_ALIKE:
            continue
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
        tools = tuple(dict.fromkeys(safe_id(nodes[n][0].name) for n in chain.tools))
        if len(tools) == 1 and not _sends_what_it_reads(chain, nodes):
            continue
        last, keyword, _ = nodes[chain.tools[-1]]
        if keyword == "database_query" and last.selects and "private_data" not in chain.evidence:
            continue
        for leg in ("private_data", "untrusted_content", "egress"):
            if leg in chain.evidence:
                named = (safe_id(nodes[n][0].name) for n in chain.evidence[leg])
                chain.evidence[leg] = list(dict.fromkeys(named))
        found.setdefault((chain.vulnerability_type, tools), chain)
    return [(chain, tools) for (_, tools), chain in found.items()]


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
