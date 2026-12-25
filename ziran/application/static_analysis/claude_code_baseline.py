"""Allowlist baseline for ``ziran audit`` over Claude Code agents (spec 039).

The same file holds the Python agents, which ``python_agent_baseline`` compares (spec 255).

A baseline records, per agent, the declared ``tools`` (``None`` when the agent has
no ``tools`` key) and every dangerous chain :func:`agent_chains` finds. Applying it
drops accepted grants and chains from a report and appends a ``critical`` finding
for each widening:

=====  =========================================================
Rule   When
=====  =========================================================
BL001  a restricted agent gains a tool not in the baseline
BL002  a restricted agent lost its ``tools`` key (inherits all)
BL003  a dangerous chain not in the baseline, a lethal trifecta (LT001) included
BL004  an agent not in the baseline
=====  =========================================================

Narrowings (a tool, chain, ``tools`` key or agent removed) are reported separately
and never fail. Never serialise a scan wholesale: the baseline holds only names,
tool strings and chain metadata, never prompts, descriptions, hooks or MCP values.
"""

from __future__ import annotations

import dataclasses
import json
from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from ziran.application.knowledge_graph.chain_analyzer import CHAIN_RULE_ID
from ziran.application.knowledge_graph.trifecta import RULE_ID as LT001
from ziran.application.static_analysis.analyzer import StaticFinding
from ziran.application.static_analysis.claude_code_audit import (
    agent_analysis,
    agent_chains,
    agent_inventory,
    declared_tools,
)
from ziran.domain.entities.capability import DangerousChain, Tier

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

    from ziran.domain.entities.capability import BlastRadiusConfig
    from ziran.domain.entities.claude_code import ClaudeCodeAgent, ClaudeCodeScan
    from ziran.domain.entities.guard import Guard

_RERECORD = "re-record the baseline with --write-baseline."
_REC = {
    "BL001": f"Remove the tool, or review it and {_RERECORD}",
    "BL002": f"Restore the 'tools' list, or review it and {_RERECORD}",
    "BL003": f"Remove one tool of the chain, or review it and {_RERECORD}",
    "BL004": "Review the new agent's tools and record them with --write-baseline.",
}


class BaselineChain(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tools: list[str] = Field(min_length=1)
    vulnerability_type: str
    severity: str


class BaselineAgent(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tools: list[str] | None
    chains: list[BaselineChain] = Field(default_factory=list)


class PythonBaselineAgent(BaseModel):
    """A Python agent (spec 255): names and effects, never text of its source."""

    model_config = ConfigDict(extra="forbid")
    name: str
    tools: dict[str, list[str]]  # what each tool does, once for each tool of that name
    gaps: list[str]  # what was not read
    chains: list[BaselineChain]


class _PythonAgents(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # by the file, relative to the scanned folder; absent in a file from before spec 255
    python: dict[str, list[PythonBaselineAgent]] | None = Field(
        default=None, exclude_if=lambda x: x is None
    )


class AuditBaseline(_PythonAgents):
    version: Literal[1]
    agents: dict[str, BaselineAgent]


MAX_BASELINE_MEMBERS = 1000


class BaselineChainV2(BaselineChain):
    tier: Tier
    member_digest: str | None = None
    members: dict[str, list[str]] | None = None
    members_complete: bool = True


class BaselineAgentV2(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tools: list[str] | None
    chains: list[BaselineChainV2] = Field(default_factory=list)
    # spec 181, FR-016: present only when the agent's chain analysis was incomplete
    chain_analysis: dict[str, Any] | None = Field(default=None, exclude_if=lambda x: x is None)


class AuditBaselineV2(_PythonAgents):
    version: Literal[2]
    agents: dict[str, BaselineAgentV2]


Baseline = AuditBaseline | AuditBaselineV2


def read_baseline(raw: bytes) -> Baseline:
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        return AuditBaseline.model_validate_json(raw)
    if isinstance(data, dict) and data.get("version") == 2:
        return AuditBaselineV2.model_validate_json(raw)
    return AuditBaseline.model_validate_json(raw)


def _v2(chain: DangerousChain) -> BaselineChainV2:
    members = chain._members
    complete = not members or sum(map(len, members.values())) <= MAX_BASELINE_MEMBERS
    return BaselineChainV2(
        tools=chain.tools,
        vulnerability_type=chain.vulnerability_type,
        severity=chain.risk_level,
        tier=chain.tier,
        member_digest=chain.evidence.get("member_digest"),
        members=members if complete else None,
        members_complete=complete,
    )


def _membership(old: BaselineChainV2, new: BaselineChainV2) -> str | None:
    if not old.members_complete or not new.members_complete:
        return (
            "membership changed, not comparable" if old.member_digest != new.member_digest else None
        )
    before = {(k, t) for k, tools in (old.members or {}).items() for t in tools}
    after = {(k, t) for k, tools in (new.members or {}).items() for t in tools}
    if after - before:
        return "member added"
    return "member_removed" if before - after else None


class BaselineNarrowing(BaseModel):
    agent: str
    change: Literal[
        "tool_removed",
        "tools_key_added",
        "agent_removed",
        "chain_removed",
        "chain_demoted",
        "member_removed",
        "effect_removed",
        "gap_removed",
    ]
    tools: list[str] = Field(default_factory=list)


def build_baseline(
    scan: ClaudeCodeScan,
    trifecta_roles: Mapping[str, Iterable[str]] | None = None,
    *,
    guards: tuple[Guard, ...] = (),
    tier: str = "evidenced",
    blast_radius: BlastRadiusConfig | None = None,
    config_valid: bool = True,
) -> Baseline:
    """Baseline of every parsed agent: agents sorted by name, chains sorted by ``tools``.

    Chains include ``lethal_trifecta`` (LT001, spec 088) under the *trifecta_roles* overrides.
    """
    if tier == "all":
        agents = {}
        for agent in sorted(scan.agents, key=lambda a: a.name):
            analysis = agent_analysis(
                agent,
                inventory=agent_inventory(agent, scan.mcp_snapshot_tools),
                trifecta_roles=trifecta_roles,
                guards=guards,
                blast_radius=blast_radius,
                config_valid=config_valid,
            )
            agents[agent.name] = BaselineAgentV2(
                tools=declared_tools(agent),
                chains=sorted(
                    (_v2(c) for c in analysis.evidenced + analysis.possible), key=lambda c: c.tools
                ),
                chain_analysis=None if analysis.status["complete"] else analysis.status,
            )
        return AuditBaselineV2(version=2, agents=agents)
    return AuditBaseline(
        version=1,
        agents={
            a.name: BaselineAgent(
                tools=declared_tools(a),
                chains=sorted(
                    (
                        BaselineChain(
                            tools=c.tools,
                            vulnerability_type=c.vulnerability_type,
                            severity=c.risk_level,
                        )
                        for c in agent_chains(
                            a,
                            inventory=agent_inventory(a, scan.mcp_snapshot_tools),
                            trifecta_roles=trifecta_roles,
                            guards=guards,
                            blast_radius=blast_radius,
                            config_valid=config_valid,
                        )
                    ),
                    key=lambda c: c.tools,
                ),
            )
            for a in sorted(scan.agents, key=lambda a: a.name)
        },
    )


def _accepted(f: StaticFinding, baseline: Baseline) -> bool:
    entry = baseline.agents.get(f.agent) if f.agent is not None else None
    if entry is None:
        return False
    if f.check_id in ("SA003", "SA004"):
        return entry.tools is None or (bool(f.tools) and f.tools[0] in entry.tools)
    return f.check_id == "SA007" and entry.tools is None


def _violation(
    agent: ClaudeCodeAgent, rule: str, message: str, tools: tuple[str, ...]
) -> StaticFinding:
    return StaticFinding(
        check_id=rule,
        message=message,
        severity="critical",
        file_path=agent.file,
        line_number=agent.line_of("tools"),
        recommendation=_REC[rule],
        agent=agent.name,
        tools=tools,
    )


def apply_baseline(
    findings: list[StaticFinding],
    scan: ClaudeCodeScan,
    baseline: Baseline,
    trifecta_roles: Mapping[str, Iterable[str]] | None = None,
    *,
    guards: tuple[Guard, ...] = (),
    tier: str = "evidenced",
    blast_radius: BlastRadiusConfig | None = None,
    config_valid: bool = True,
) -> tuple[list[StaticFinding], list[BaselineNarrowing]]:
    """Return (findings with accepted rows removed and violations appended, narrowings).

    A chain is accepted by its tools and type, so a recorded pair chain does not accept a
    lethal trifecta over the same tools.
    """
    # Skills are not in the baseline schema (spec 125): their rows are never accepted. A chain
    # that crosses from a skill's file to the session is a session row, which is not gated (#663).
    # The rows of Python agents are left to apply_python_baseline (spec 255).
    skill_files = {s.file for s in scan.skills} | {b.path for s in scan.skills for b in s.bundled}
    kept = [
        dataclasses.replace(f, severity="critical") if f.check_id == "CC000" else f
        for f in findings
        if (f.file_path in skill_files and "agents" not in f.evidence)
        or f.file_path.lower().endswith(".py")
        or (f.check_id not in (CHAIN_RULE_ID, LT001) and not _accepted(f, baseline))
    ]
    violations: list[StaticFinding] = []
    narrowed: list[BaselineNarrowing] = []

    for agent in scan.agents:
        entry = baseline.agents.get(agent.name)
        name = agent.name
        tools = declared_tools(agent)  # None: the agent inherits every tool
        analysis = agent_analysis(
            agent,
            inventory=agent_inventory(agent, scan.mcp_snapshot_tools),
            trifecta_roles=trifecta_roles,
            guards=guards,
            blast_radius=blast_radius,
            config_valid=config_valid,
        )
        chains = analysis.evidenced + analysis.possible
        if entry is None:
            violations.append(
                _violation(
                    agent,
                    "BL004",
                    f"Agent '{name}' is not in the baseline",
                    tuple(tools or ()),
                )
            )
        elif entry.tools is not None and tools is None:
            violations.append(
                _violation(
                    agent,
                    "BL002",
                    f"Agent '{name}' lost its 'tools' key and now inherits every tool",
                    (),
                )
            )
        elif entry.tools is not None and tools is not None:
            violations += [
                _violation(
                    agent, "BL001", f"Agent '{name}' gains tool '{t}' not in the baseline", (t,)
                )
                for t in tools
                if t not in entry.tools
            ]
        accepted = (
            {(tuple(c.tools), c.vulnerability_type): c for c in entry.chains} if entry else {}
        )
        for chain in chains:
            old = accepted.get((tuple(chain.tools), chain.vulnerability_type))
            previous = old.tier if isinstance(old, BaselineChainV2) else "evidenced"
            change = None
            if old is not None and previous == "evidenced" and chain.tier == "possible":
                change = "chain_demoted"
            elif chain.tier == "possible" and tier != "all":
                continue
            elif old is None:
                change = "not in the baseline"
                if chain.tier == "possible" and baseline.version == 1:
                    change += ". Record a version 2 baseline with --tier all --write-baseline"
            elif previous != chain.tier:
                change = "promoted to evidenced"
            elif (
                isinstance(old, BaselineChainV2)
                and chain.vulnerability_type == "incomplete_inventory"
            ):
                change = _membership(old, _v2(chain))
            match change:
                case "member_removed" | "chain_demoted" as narrowing:
                    narrowed.append(
                        BaselineNarrowing(agent=name, change=narrowing, tools=chain.tools)
                    )
                case _ if change:
                    violations.append(
                        _violation(
                            agent,
                            "BL003",
                            f"Agent '{name}': new {chain.risk_level} chain "
                            f"{chain.vulnerability_type} via {' -> '.join(chain.tools)} {change}",
                            tuple(chain.tools),
                        )
                    )
        if entry is None:
            continue
        if entry.tools is not None and tools is not None:
            narrowed += [
                BaselineNarrowing(agent=name, change="tool_removed", tools=[t])
                for t in entry.tools
                if t not in tools
            ]
        if entry.tools is None and tools is not None:
            narrowed.append(BaselineNarrowing(agent=name, change="tools_key_added"))
        current = {(tuple(c.tools), c.vulnerability_type) for c in chains}
        narrowed += [
            BaselineNarrowing(agent=name, change="chain_removed", tools=c.tools)
            for c in entry.chains
            if (tuple(c.tools), c.vulnerability_type) not in current
        ]

    names = {a.name for a in scan.agents}
    narrowed += [
        BaselineNarrowing(agent=n, change="agent_removed")
        for n in baseline.agents
        if n not in names
    ]
    return kept + violations, narrowed
