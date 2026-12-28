"""Static audit of Claude Code subagent definitions (spec 038).

Turns a :class:`~ziran.domain.entities.claude_code.ClaudeCodeScan` into the same
:class:`AnalysisReport` that ``ziran audit`` produces for Python code. Rules
(``T`` is the agent's ``tools`` line, 1 when the key is absent):

=====  ========  =========================================================  ======
Rule   Severity  When                                                       Line
=====  ========  =========================================================  ======
CC000  high      the file could not be parsed (one per scan issue)          issue
CC002  low       a skill bundles a script ZIRAN does not analyse (125)      none
SA001  critical  a secret pattern matches the prompt, description or tools  match
SA003  high      a declared tool is dangerous                               T
SA004  medium    a declared tool is a wildcard grant                        T
SA007  high      no ``tools`` key, or ``*`` alone: every tool is inherited  T
CC001  chain     a dangerous tool chain over the agent's declared tools     T
LT001  critical  the agent's tools cover the lethal trifecta (spec 088)     T
=====  ========  =========================================================  ======

An Agent Skill (spec 125) runs the same rules over its ``allowed-tools`` pre-approvals: no key
grants nothing, so it gets no SA007 and no chain. Its bundled Python files run through the
:class:`StaticAnalyzer`; every skill row carries ATLAS AML.T0110 in ``atlas``.

Never serialise a scan or agent wholesale (``model_dump``): the system prompt and
MCP config may hold secrets. Findings carry only explicit fields.
"""

from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import quote

from ziran.application.agent_scanner.exploit_prior import static_prior
from ziran.application.agent_scanner.marker_replay import evaluate_chains
from ziran.application.agent_scanner.structure_import import import_structure
from ziran.application.knowledge_graph.chain_analyzer import (
    CHAIN_RULE_ID,
    ChainAnalysis,
    ToolChainAnalyzer,
    merge_status,
)
from ziran.application.knowledge_graph.chain_evidence import promote_by, reduce_facts
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.application.knowledge_graph.guards import owned_guards, unknown_agents
from ziran.application.knowledge_graph.trifecta import RULE_ID as LT001
from ziran.application.knowledge_graph.trifecta import VULNERABILITY_TYPE as TRIFECTA
from ziran.application.static_analysis.analyzer import (
    AnalysisReport,
    StaticAnalyzer,
    StaticFinding,
    _run_check,
)
from ziran.application.static_analysis.config import StaticAnalysisConfig
from ziran.domain.entities.attack import AtlasTechnique
from ziran.domain.entities.capability import BlastRadiusConfig, chain_key
from ziran.domain.entities.chain_fact import ChainFact
from ziran.domain.entities.claude_code import (
    CLAUDE_CODE_BUILTIN_TOOLS,
    SESSION_AGENT,
    ClaudeCodeAgent,
    ClaudeCodeRoute,
    ClaudeCodeScan,
    ClaudeCodeSkill,
    claude_code_tool_capability,
)
from ziran.domain.entities.guard import Guard, GuardScope
from ziran.domain.entities.multi_agent import (
    AgentEdge,
    AgentNode,
    DelegationPattern,
    MultiAgentTopology,
)
from ziran.domain.entities.tool_inventory import ToolInventory, ToolRecord, ToolSource

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

    from ziran.application.agent_scanner.exploit_prior import PriorArtifact
    from ziran.application.calibration.artifact import Annotation
    from ziran.domain.entities.capability import DangerousChain, ReplayOutcome

_REC_CC000 = "Fix the agent file so Claude Code and ZIRAN can parse it."
_REC_SA003 = "Remove the tool or scope it with a permission rule, e.g. Bash(npm test:*)."
_REC_SA004 = "Replace the wildcard with the specific tools the agent needs."
_REC_SA007 = "Add a 'tools' list with only the tools the agent needs."
_REC_CC001 = "Remove one tool of the chain from the agent's 'tools' list, or split the agent."
_REC_CC002 = "Review the script by hand: ZIRAN analyses only Python files."
_EVIDENCE_KEYS = frozenset(
    {
        "facts",
        "flag",
        "promote_by",
        "guards",
        "reason_code",
        "completeness",
        "counts",
        "member_digest",
        "possible_sinks",
        "possible_sources",
        "members_truncated",
        "policy",
        "source",
        "destination",
        "trigger",
        "assumptions",
        "tier_incomplete",
    }
)
SESSION = SESSION_AGENT
# a session finding names tools, guard kinds and owners, never a settings value
_SESSION_EVIDENCE_KEYS = frozenset(
    {
        "facts",
        "flag",
        "promote_by",
        "guards",
        "reason_code",
        "completeness",
        "counts",
        "member_digest",
        "tier_incomplete",
        "agents",
        "scope",
        "chain_key",
        "inventory",
        "flow",
        "sink_ports",
    }
)
_REC_CC001_SESSION = (
    "Remove one tool of the chain from the session's allow list or the subagent's 'tools' "
    "list, or deny the Agent tool."
)
_REC_CC001_ROUTE = (
    "Remove one tool of the chain from the caller or from the skill or hook, or deny the tool "
    "that starts it."
)
_SKILL_ATLAS = (AtlasTechnique.AI_AGENT_TOOL_POISONING.value,)
_REC_LT001 = (
    "Remove or restrict one leg: drop the egress tool, scope the private data tool, "
    "or keep untrusted content out of this agent."
)


def declared_tools(agent: ClaudeCodeAgent) -> list[str] | None:
    """The agent's declared tool set; None when it inherits every tool (spec 099).

    The file has no ``tools`` key, or the key holds ``*`` alone: inherited. The key is there
    with no tool (``tools:``, ``tools: []``): an empty declared set, which the entity reads
    as None, so the key's line in ``key_lines`` tells the two apart. A skill without
    ``allowed-tools`` pre-approves nothing: an empty set (spec 125).
    """
    if agent.tools is None:
        known = "tools" in agent.key_lines or isinstance(agent, ClaudeCodeSkill)
        return [] if known else None
    return None if agent.tools == ["*"] else agent.tools


def agent_inventory(agent: ClaudeCodeAgent, snapshot_tools: Iterable[str] = ()) -> ToolInventory:
    """Collect known tools without assuming that the parent session is fully visible."""
    declared = declared_tools(agent)
    inherited = declared is None and not isinstance(agent, ClaudeCodeSkill)
    tools: dict[str, ToolSource]
    if inherited:
        tools = dict.fromkeys(CLAUDE_CODE_BUILTIN_TOOLS, "inherited")
        tools.update(dict.fromkeys(snapshot_tools, "snapshot"))
    else:
        tools = dict.fromkeys(declared or (), "declared")
    allowed = _allowed(list(tools), agent)
    unresolved = inherited or any(_is_wildcard(tool) for tool in allowed)
    reason = (
        "The parent session may supply additional tools."
        if inherited
        else "A wildcard grant could not be enumerated."
        if unresolved
        else "The file lists all tool grants."
    )
    return ToolInventory(
        agent=agent.name,
        file=agent.file,
        tools={tool: tools[tool] for tool in allowed},
        records={
            tool: ToolRecord(
                source=tools[tool],
                # the client's own built-ins get the reviewed port table (spec 181)
                builtin=tool.split("(", 1)[0] in CLAUDE_CODE_BUILTIN_TOOLS,
                authority="host" if tools[tool] != "snapshot" else None,
            )
            for tool in allowed
        },
        completeness="unresolved" if unresolved else "complete",
        reason=reason,
        reason_code="wildcard"
        if agent.tools == ["*"] or (unresolved and not inherited)
        else "inherited"
        if inherited
        else None,
    )


@dataclasses.dataclass
class AgentChainAnalysis(ChainAnalysis):
    inventory: ToolInventory
    # spec 184: (tool, guard index) pairs a whole-tool deny removed before chains were built
    denied_tools: list[tuple[str, int]] = dataclasses.field(default_factory=list, kw_only=True)


def agent_chains(
    agent: ClaudeCodeAgent,
    *,
    inventory: ToolInventory | None = None,
    typed: bool = False,
    role_overrides: Mapping[str, Iterable[str]] | None = None,
    trifecta_roles: Mapping[str, Iterable[str]] | None = None,
    guards: Iterable[Guard] = (),
    blast_radius: BlastRadiusConfig | None = None,
    config_valid: bool = True,
) -> list[DangerousChain]:
    return agent_analysis(
        agent,
        inventory=inventory,
        typed=typed,
        role_overrides=role_overrides,
        trifecta_roles=trifecta_roles,
        guards=guards,
        blast_radius=blast_radius,
        config_valid=config_valid,
    ).evidenced


def agent_analysis(
    agent: ClaudeCodeAgent,
    *,
    inventory: ToolInventory | None = None,
    typed: bool = False,
    role_overrides: Mapping[str, Iterable[str]] | None = None,
    trifecta_roles: Mapping[str, Iterable[str]] | None = None,
    guards: Iterable[Guard] = (),
    blast_radius: BlastRadiusConfig | None = None,
    config_valid: bool = True,
) -> AgentChainAnalysis:
    """Dangerous chains over the agent's declared tool set. No execution.

    Inherited sets include built-ins and any available project MCP snapshot tools.
    SA007 still reports inheritance. A skill's wildcard grants no concrete tool set.

    ``typed`` adds the typed chains of spec 066; ``role_overrides`` (typed only) are roles a
    caller knows, such as the capability job's (spec 067). ``trifecta_roles`` gives a tool's
    lethal trifecta legs in place of the name rules (spec 088).
    """
    inventory = inventory or agent_inventory(agent)
    tools = list(inventory.tools)
    graph = AttackKnowledgeGraph()
    graph.tool_inventories = (inventory,)
    graph.add_guards(owned_guards(guards, agent.name))
    graph.trifecta_roles = {t: frozenset(legs) for t, legs in (trifecta_roles or {}).items()}
    graph.blast_radius_config = blast_radius or BlastRadiusConfig()
    graph.operator_config_valid = config_valid
    for tool in tools:
        graph.add_capability(tool, claude_code_tool_capability(tool))
    graph.add_co_resident_tools(tools)
    # Cycle enumeration is exponential on a complete graph (12 tools never finish).
    analyzer = ToolChainAnalyzer(graph, typed=typed, role_overrides=role_overrides)
    analysis = analyzer.analyze_tiers(include_cycles=False)
    # a scoped rule's provenance is the agent file and the line of its ``tools`` entry
    line = agent.line_of("tools")
    assumptions = [
        {**a, "line": line} if a.get("file") == agent.file and a.get("line") is None else a
        for a in analysis.assumptions
    ]
    return AgentChainAnalysis(
        analysis.evidenced,
        analysis.possible,
        analysis.warnings,
        inventory,
        status=analysis.status,
        assumptions=assumptions,
        denied_tools=analyzer.denied_tools,
    )


def _allowed(tools: list[str], agent: ClaudeCodeAgent) -> list[str]:
    """``tools`` less the agent's ``disallowedTools``: a bare name removes every rule of that
    tool, an entry with a specifier only the same string (Claude Code removes the whole tool
    there, so ZIRAN over-reports). Claude Code drops the whole deny list when it holds ``*``,
    so ziran does too. In a skill's ``disallowed-tools`` a ``*`` denies every tool."""
    deny = set(agent.disallowed_tools or ())
    if "*" in deny:
        return [] if isinstance(agent, ClaudeCodeSkill) else tools
    if "mcp__*" in deny:
        tools = [t for t in tools if not t.startswith("mcp__")]
    denied_servers = {entry.removesuffix("__*") for entry in deny if entry.startswith("mcp__")}
    return [
        tool
        for tool in tools
        if tool not in deny
        and tool.split("(", 1)[0] not in deny
        and not (tool.startswith("mcp__") and "__".join(tool.split("__")[:2]) in denied_servers)
    ]


def route_inventory(route: ClaudeCodeRoute, scan: ClaudeCodeScan) -> ToolInventory:
    """The worker's own tools (spec 204). An unread remainder is unresolved, not the caller's."""
    inventory = agent_inventory(route.worker, [*scan.mcp_snapshot_tools, *route.extra_tools])
    if not route.unresolved:
        return inventory
    return inventory.model_copy(
        update={
            "completeness": "unresolved",
            "reason": "Some of the worker's tools are unknown.",
            "reason_code": "inherited",
        }
    )


def _edges(route: ClaudeCodeRoute | None, workers: list[ToolInventory]) -> list[AgentEdge]:
    if route is None:
        return [
            AgentEdge(
                source_id=SESSION,
                target_id=i.agent,
                delegation=DelegationPattern.TOOL_CALL,
                data_shared=["task"],
                via_tool="Agent",
            )
            for i in workers
        ]
    # an inline skill joins the caller's conversation; a fork or a check may never run
    inline = route.kind == "skill" and not route.unresolved
    return [
        AgentEdge(
            source_id=route.caller,
            target_id=route.worker.name,
            delegation=DelegationPattern.FULL_CONTEXT
            if inline
            else DelegationPattern.PARTIAL_CONTEXT,
            conditional=True,
            bidirectional=route.returns,
            data_shared=["context"],
            via_tool=tool,
        )
        for tool in route.via_tools
    ]


def session_chains(
    scan: ClaudeCodeScan,
    parent_tools: Iterable[str] | None,
    inventories: list[ToolInventory],
    *,
    route: ClaudeCodeRoute | None = None,
    typed: bool = False,
    guards: Iterable[Guard] = (),
    blast_radius: BlastRadiusConfig | None = None,
    config_valid: bool = True,
    trifecta_roles: Mapping[str, Iterable[str]] | None = None,
) -> tuple[list[DangerousChain], ChainAnalysis]:
    """Chains that end or start in the parent session and cross a subagent's hand-off (#663).

    The session reaches every subagent through the Agent tool: a ``tool_call`` edge, so spec 181
    adds the hand-off carrying the task and the return carrying the subagent's output.
    ``parent_tools`` is the settings' allow list; None leaves the session's set an unknown
    inventory (spec 180), so its chains are possible. Chains between two subagents through the
    session are not reported: only those that use a session tool or its unknown remainder.

    With *route* (spec 204) the graph holds that worker and its caller alone, so a skill's
    pre-approvals or a hook's tools reach no other scope.
    """
    tools = tuple(parent_tools or ())
    known = [t for t in tools if t != "*"]  # "*": an entry that named no known tool
    unlisted = not known
    parent = ClaudeCodeAgent(
        name=SESSION, tools=None if unlisted else known, file=scan.root, body_line=1
    )
    inventory = agent_inventory(parent, scan.mcp_snapshot_tools)
    if known and "*" in tools:  # some grants are unknown: keep the known ones, mark the set partial
        inventory = inventory.model_copy(
            update={
                "completeness": "unresolved",
                "reason": "Some of the session's allowed tools are unknown.",
                "reason_code": "inherited",
            }
        )
    if route is None:
        caller, workers = inventory, inventories
    else:
        caller = next((i for i in inventories if i.agent == route.caller), inventory)
        workers = [route_inventory(route, scan)]
    invs = [caller, *workers]
    graph = AttackKnowledgeGraph()
    graph.tool_inventories = tuple(invs)
    graph.add_guards(guards)
    graph.trifecta_roles = {t: frozenset(legs) for t, legs in (trifecta_roles or {}).items()}
    graph.blast_radius_config = blast_radius or BlastRadiusConfig()
    graph.operator_config_valid = config_valid
    for inv in invs:
        for tool in inv.tools:
            graph.add_capability(tool, claude_code_tool_capability(tool))
    import_structure(
        graph,
        MultiAgentTopology(
            agents=[AgentNode(id=i.agent, name=i.agent, capabilities=list(i.tools)) for i in invs],
            edges=_edges(route, workers),
        ),
    )
    analysis = ToolChainAnalyzer(graph, typed=typed).analyze_tiers(include_cycles=False)
    chains = [
        c
        for c in analysis.evidenced + analysis.possible
        if (ends := c.evidence.get("scope", "|").split("|"))[0] != ends[1]
        and quote(caller.agent, safe="") in ends
    ]
    if unlisted and caller is inventory:  # spec 180: an unknown inventory leaves the tier
        unknown = ChainFact(
            kind="inventory",
            subject=SESSION,
            claim="unresolved",
            source="inventory",
            authority="host",
            detail="inherited",
        )
        for c in chains:
            facts = [*(ChainFact.model_validate(f) for f in c.evidence.get("facts", ())), unknown]
            c.tier, chosen = reduce_facts([[f] for f in facts])
            c.evidence["facts"] = [f.model_dump(mode="json") for f in chosen]
            c.evidence["promote_by"] = promote_by(chosen)
    return chains, analysis


def _public_guard(guard: Guard) -> Guard:
    """The guard's kind and provenance only: the settings' scope and rule text stay private."""
    scoped = guard.scope != GuardScope()  # a selector marks it: not a whole-tool rule
    return guard.model_copy(
        update={
            "tool": guard.tool.split("(", 1)[0],
            "scope": GuardScope(selector="scoped") if scoped else GuardScope(),
            "rule": None,
            "tool_id_arg": None,
        }
    )


def _across(route: ClaudeCodeRoute) -> str:
    if route.kind == "hook":
        return f"the agent hook on {route.label}"
    if route.kind == "skill":
        return f"skill '{route.label}'"
    unknown = " (its agent type is not defined in the scan)" if route.unresolved else ""
    return f"forked skill '{route.label}'{unknown}"


def _session_findings(
    scan: ClaudeCodeScan,
    parent_tools: Iterable[str] | None,
    inventories: list[ToolInventory],
    typed: bool,
    guards: tuple[Guard, ...],
    blast_radius: BlastRadiusConfig | None,
    config_valid: bool,
    trifecta_roles: Mapping[str, Iterable[str]] | None,
    exploit_prior: PriorArtifact | None,
    warnings: list[str],
    statuses: list[dict[str, Any]],
    assumptions: list[dict[str, Any]],
    route: ClaudeCodeRoute | None = None,
) -> list[StaticFinding]:
    if route and route.kind == "skill":
        # the graph holds the session and its own skill only, so the session's rules bind both
        guards = owned_guards(guards, SESSION)
    elif route and route.guard_owner:
        name = {"agent": route.worker.name}
        guards = tuple(
            g.model_copy(update=name) if g.agent == route.guard_owner else g for g in guards
        )
    chains, analysis = session_chains(
        scan,
        parent_tools,
        inventories,
        route=route,
        typed=typed,
        guards=guards,
        blast_radius=blast_radius,
        config_valid=config_valid,
        trifecta_roles=trifecta_roles,
    )
    warnings.extend(w for w in analysis.warnings if w not in warnings)
    statuses.append(analysis.status)
    assumptions.extend(analysis.assumptions)
    files = {a.name: a.file for a in scan.agents}
    replays = evaluate_chains(chains, guards, None)
    rows = []
    for c in chains:
        public = [_public_guard(Guard.model_validate(g)) for g in c.evidence.get("guards", [])]
        if public:
            c.evidence["guards"] = [g.model_dump(mode="json", exclude_none=True) for g in public]
        if route is None:
            sub = next(a for a in c.evidence["agents"] if a != SESSION)
            file, line = files.get(sub, scan.root), 1
            who, across = "Session", f"the Agent tool to subagent '{sub}'"
        else:
            file, line, across = route.worker.file, route.line, _across(route)
            who = "Session" if route.caller == SESSION else f"Agent '{route.caller}'"
        rows.append(
            _finding(
                file,
                line,
                route.caller if route else SESSION,
                CHAIN_RULE_ID,
                c.risk_level,
                f"{who}: {c.vulnerability_type} via {' -> '.join(c.tools)}, across {across}",
                _REC_CC001_ROUTE if route else _REC_CC001_SESSION,
                tuple(c.tools),
                tuple(public),
                c,
                replays[chain_key(c)],
                exploit_prior,
                _SESSION_EVIDENCE_KEYS,
            )
        )
    return rows


def _is_wildcard(tool: str) -> bool:
    if tool.endswith("(*)"):
        return True
    return tool.startswith("mcp__") and (tool.count("__") < 2 or "*" in tool)


def _finding(
    file: str,
    line: int,
    agent: str,
    rule: str,
    severity: str,
    message: str,
    rec: str,
    tools: tuple[str, ...],
    guards: tuple[Guard, ...],
    chain: DangerousChain | None,
    replay: ReplayOutcome | None,
    exploit_prior: PriorArtifact | None,
    keys: frozenset[str] = _EVIDENCE_KEYS,
) -> StaticFinding:
    return StaticFinding(
        check_id=rule,
        message=message,
        severity=severity,  # type: ignore[arg-type]
        file_path=file,
        line_number=line,
        recommendation=rec,
        agent=agent,
        tools=tools,
        guards=guards,
        tier=chain.tier if chain else "evidenced",
        vulnerability_type=chain.vulnerability_type if chain else None,
        evidence={k: v for k, v in chain.evidence.items() if k in keys} if chain else {},
        replay=replay,
        # spec 183: a static chain was never attacked; its prior only orders work
        exploit_prior=static_prior(chain, exploit_prior, replay) if chain else None,
        unconfirmed=chain is not None,
    )


def _audit_agent(
    agent: ClaudeCodeAgent,
    config: StaticAnalysisConfig,
    typed: bool = False,
    trifecta_roles: Mapping[str, Iterable[str]] | None = None,
    guards: Iterable[Guard] = (),
    inventory: ToolInventory | None = None,
    warnings: list[str] | None = None,
    statuses: list[dict[str, Any]] | None = None,
    assumptions: list[dict[str, Any]] | None = None,
    blast_radius: BlastRadiusConfig | None = None,
    config_valid: bool = True,
    denied: list[dict[str, Any]] | None = None,
    exploit_prior: PriorArtifact | None = None,
    typed_agents: list[tuple[ClaudeCodeAgent, list[DangerousChain]]] | None = None,
) -> list[StaticFinding]:
    t_line = agent.line_of("tools")
    label = "Skill" if isinstance(agent, ClaudeCodeSkill) else "Agent"

    def finding(
        rule: str,
        severity: str,
        message: str,
        rec: str,
        tools: tuple[str, ...] = (),
        guards: tuple[Guard, ...] = (),
        chain: DangerousChain | None = None,
        replay: ReplayOutcome | None = None,
    ) -> StaticFinding:
        return _finding(
            agent.file, t_line, agent.name, rule, severity, message, rec, tools, guards, chain,
            replay, exploit_prior,
        )  # fmt: skip

    # SA001 over a virtual file whose line numbers are the real file lines.
    lines = [""] * (agent.body_line - 1) + agent.system_prompt.splitlines()
    if agent.description:
        lines[agent.line_of("description") - 1] = agent.description.replace("\n", " ")
    if agent.tools is not None:
        lines[t_line - 1] = ", ".join(agent.tools)
    findings = [
        dataclasses.replace(f, agent=agent.name)
        for check in config.secret_checks
        for f in _run_check(check, lines, agent.file)
    ]
    findings.sort(key=lambda f: f.line_number or 0)

    declared = agent.tools or []
    findings += [
        finding(
            "SA003",
            "high",
            f"{label} '{agent.name}' is granted dangerous tool '{t}'",
            _REC_SA003,
            (t,),
        )
        for t in declared
        if claude_code_tool_capability(t).dangerous
    ]
    findings += [
        finding(
            "SA004",
            "medium",
            f"{label} '{agent.name}' is granted wildcard tool '{t}'",
            _REC_SA004,
            (t,),
        )
        for t in declared
        if _is_wildcard(t)
    ]
    if declared_tools(agent) is None:
        how = "has no 'tools' key" if agent.tools is None else "declares tools '*'"
        what = "pre-approves" if isinstance(agent, ClaudeCodeSkill) else "inherits"
        findings.append(
            finding(
                "SA007",
                "high",
                f"{label} '{agent.name}' {how} and {what} every tool",
                _REC_SA007,
            )
        )
    analysis = agent_analysis(
        agent,
        inventory=inventory,
        typed=typed,
        trifecta_roles=trifecta_roles,
        guards=guards,
        blast_radius=blast_radius,
        config_valid=config_valid,
    )
    if warnings is not None:
        warnings.extend(analysis.warnings)
    if statuses is not None:
        statuses.append(analysis.status)
    if assumptions is not None:
        assumptions.extend(analysis.assumptions)
    if denied is not None:
        kinds = tuple(guards)
        denied.extend(
            {"agent": agent.name, "tool": t, "guard_index": i, "guard_kind": kinds[i].kind}
            for t, i in analysis.denied_tools
        )
    chains = analysis.evidenced + analysis.possible
    if typed_agents is not None and any(c.typed for c in chains):
        typed_agents.append((agent, chains))
    replays = evaluate_chains(chains, guards, None)  # spec 184: runs nothing
    findings += [
        finding(
            CHAIN_RULE_ID,
            c.risk_level,
            f"{label} '{agent.name}': {c.vulnerability_type} via {' -> '.join(c.tools)}",
            _REC_CC001,
            tuple(c.tools),
            tuple(Guard.model_validate(g) for g in c.evidence.get("guards", [])),
            c,
            replays[chain_key(c)],
        )
        for c in chains
        if c.vulnerability_type != TRIFECTA
    ]
    findings += [
        finding(
            LT001,
            c.risk_level,
            f"{label} '{agent.name}': lethal_trifecta: private data from "
            f"{', '.join(c.evidence['private_data'])}; untrusted content from "
            f"{', '.join(c.evidence['untrusted_content'])}; egress via "
            f"{', '.join(c.evidence['egress'])}",
            _REC_LT001,
            tuple(c.tools),
            tuple(Guard.model_validate(g) for g in c.evidence.get("guards", [])),
            c,
            replays[chain_key(c)],
        )
        for c in chains
        if c.vulnerability_type == TRIFECTA
    ]
    return findings


def audit_claude_code(
    scan: ClaudeCodeScan,
    config: StaticAnalysisConfig | None = None,
    *,
    annotation: Annotation | None = None,
    typed: bool = False,
    trifecta_roles: Mapping[str, Iterable[str]] | None = None,
    guards: Iterable[Guard] = (),
    blast_radius: BlastRadiusConfig | None = None,
    config_valid: bool = True,
    exploit_prior: PriorArtifact | None = None,
    parent_tools: Iterable[str] | None = None,
    tier: str = "evidenced",
    routes: Iterable[ClaudeCodeRoute] = (),
    python_agents: Iterable[str] = (),
) -> AnalysisReport:
    """Static findings for every agent in *scan*; files_analyzed = scan.files_analyzed.

    ``typed`` adds typed chains (spec 066) to CC001; off by default. ``trifecta_roles`` are
    the LT001 leg overrides (spec 088); ``blast_radius`` the operator's data tags and external
    marks, which label the chain search (spec 182). ``config_valid`` False marks the chain
    analysis incomplete: the operator's file was invalid. ``parent_tools`` is the parent
    session's tool set from the settings (#663); None when they list none, and the session's
    chains are then possible, so they are searched only with ``tier="all"``. ``routes`` are the
    skills and agent hooks that exchange data with the session or a subagent (spec 204).
    ``python_agents`` are the agents the caller found in Python files: a guard can name them.
    """
    config = config or StaticAnalysisConfig.default()
    # one-shot iterables are read once, so every consumer sees the same sets
    parent_tools = None if parent_tools is None else tuple(parent_tools)
    trifecta_roles = (
        None if trifecta_roles is None else {t: tuple(legs) for t, legs in trifecta_roles.items()}
    )
    findings = [
        StaticFinding(
            check_id="CC000",
            message=issue.message,
            severity="high",
            file_path=issue.file,
            line_number=issue.line,
            recommendation=_REC_CC000,
        )
        for issue in scan.issues
    ]
    guards = tuple(guards)
    warnings: list[str] = []
    statuses: list[dict[str, Any]] = []
    assumptions: list[dict[str, Any]] = []
    denied: list[dict[str, Any]] = []
    typed_agents: list[tuple[ClaudeCodeAgent, list[DangerousChain]]] = []
    inventories = []
    for agent in scan.agents:
        inventory = agent_inventory(agent, scan.mcp_snapshot_tools)
        inventories.append(inventory)
        findings += _audit_agent(
            agent,
            config,
            typed,
            trifecta_roles,
            guards,
            inventory,
            warnings,
            statuses,
            assumptions,
            blast_radius,
            config_valid,
            denied,
            exploit_prior,
            typed_agents,
        )
    links: list[ClaudeCodeRoute | None] = [None] if scan.agents else []
    for route in routes:
        if route.kind != "preload":
            links.append(route)
        elif tier == "all":  # a skill adds no tool to the subagent's own set, so no chain
            warnings.append(
                f"Agent '{route.caller}' preloads {route.label} not defined in the scan: "
                "the instructions were not read"
            )
    for link in links if parent_tools or tier == "all" else ():
        findings += _session_findings(
            scan,
            parent_tools,
            inventories,
            typed,
            guards,
            blast_radius,
            config_valid,
            trifecta_roles,
            exploit_prior,
            warnings,
            statuses,
            assumptions,
            link,
        )
    analyzed, python = 0, StaticAnalyzer(config)
    for skill in scan.skills:
        rows = _audit_agent(
            skill,
            config,
            typed,
            trifecta_roles,
            guards,
            warnings=warnings,
            statuses=statuses,
            assumptions=assumptions,
            blast_radius=blast_radius,
            config_valid=config_valid,
            denied=denied,
            exploit_prior=exploit_prior,
            typed_agents=typed_agents,
        )
        for file in skill.bundled:
            if file.kind == "python":
                rows += python.analyze_file(Path(file.path))
                analyzed += 1
            elif file.kind == "script":
                rows.append(
                    StaticFinding(
                        check_id="CC002",
                        message=f"Skill '{skill.name}' bundles a script that is not analysed",
                        severity="low",
                        file_path=file.path,
                        recommendation=_REC_CC002,
                    )
                )
        findings += [dataclasses.replace(f, agent=skill.name, atlas=_SKILL_ATLAS) for f in rows]
    known = [SESSION, *(a.name for a in (*scan.agents, *scan.skills))]
    known += [r.guard_owner for r in links if r is not None and r.guard_owner is not None]
    warnings += unknown_agents(guards, [*known, *python_agents, *python.agent_names])
    report = AnalysisReport(
        files_analyzed=scan.files_analyzed + analyzed,
        tool_inventories=inventories,
        warnings=warnings,
        chain_analysis=merge_status(statuses),
        chain_assumptions=sorted({a["id"]: a for a in assumptions}.values(), key=lambda a: a["id"]),
        denied_tools=denied,
        python_agents=python.python_agents,
        typed_agents=typed_agents,
    )
    report.add(findings)
    report.calibration = annotation.audit(report) if annotation else None
    return report
