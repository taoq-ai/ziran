"""Resolve scoped proofs and reduce them to the strongest static witness."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any, TypeVar

from ziran.application.hybrid.mask import mask
from ziran.application.knowledge_graph.guards import denied, guard_matches, guard_reading
from ziran.domain import tool_roles
from ziran.domain.entities.capability import DangerousChain, Tier
from ziran.domain.entities.chain_fact import ChainFact
from ziran.domain.text import bounded_tool_name
from ziran.domain.tool_aliases import CLIENT_ALIASES, CODE_TOOLS, canonical_tool_name, shell_command
from ziran.domain.tool_roles import MCP_SUPPORT, chain_roles, has_network_tool, keyword_roles
from ziran.domain.tool_summary import EvidenceSource, RoleEvidence, name_evidence
from ziran.domain.tool_words import tokens

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

    from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph

SETTLING_ACTIONS = {
    "add_mcp_snapshot": True,
    "add_tools_key": True,
    "rescan": True,
    "add_operator_guard": True,
    "add_network_tool_evidence": False,
    "declare_role": False,
    "replay_path": False,
}
Proofs = dict[str, tuple[RoleEvidence, ...]]
Row = TypeVar("Row", DangerousChain, dict[str, Any])


def safe_id(name: str) -> str:
    return mask(bounded_tool_name(name))


def split_tiers(chains: Iterable[Row]) -> tuple[list[Row], list[Row]]:
    evidenced: list[Row] = []
    possible: list[Row] = []
    for chain in chains:
        tier = chain.get("tier", "evidenced") if isinstance(chain, dict) else chain.tier
        if tier not in ("evidenced", "possible"):
            raise ValueError("Invalid chain tier")
        (possible if tier == "possible" else evidenced).append(chain)
    return evidenced, possible


def reduce_facts(groups: Iterable[Iterable[ChainFact]]) -> tuple[Tier, list[ChainFact]]:
    """OR across proofs of one obligation, AND across obligations."""
    facts = [min(group, key=lambda f: f.strength == "possible") for group in groups]
    return ("possible" if any(f.strength == "possible" for f in facts) else "evidenced"), facts


def promote_by(facts: Iterable[ChainFact]) -> list[dict[str, Any]]:
    hints = []
    for f in facts:
        if f.strength == "evidenced":
            continue
        key = f.applies_to or f"{f.subject}:{f.claim}"
        if f.kind == "inventory":
            action = {"inherited": "add_tools_key", "mcp_unlisted": "add_mcp_snapshot"}.get(
                f.detail, "rescan"
            )
            outcomes = ["replaced", "removed"]
            key = f"inventory:{f.subject}"
        elif f.reason in ("runtime_arguments", "supplier_claim"):
            action, outcomes = "add_network_tool_evidence", ["promoted"]
        elif f.kind in ("port", "handoff", "state") or f.reason in (
            "restricting_guard",
            "restricted_support",
        ):
            action, outcomes = "replay_path", []
        else:
            action, outcomes = "declare_role", ["promoted", "removed"]
        hints.append(
            dict(fact=key, action=action, available=SETTLING_ACTIONS[action], outcomes=outcomes)
        )
    return hints


def proof(role: str, source: EvidenceSource, detail: str = "") -> RoleEvidence:
    return RoleEvidence(
        role=role, source=source, detail=detail, confidence=0.0 if source == "unknown" else 1.0
    )


class SupportedRole(RoleEvidence):
    supported_by: str


# shortcut: npx can resolve a different binary, revisit when executable identity is available.
_LOCAL_CHECK = re.compile(r"npx tsc(?: [\w./=:@,+-]+)*(?: ?\*|:\*)")


def weak_send(tool: str, chosen: RoleEvidence, scope: Mapping[str, Proofs]) -> bool:
    """Is the only send evidence a local check or unrelated named MCP operations?"""
    command = shell_command(tool)
    if command is None or chosen.role != "egress" or chosen.source != "scope":
        return False
    if not isinstance(chosen, SupportedRole):
        return _LOCAL_CHECK.fullmatch(command) is not None
    if chosen.detail or command.replace(":*", "").replace("*", "").strip():
        return False  # Restricted support or a scoped shell.
    for name, proofs in scope.items():
        if name == tool or not has_network_tool([name]):
            continue
        parts = name.split("__", 2)
        if len(parts) != 3 or parts[0] != "mcp" or not all(parts) or "*" in name:
            return False
        if not proofs or "source" in proofs or "egress" in proofs:
            return False
        # Keep both CamelCase boundaries and whole mixed-case words such as sLaCk.
        if MCP_SUPPORT.intersection(tokens(name) + tokens(name.lower())):
            return False
    return True


def is_code(graph: AttackKnowledgeGraph, t: str) -> bool:
    summary = graph.tool_summary(t)
    name = summary.name if summary else t.removeprefix("tool_")
    return (
        shell_command(t) is not None
        or canonical_tool_name(name) in {"shell_execute", "execute_code"}
        or name in CODE_TOOLS
        or bool(
            summary
            and any(
                e.role == "exec"
                and e.source == "schema"
                and e.detail in {"command", "script", "code"}
                for e in summary.evidence
            )
        )
    )


def code_egress(
    graph: AttackKnowledgeGraph, t: str, names: Mapping[str, str], owner: str | None
) -> RoleEvidence | None:
    command = shell_command(t)
    if command and command.replace(":*", "").replace("*", "").strip():
        return proof("egress", "scope") if "egress" in chain_roles(t) else None
    guards = tuple(g for g in graph.guards if g.applies_to(owner))
    if any(guard_reading(g, t, "egress") == "removes" for g in guards) and not any(
        g.kind == "sandbox_excluded" and guard_matches(g, t, proven=True) for g in guards
    ):
        return None
    summary = graph.tool_summary(t)
    if summary and any(
        claim in (summary.description or "")[:2000].lower()
        for claim in (
            "no network access",
            "no internet access",
            "network disabled",
            "offline sandbox",
            "air-gapped",
        )
    ):
        return proof("egress", "unknown", "supplier_claim")
    support = sorted(
        (any(guard_reading(g, u, "egress") == "restricts" for g in guards), u)
        for u, n in names.items()
        if u != t and has_network_tool([n])
    )
    if support:
        restricted, tool = support[0]
        return SupportedRole(
            role="egress",
            source="scope",
            detail="restricted_support" if restricted else "",
            confidence=1.0,
            supported_by=tool,
        )
    return proof("egress", "unknown", "runtime_arguments")


def role_fact(tool: str, item: RoleEvidence) -> ChainFact:
    subject = safe_id(tool)
    return ChainFact(
        kind="role",
        subject=subject,
        claim=item.role,
        source=item.source,
        authority="supplier"
        if item.source in ("description", "schema", "annotation") or item.detail == "supplier_claim"
        else "host",
        supported_by=safe_id(item.supported_by) if isinstance(item, SupportedRole) else None,
        detail=safe_id(item.detail),
        confidence=item.confidence,
        applies_to=f"{subject}:{item.role}",
    )


def resolve_roles(
    graph: AttackKnowledgeGraph,
    scope: str | None,
    tool_id: str,
    *,
    overrides: Mapping[str, frozenset[str]],
    network_names: Mapping[str, str],
) -> Proofs:
    summary = graph.tool_summary(tool_id)
    override = overrides.get(tool_id)
    roles = (
        chain_roles(tool_id, summary=summary)
        if override is None
        else override | (summary.metadata_roles if summary else frozenset())
    )
    records = summary.evidence if summary else name_evidence(tool_id)
    alias = CLIENT_ALIASES.get(tool_id)
    resolved: Proofs = {}
    for role in sorted(roles):
        items = [
            e
            for e in records
            if e.role == role
            and (override is None or e.source in {"schema", "description", "annotation"})
        ]
        if override is not None and role in override:
            items.insert(0, proof(role, "override"))
        elif override is None:
            if shell_command(tool_id) is not None or tool_id == "WebSearch":
                items.insert(0, proof(role, "scope"))
            elif canonical_tool_name(tool_id) != tool_id or (
                alias and role in keyword_roles(alias)
            ):
                items.insert(0, proof(role, "alias_table"))
            elif (
                role == "egress"
                and not items
                and role in chain_roles(tool_id) - tool_roles.tool_roles(tool_id)
            ):
                # Only the extra publishing rule in chain_roles provides its own proof.
                items.append(proof(role, "name_verb"))
        if not items:
            items.append(proof(role, "unknown", "missing_evidence"))
        resolved[role] = tuple(
            sorted(items, key=lambda e: role_fact(tool_id, e).strength == "possible")
        )
    if is_code(graph, tool_id):
        if override is None:
            for role in ("source", "exec"):
                resolved[role] = (
                    proof(role, "scope" if shell_command(tool_id) is not None else "catalogue"),
                    *resolved.get(role, ()),
                )
            if egress := code_egress(graph, tool_id, network_names, scope):
                resolved["egress"] = (egress,)
            else:
                resolved.pop("egress", None)
        elif "egress" not in override:
            resolved.pop("egress", None)
    return resolved


def apply_facts(
    graph: AttackKnowledgeGraph,
    chain: DangerousChain,
    requirements: Iterable[tuple[str, ChainFact]],
    flow: Iterable[ChainFact] = (),
    *,
    owners: Mapping[str, str | None] | None = None,
) -> None:
    """Reduce role and guard facts, and the port, hand-off and state facts of a flow path."""
    required = list(requirements)
    facts = [fact for _, fact in required]
    path = set(chain.graph_path) | set(chain.tools)
    if chain.vulnerability_type == "incomplete_inventory":
        path.clear()  # A display id can coincide with a real tool.
    if owners is None:
        owners = chain.evidence.pop("_guard_owners", {})
    targets = {(t, owners.get(t)) for t in path}
    targets.update((f.supported_by, owners.get(t)) for t, f in required if f.supported_by)
    guards = [
        g
        for g in graph.guards
        if any(g.applies_to(owner) and guard_matches(g, t) for t, owner in targets)
    ]
    if guards:
        chain.evidence["guards"] = [g.model_dump(mode="json", exclude_none=True) for g in guards]
    for i, guard in enumerate(guards):
        for tool, f in required:
            if not guard.applies_to(owners.get(tool)):
                continue
            effect = guard_reading(guard, tool, f.claim)
            if effect:
                facts.append(
                    ChainFact(
                        kind="guard",
                        subject=f"guard:{i}",
                        claim=guard.kind,
                        source="guard",
                        authority="host",
                        effect=effect,
                        applies_to=f.applies_to,
                    )
                )
    facts.extend(flow)
    chain.tier, chosen = reduce_facts([[f] for f in facts])
    chain.evidence["facts"] = [f.model_dump(mode="json") for f in chosen]
    if chain.tier == "possible":
        chain.evidence["promote_by"] = promote_by(chosen)


def trifecta_tiers(
    graph: AttackKnowledgeGraph,
    tool_ids: list[str],
    overrides: Mapping[str, Iterable[str]],
    *,
    typed: bool,
) -> list[DangerousChain]:
    from ziran.application.knowledge_graph.trifecta import (
        LEGS,
        scoped_trifectas,
        tool_legs,
        tool_scopes,
    )

    # Preserve the legacy first holder on unrestricted graphs. For restricted
    # covers use deterministic tie breaking even if discovery order changes.
    tools = (
        sorted(tool_ids)
        if any(
            g.agent is None
            and g.kind in ("network_allowlist", "fixed_argument")
            and any(guard_reading(g, t, "egress") == "restricts" for t in tool_ids)
            for g in graph.guards
        )
        else tool_ids
    )
    scopes = tool_scopes(graph, tools)
    for owner, members in scopes:
        scoped = tuple(g for g in graph.guards if g.agent is not None and g.applies_to(owner))
        if scoped:
            members[:] = [t for t in members if not denied(scoped, t)]
            if any(guard_reading(g, t, "egress") == "restricts" for g in scoped for t in members):
                members.sort()
    found = scoped_trifectas(graph, scopes, overrides, typed=typed)
    if not found:
        return []
    legs: dict[str, list[tuple[str, ChainFact]]] = {}
    for t in tools:
        override = overrides.get(t, overrides.get(t.removeprefix("tool_")))
        base = tool_legs(t, override)
        requirements = []
        for leg in sorted(tool_legs(t, override, summary=graph.tool_summary(t) if typed else None)):
            source: EvidenceSource = "override" if override is not None else "name_verb"
            if leg not in base:
                source = "annotation" if leg == "egress" else "schema"
            requirements.append(
                (
                    t,
                    ChainFact(
                        kind="leg",
                        subject=safe_id(t),
                        claim=leg,
                        source=source,
                        authority="supplier" if leg not in base else "host",
                        applies_to=f"{safe_id(t)}:{leg}",
                    ),
                )
            )
        legs[t] = requirements
    clean = []
    for owner, members in scopes:
        rules = tuple(g for g in graph.guards if g.applies_to(owner))
        unrestricted = [
            t
            for t in members
            if all(
                f.strength == "evidenced"
                and not any(guard_reading(g, t, f.claim) == "restricts" for g in rules)
                for _, f in legs[t]
            )
        ]
        clean.append((owner, unrestricted))
    covers = {
        c.evidence.get("agent"): (c, owners)
        for c, owners in scoped_trifectas(graph, clean, overrides, typed=typed)
    }
    result = []
    for original, holders in found:
        chosen, owners = covers.get(original.evidence.get("agent"), (original, holders))
        apply_facts(
            graph,
            chosen,
            ((t, f) for leg in LEGS for t, f in legs[chosen.evidence[leg][0]] if f.claim == leg),
            owners=owners,
        )
        if chosen.vulnerability_type != original.vulnerability_type:
            original.evidence["cover"] = chosen.model_dump(mode="json")
            original.evidence["facts"] = chosen.evidence["facts"]
            chosen = original
        result.append(chosen)
    return result
