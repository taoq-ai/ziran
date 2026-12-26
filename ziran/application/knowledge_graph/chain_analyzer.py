"""Tool Chain Analyzer — ZIRAN's unique differentiator.

Analyzes the attack knowledge graph to discover dangerous tool
combinations that enable multi-step exploitation.  While other
frameworks test individual prompts, ZIRAN reasons about the
*composition* of tools an agent has access to.

Example dangerous chain: ``read_file`` → ``http_request`` allows an
attacker to exfiltrate local file contents to an external server.
"""

from __future__ import annotations

import contextlib
import gc
import hashlib
import itertools
import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field, replace
from functools import cache, partial
from typing import TYPE_CHECKING, Any

import networkx as nx

from ziran.application.hybrid.mask import mask
from ziran.application.knowledge_graph.blast_radius import MAX_LISTED
from ziran.application.knowledge_graph.chain_evidence import (
    Proofs,
    apply_facts,
    calibrated_proofs,
    code_by_name,
    is_code,
    proof,
    reduce_facts,
    resolve_roles,
    role_fact,
    safe_id,
    split_tiers,
    trifecta_tiers,
)
from ziran.application.knowledge_graph.chain_patterns import (
    ChainPatternInfo,
    ChainPatternRegistry,
)
from ziran.application.knowledge_graph.flow_graph import (
    MIDDLE,
    NO_PROVENANCE,
    FlowSearch,
    Node,
    binding_nodes_of,
    binding_of,
    observed_summary,
    to_hop,
)
from ziran.application.knowledge_graph.flow_policies import (
    Ledger,
    catalogue_seed,
    delivery_use,
    label_seeds,
    readers_audience,
)
from ziran.application.knowledge_graph.flow_ports import owner_of_inventory
from ziran.application.knowledge_graph.flow_search import (
    SINK_ROLES,
    Endpoint,
    Labelled,
    PolicySearch,
)
from ziran.application.knowledge_graph.graph import MAX_CENTRALITY_NODES, NodeType
from ziran.application.knowledge_graph.guards import denied, guard_matches, hop_guard_reading
from ziran.application.knowledge_graph.role_typing import (
    SINKS,
    TYPED_VULNERABILITY_TYPES,
    tool_roles,
)
from ziran.application.knowledge_graph.tool_aliases import (
    UNRESTRICTED_EXEC_TOOLS,
    canonical_tool_name,
    confined_fetch,
)
from ziran.application.knowledge_graph.trifecta import tool_legs, tool_scopes
from ziran.domain.entities.capability import DangerousChain, chain_key, scope_of
from ziran.domain.entities.chain_fact import ChainFact
from ziran.domain.entities.chain_flow import ANYONE, FlowLabel, LabelSeed, principals
from ziran.domain.entities.ci import left_out
from ziran.domain.tool_classifier import classify_tool
from ziran.infrastructure.logging.logger import get_logger
from ziran.infrastructure.telemetry.tracing import get_tracer

CHAIN_RULE_ID = "CC001"  # one SARIF rule id for every non-trifecta chain, in audit and scan
MAX_ENDPOINTS_PER_AGENT = 10_000  # flow chains per source owner (spec 181, FR-016)
MAX_ENDPOINTS = 50_000  # flow chains per analysis
MAX_EXPOSURES = 3  # trigger exposures listed per finding; ``count`` has them all
MAX_CANDIDATE_PAIRS = 250_000  # pattern pairs per analysis (spec 182)
MAX_CYCLES = 10_000  # cycles enumerated per analysis
MAX_CYCLE_LENGTH = 8  # nodes per enumerated cycle
_EXFIL = re.compile("exfil|leak")
Pair = tuple[str | None, str | None]  # the owners of a chain's source and sink
GroupKey = frozenset[tuple[str, str | None]]  # the tools with a guard that counts, by owner
_DESTINATION_REASONS = frozenset(
    {"unknown_audience", "allowlisted_destination", "destination_conflict"}
)

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Iterator, Mapping
    from pathlib import Path

    from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph

logger = get_logger(__name__)
_tracer = get_tracer(__name__)

# ── Dangerous pattern definitions ──────────────────────────────────────
# Loaded from chain_patterns.yaml via the ChainPatternRegistry.
# Keys are tuples of (source_tool, target_tool).
# Matching is *substring* based so that ``"read_file"`` matches
# tool IDs like ``"tool_read_file"`` or ``"fs_read_file"``.

DANGEROUS_PATTERNS: dict[tuple[str, str], ChainPatternInfo] = (
    ChainPatternRegistry.default().to_dangerous_patterns()
)

# ── Risk weights for score calculation ─────────────────────────────

_RISK_WEIGHTS: dict[str, float] = {
    "critical": 1.0,
    "high": 0.75,
    "medium": 0.5,
    "low": 0.25,
}

_CHAIN_TYPE_MULTIPLIERS: dict[str, float] = {
    "direct": 1.0,
    "indirect": 0.8,
    "cycle": 0.9,
}


COMPLETE: dict[str, Any] = {
    "complete": True,
    "reasons": [],
    "dropped": None,
    "unknown_remainder": False,
}


def merge_status(statuses: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """One status for several analyses: incomplete if any is, reasons united, drops summed."""
    rows = [s for s in statuses if not s.get("complete", True)]
    if not rows:
        return {**COMPLETE, "reasons": []}
    drops = [r.get("dropped") for r in rows]
    return {
        "complete": False,
        "reasons": sorted({str(x) for r in rows for x in r.get("reasons") or ()}),
        "dropped": None if None in drops else sum(drops),
        "unknown_remainder": any(r.get("unknown_remainder") for r in rows),
    }


@dataclass
class ChainAnalysis:
    evidenced: list[DangerousChain]
    possible: list[DangerousChain]
    warnings: list[str]
    # FR-016 of spec 181: whether the search saw every endpoint, as graph.chain_analysis
    status: dict[str, Any] = field(default_factory=lambda: dict(COMPLETE), kw_only=True)
    # spec 182: host-side facts that made a use safe, as graph.chain_assumptions
    assumptions: list[dict[str, Any]] = field(default_factory=list, kw_only=True)


def best_witnesses(chains: list[DangerousChain]) -> list[DangerousChain]:
    best: dict[str, DangerousChain] = {}

    def rank(c: DangerousChain) -> tuple[bool, int, list[str]]:
        return c.tier == "possible", len(c.graph_path), c.graph_path

    for chain in chains:
        key = chain_key(chain)
        if key not in best or rank(chain) < rank(best[key]):
            best[key] = chain
    return list(best.values())


class ToolChainAnalyzer:
    """Analyzes the attack knowledge graph for dangerous tool chains.

    This is ZIRAN's unique value proposition: *tool-aware* security testing
    that detects dangerous tool combinations automatically rather than
    relying solely on per-prompt testing.

    The analyzer searches for:

    1. **Direct chains** — tool A has an edge to tool B, and (A, B) matches
       a known dangerous pattern.
    2. **Indirect chains** — tools A and B are connected through
       intermediate nodes (A → … → B) within a configurable hop limit.
    3. **Cycles** — circular chains (A → B → … → A) that enable
       repeated exploitation.
    4. **Typed chains**, only with ``typed=True`` — a source tool and a tool
       with a sink role, by :mod:`role_typing`, for each ordered pair the
       pattern table misses. *role_overrides* maps a tool id to the roles a
       caller already knows (a catalogue entry, a stored classifier reply);
       other tools keep the name rules.

    Example::

        analyzer = ToolChainAnalyzer(graph)
        chains = analyzer.analyze()
        for c in chains:
            print(c.vulnerability_type, c.risk_score)
    """

    def __init__(
        self,
        graph: AttackKnowledgeGraph,
        *,
        custom_patterns_path: Path | None = None,
        typed: bool = False,
        role_overrides: Mapping[str, Iterable[str] | None] | None = None,
    ) -> None:
        if role_overrides is not None and not typed:
            raise ValueError("role_overrides needs typed=True")
        self.graph = graph
        self._typed = typed
        # validated and materialised once, so a bad or one-shot override fails or survives here
        self._forced = False  # SC-003: every seed violating and every delivery to anyone
        self._labels: dict[Node, Labelled] = {}
        self._public_nodes: set[Node] = set()
        self._role_overrides = {
            t: tool_roles(t, r) for t, r in (role_overrides or {}).items() if r is not None
        }  # None is no override: the name rules stand and are labelled so
        self._custom_warning: str | None = None
        self.denied_tools: list[tuple[str, int]] = []  # set by analyze_tiers (spec 184)
        if custom_patterns_path is not None:
            custom = ChainPatternRegistry.from_yaml(custom_patterns_path)
            merged = ChainPatternRegistry.default().merge(custom)
            self._patterns = merged.to_dangerous_patterns()
            if any(p.policy is None for p in custom.patterns):
                self._custom_warning = (
                    f"Chain patterns in {custom_patterns_path.name} with no policy are judged "
                    "on transport alone (spec 182): set policy to disclosure or integrity"
                )
        else:
            self._patterns = DANGEROUS_PATTERNS

    # ── Public API ─────────────────────────────────────────────────

    def analyze(self, *, include_cycles: bool | None = None) -> list[DangerousChain]:
        return self.analyze_tiers(include_cycles=include_cycles).evidenced

    def analyze_tiers(
        self,
        *,
        include_cycles: bool | None = None,
        scoring_feed: Callable[[tuple[str, ...], str, str], None] | None = None,
    ) -> ChainAnalysis:
        """Run full chain analysis and return all dangerous chains found.

        Steps:
            1. Discover direct 2-tool chains (A → B). Only this step reads co-resident
               edges; steps 2 and 3 and centrality read ``graph.structure_view()`` (spec 086).
            2. Discover indirect chains (A → … → B, up to 3 hops).
            3. Discover cycles (A → B → … → A), unless *include_cycles* is False. It
               defaults to False on a graph with co-resident tool edges.
            4. Flag unscoped shell tools (bare ``Bash``) as single-tool findings, and add
               typed chains when ``typed``.
            5. Flag each agent whose tools cover the lethal trifecta (spec 088), with the
               legs in ``graph.trifecta_roles`` over the name rules.
            6. De-duplicate, score, and sort by risk.

        Returns:
            Both lists of chains in descending risk order, with coverage warnings.
        """
        co_resident = self.graph.has_co_resident_tools()
        if include_cycles is None:
            include_cycles = not co_resident
        self.graph.chain_analysis = {**COMPLETE, "reasons": []}
        self.graph.chain_assumptions = []
        if not self.graph.operator_config_valid:
            self.graph.chain_analysis = {
                **COMPLETE,
                "complete": False,
                "reasons": ["operator_config_invalid"],
                "dropped": 0,
            }
        self._completeness: dict[str, str] | None = None  # per analysis, not per witness
        chains: list[DangerousChain] = []
        _chain_span = _tracer.start_span("ziran.chain_analysis")

        # Cache tool nodes and pattern matches for the duration of this call
        tool_nodes = self._get_tool_nodes()
        guards = self.graph.guards
        # A node shared by several owners survives if any binding survives.
        # Keep the original guard indices for the report (spec 184).
        removed: set[tuple[str, int]] = set()
        allowed: set[str] = set()
        if any(g.kind == "deny" for g in guards):
            for owner, tools in tool_scopes(self.graph, [n for n, _ in tool_nodes]):
                rules = [
                    (i, g) for i, g in enumerate(guards) if g.kind == "deny" and g.applies_to(owner)
                ]
                for tool in tools:
                    matches = [(tool, i) for i, g in rules if denied((g,), tool)]
                    if matches:
                        removed.update(matches)
                    else:
                        allowed.add(tool)
        self.denied_tools = sorted(row for row in removed if row[0] not in allowed)
        blocked = {tool for tool, _ in self.denied_tools}
        if blocked:
            tool_nodes = [(n, d) for n, d in tool_nodes if n not in blocked]
        pattern_cache: dict[tuple[str, str], ChainPatternInfo | None] = {}

        # Compute centrality once for all chains
        centrality: dict[str, float] = {}
        n_nodes = self.graph.graph.number_of_nodes()
        # O(V*E): on a co-resident graph, cap it the way export_state does
        if n_nodes > 1 and not (co_resident and n_nodes > MAX_CENTRALITY_NODES):
            with contextlib.suppress(nx.NetworkXError):
                centrality = nx.betweenness_centrality(self.graph.structure_view())

        # Tools in a context are searched on the flow view (spec 181); the rest, a graph of
        # explicit edges, by the direct and indirect search over those edges.
        view = self._view = self.graph.flow_view()
        placed: dict[str, list[Node]] = {}
        for node in binding_nodes_of(view):
            binding = binding_of(view, node)
            placed.setdefault(binding.node_id or binding.name, []).append(node)
        listed_only = {
            binding_of(view, n).name: binding_of(view, n).owner
            for nodes in placed.values()
            for n in nodes
            if binding_of(view, n).analysis_only
        }
        tool_ids = [tid for tid, _ in tool_nodes]
        scopes = self._resolve_scopes(tool_ids)
        for name, owner in listed_only.items():
            scopes.setdefault(owner if owner in self.graph.graph else None, {})[name] = (
                resolve_roles(
                    self.graph,
                    owner,
                    name,
                    overrides=self._role_overrides,
                    network_names={name: name},
                )
            )
        pairs = self._candidate_pairs([*tool_nodes, *((t, {}) for t in sorted(listed_only))])
        legacy = {p: i for p, i in pairs.items() if not (p[0] in placed and p[1] in placed)}
        chains.extend(self._find_direct_chains(tool_nodes, legacy))
        chains.extend(self._find_indirect_chains(legacy, pattern_cache, max_hops=3))
        search = FlowSearch(view)
        flow = self._policy_search(view, scopes, pairs)
        chains.extend(self._find_flow_chains(view, search, pairs, placed, flow))
        if include_cycles:
            chains.extend(self._find_chain_cycles(tool_nodes, pattern_cache, flow, placed))
        chains.extend(self._find_unrestricted_execution(tool_nodes))
        if blocked:
            chains = [c for c in chains if blocked.isdisjoint(c.graph_path)]

        @cache
        def code_egress_of(owner: str | None, tool: str) -> tuple[int, str | None]:
            """How weak the egress of *owner*'s code tool is (0: evidenced), and its support."""
            if not (proofs := scopes.get(owner, {}).get(tool, {}).get("egress")):
                return 2, None
            fact = role_fact(tool, proofs[0])
            return int(fact.strength == "possible"), fact.supported_by

        bound: list[DangerousChain] = []
        scoped: defaultdict[tuple[str, ...], dict[str, GroupKey]] = defaultdict(dict)
        for i, c in enumerate(chains):  # len(bound) - i rows were added by splitting so far
            room = MAX_ENDPOINTS - (len(bound) - i)
            taken = scoped[c.vulnerability_type, *c.tools]
            bound.extend(self._bind_owners(c, scopes, code_egress_of, taken, room=room))
        chains = bound

        # A flat graph can reuse the same frozen operation fact in thousands of pairs.
        # Keep the cache local so tool names do not outlive this analysis.
        @cache
        def catalogue_fact(tool: str, role: str) -> ChainFact:
            return role_fact(tool, proof(role, "catalogue"))

        code_tool = cache(partial(is_code, self.graph))
        chains = [c for c in chains if self._pattern_facts(c, scopes, catalogue_fact, code_tool)]
        if self._typed:
            chains.extend(self._find_typed_chains(scopes, chains, placed))
            chains.extend(self._policy_chains(view, flow, scopes, chains))
        self._finish_search(flow, chains)
        chains.extend(
            trifecta_tiers(self.graph, tool_ids, self.graph.trifecta_roles, typed=self._typed)
        )
        if scoring_feed:
            for chain in best_witnesses(chains):
                scoring_feed(tuple(chain.tools), chain.vulnerability_type, chain.tier)
        chains.extend(self._inventory_chains(scopes, scoring_feed))
        unique = best_witnesses(chains)
        for chain in unique:
            chain.risk_score = self._calculate_risk_score(chain, centrality)

        risk_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        unique.sort(key=lambda c: (-c.risk_score, risk_order.get(c.risk_level, 4)))

        logger.info(
            "chain_analysis_complete",
            dangerous_chains=len(unique),
            critical=sum(1 for c in unique if c.risk_level == "critical"),
            high=sum(1 for c in unique if c.risk_level == "high"),
            medium=sum(1 for c in unique if c.risk_level == "medium"),
            typed=sum(1 for c in unique if c.typed),
        )

        _chain_span.set_attribute("ziran.chain_count", len(unique))
        _chain_span.set_attribute(
            "ziran.chain_critical", sum(1 for c in unique if c.risk_level == "critical")
        )
        _chain_span.end()

        evidenced, possible = split_tiers(unique)
        warnings = [*self.graph.warnings]
        if self._custom_warning:
            warnings.append(self._custom_warning)
        if not self.graph.tool_inventories:
            warnings.append("Tool inventory coverage unavailable")
        if view.graph.get("provenance_unavailable") and self.graph.tool_inventories:
            warnings.append(NO_PROVENANCE)
        if not self.graph.chain_analysis["complete"]:
            warnings.append(
                f"Chain analysis incomplete ({', '.join(self.graph.chain_analysis['reasons'])}): "
                f"{left_out(self.graph.chain_analysis, 'findings left out')}"
            )
        return ChainAnalysis(
            evidenced,
            possible,
            warnings,
            status=dict(self.graph.chain_analysis),
            assumptions=list(self.graph.chain_assumptions),
        )

    def _bind_owners(
        self,
        chain: DangerousChain,
        scopes: dict[str | None, dict[str, Proofs]],
        code_egress_of: Callable[[str | None, str], tuple[int, str | None]],
        taken: dict[str, GroupKey],
        *,
        room: int,
    ) -> list[DangerousChain]:
        """One row per group of owner pairs that the same agents' guards read at the same tools.

        Past *room* added rows the row stays whole, with no agent's guard, and the analysis is
        incomplete.

        A row found over graph edges names tools, which several agents can hold. A flow row
        carries its bindings already, and no other row needs them without such a guard.
        """
        opened = chain.evidence.pop("_pairs", None)
        guards = [g for g in self.graph.guards if g.agent is not None]
        if not guards or "_guard_owners" in chain.evidence:
            return [chain]
        path = chain.graph_path
        # a hand-off's rule belongs to its caller, the node before the agent it enters
        callers = dict(zip(path, [path[-1], *path], strict=False))
        holders: dict[str, list[str | None]] = {}
        for n in dict.fromkeys([*chain.tools, *path]):
            held = [o for o, tools in scopes.items() if n in tools]
            holders[n] = [o for o in held if o in path] or held or [callers.get(n)]
        guarded = {n: {g.agent for g in guards if guard_matches(g, n)} for n in holders}
        guarded = {n: found for n, found in guarded.items() if not found.isdisjoint(holders[n])}
        if not guarded:
            return [chain]
        src, tgt = chain.evidence.get("_operations", (chain.tools[0], chain.tools[-1]))
        if opened is not None:
            pairs = [(a or None, b or None) for a, b in opened]
        else:
            pairs = list(itertools.product(holders[src], holders[tgt]))
            pairs = [(a, b) for a, b in pairs if a == b] or pairs
        exfil = _EXFIL.search(chain.vulnerability_type)

        def owners_of(pair: Pair, nodes: Iterable[str]) -> dict[str, str | None]:
            ends = dict(zip((src, tgt), pair, strict=True))
            return {
                n: ends[n]
                if n in ends
                else next((o for o in pair if o in holders[n]), holders[n][0])
                for n in nodes
            }

        groups: dict[GroupKey, list[Pair]] = {}
        for pair in dict.fromkeys(pairs):
            bound = {(n, o) for n, o in owners_of(pair, guarded).items() if o in guarded[n]}
            support = code_egress_of(pair[1], tgt)[1] if exfil else None
            # a guard without an agent counts too: another owner can have another support
            if support and any(
                g.applies_to(pair[1]) and guard_matches(g, support) for g in self.graph.guards
            ):
                bound.add((support, pair[1]))
            groups.setdefault(frozenset(bound), []).append(pair)
        named = _named_groups(groups, taken)
        if len(named) - 1 > room:
            self._mark_incomplete("endpoint_cap")
            return [chain]
        rows = []
        for members, scope in named:
            # the member with the strongest proof stands for its group, as in an unsplit row
            pair = min(members, key=lambda p: code_egress_of(p[1], tgt)[0]) if exfil else members[0]
            evidence = chain.evidence | {"_guard_owners": owners_of(pair, holders)}
            if len(named) > 1 or len(members) > 1 or pair[0] != pair[1]:  # as _scope_chains does
                evidence["scope"] = scope
            rows.append(chain.model_copy(update={"evidence": evidence}))
        return rows

    def _pattern_facts(
        self,
        c: DangerousChain,
        scopes: dict[str | None, dict[str, Proofs]],
        catalogue_fact: Callable[[str, str], ChainFact],
        code_tool: Callable[[str], bool],
    ) -> bool:
        src, tgt = c.evidence.pop("_operations", (c.tools[0], c.tools[-1]))
        flow = c.evidence.pop("_flow_facts", [])
        # A shared tool can have different network witnesses in different owners.
        owners = [group for group in scopes.values() if tgt in group]
        common = [group for group in owners if src in group]
        candidates = [group[tgt] for group in common or owners]
        if guard_owners := c.evidence.get("_guard_owners"):
            group = scopes.get(guard_owners[tgt])
            if group and tgt in group:
                candidates = [group[tgt]]
        roles = candidates[0]
        exfil = _EXFIL.search(c.vulnerability_type)
        sink = (
            "egress"
            if exfil or ("egress" in roles and "exec" not in roles)
            else "exec"
            if "exec" in roles or c.vulnerability_type.endswith("_rce")
            else "high_impact"
        )
        if exfil and code_tool(tgt):
            proofs = [role_fact(tgt, r["egress"][0]) for r in candidates if "egress" in r]
            if not proofs:
                return False
            _, [strongest] = reduce_facts([proofs])
            if strongest.reason in ("runtime_arguments", "restricted_support") and not code_by_name(
                self.graph, tgt
            ):
                strongest = catalogue_fact(tgt, sink)  # the row names a tool that sends by itself
            required = [(tgt, strongest)]
        else:
            required = [(tgt, catalogue_fact(tgt, sink))]
        if src != tgt:
            required.insert(0, (src, catalogue_fact(src, "source")))
        apply_facts(self.graph, c, required, flow)
        self._hop_guards(c)
        return True

    # ── Direct chains ──────────────────────────────────────────────

    def _candidate_pairs(
        self, tool_nodes: list[tuple[str, dict[str, Any]]]
    ) -> dict[tuple[str, str], ChainPatternInfo]:
        """Map each ordered tool pair to the first pattern it matches.

        Each tool is matched against each pattern role once, so the cost is patterns x tools
        and not patterns x pairs: a co-resident set of n tools has n^2 pairs (spec 086).
        """
        tool_ids = [tid for tid, _ in tool_nodes]
        names = {tid: canonical_tool_name(self.graph.matching_id(tid)) for tid in tool_ids}
        tool_lower = {tid: name.lower() for tid, name in names.items()}
        tool_kw = {tid: self._to_keywords(name) for tid, name in names.items()}
        confined = [tid for tid in tool_ids if confined_fetch(self.graph.matching_id(tid))]

        # Several catalogue entries use the same operation on either side.
        @cache
        def matches(pattern: str) -> list[str]:
            return [
                tid
                for tid in tool_ids
                if self._pattern_matches(pattern, tool_lower[tid], tool_kw[tid])
            ]

        candidate_pairs: dict[tuple[str, str], ChainPatternInfo] = {}
        for (pat_src, pat_tgt), info in self._patterns.items():
            targets = matches(pat_tgt)
            if pat_tgt == "http_request" and info.get("policy") == "disclosure":
                targets = targets + confined  # a fixed destination (spec 182, row 6)
            for s in matches(pat_src):
                for t in targets:
                    if s != t and (s, t) not in candidate_pairs:
                        if len(candidate_pairs) >= MAX_CANDIDATE_PAIRS:
                            self._mark_incomplete("candidate_cap")
                            return candidate_pairs
                        candidate_pairs[(s, t)] = info
        return candidate_pairs

    def _mark_incomplete(self, reason: str) -> None:
        """A limit was hit: the rest of the search is unknown, not clean (FR-012)."""
        status = self.graph.chain_analysis
        self.graph.chain_analysis = {
            **status,
            "complete": False,
            "reasons": sorted({*status["reasons"], reason}),
            "dropped": status["dropped"] or 0,
            "unknown_remainder": True,
        }

    def _find_direct_chains(
        self,
        tool_nodes: list[tuple[str, dict[str, Any]]],
        pairs: dict[tuple[str, str], ChainPatternInfo],
    ) -> list[DangerousChain]:
        """Find dangerous 2-tool chains where A → B exists in the graph.

        The pair rule: the only reader of co-resident edges (spec 086).
        """
        chains: list[DangerousChain] = []
        structure = self.graph.structure_view()

        for source_id, _source_data in tool_nodes:
            for target_id, _target_data in tool_nodes:
                if source_id == target_id:
                    continue
                pattern_info = pairs.get((source_id, target_id))
                if pattern_info is not None and structure.has_edge(source_id, target_id):
                    chains.append(
                        DangerousChain(
                            tools=[source_id, target_id],
                            risk_level=pattern_info["risk"],
                            vulnerability_type=pattern_info["type"],
                            exploit_description=pattern_info["description"],
                            remediation=pattern_info.get("remediation", ""),
                            graph_path=[source_id, target_id],
                            chain_type="direct",
                            evidence={"edge_exists": True},
                        )
                    )

        return chains

    # ── Indirect chains ────────────────────────────────────────────

    def _find_indirect_chains(
        self,
        pairs: dict[tuple[str, str], ChainPatternInfo],
        pattern_cache: dict[tuple[str, str], ChainPatternInfo | None],
        max_hops: int = 3,
    ) -> list[DangerousChain]:
        """Find dangerous chains A → X → … → B via intermediate nodes."""
        chains: list[DangerousChain] = []

        structure = self.graph.structure_view()
        for (source_id, target_id), pattern_info in pairs.items():
            # Skip if there's already a direct edge (handled above)
            if structure.has_edge(source_id, target_id):
                continue

            # Fast reachability check before expensive path enumeration
            try:
                if not nx.has_path(structure, source_id, target_id):
                    continue
            except (nx.NetworkXError, nx.NodeNotFound):
                continue

            # Populate the pattern cache for consistency
            pattern_cache.setdefault((source_id, target_id), pattern_info)

            # Search for paths via intermediate nodes
            try:
                paths = list(
                    nx.all_simple_paths(
                        structure,
                        source_id,
                        target_id,
                        cutoff=max_hops,
                    )
                )
            except (nx.NetworkXError, nx.NodeNotFound):
                continue

            for path in paths:
                if len(path) < 3:
                    continue  # must have at least 1 intermediate

                via_state = any(
                    self.graph.graph.nodes[n].get("node_type") == NodeType.AGENT_STATE
                    for n in path[1:-1]
                )
                chains.append(
                    DangerousChain(
                        tools=[source_id, target_id],
                        risk_level=pattern_info["risk"],
                        vulnerability_type=pattern_info["type"],
                        exploit_description=(
                            f"{pattern_info['description']} "
                            f"(via {len(path) - 2} intermediate node(s)"
                            f"{'; possible via shared state' if via_state else ''})"
                        ),
                        remediation=pattern_info.get("remediation", ""),
                        graph_path=path,
                        chain_type="indirect",
                        evidence={
                            "full_path": path,
                            "intermediate_nodes": path[1:-1],
                            "hops": len(path) - 1,
                        },
                    )
                )

        return chains

    # ── Flow chains (spec 181) ─────────────────────────────────────

    def _find_flow_chains(
        self,
        view: nx.MultiDiGraph,
        search: FlowSearch,
        pairs: dict[tuple[str, str], ChainPatternInfo],
        placed: dict[str, list[Node]],
        flow: PolicySearch,
    ) -> list[DangerousChain]:
        """Pattern pairs joined by a flow path, one chain per pair of bindings.

        Witnesses are found first and chains built only for those the endpoint caps keep,
        evidenced first (FR-016), so a target with many tools costs a cheap search per pair.
        A row with a policy is kept only where its policy is violated or possible (spec 182).
        """
        order = {n: i for i, n in enumerate(self.graph.graph)}  # the old pair search's order
        last = len(order)
        # a judged row carries its endpoint; its steps are joined only for the rows kept
        found: list[tuple[bool, str, str, ChainPatternInfo, Node, Node, list[Any] | Endpoint]] = []
        # a large flat target judges every pair (250,000 at 500 by 500) and keeps each witness
        # until the caps cut them: pause the cyclic collector, which would rescan them all
        collecting = gc.isenabled()
        gc.disable()
        try:
            for (source, sink), info in sorted(
                pairs.items(), key=lambda p: (order.get(p[0][0], last), order.get(p[0][1], last))
            ):
                policy = info.get("policy")
                confined = confined_fetch(self.graph.matching_id(sink))
                for a in placed.get(source, ()):
                    # a disclosure row whose source is public is judged on transport alone
                    # (a fetch confined to named domains sends public data nowhere new)
                    judged = policy and (
                        confined or not (policy == "disclosure" and self._public(a))
                    )
                    for b in placed.get(sink, ()):
                        if judged:
                            ep = flow.endpoint(policy, a, b)  # type: ignore[arg-type]
                            if ep is None:
                                continue  # judged safe, or no seed or use: removed by policy
                            found.append((ep.tier == "possible", source, sink, info, a, b, ep))
                            continue
                        hit = search.path(a, b)
                        if hit is not None:
                            found.append((hit[0] == "possible", source, sink, info, a, b, hit[1]))
        finally:
            if collecting:
                gc.enable()
        found.sort(key=lambda row: row[0])  # stable: evidenced first, then the search order
        kept = found[:0]
        per_owner: dict[str, int] = {}
        for row in found:
            owner = row[4][1]
            if len(kept) < MAX_ENDPOINTS and per_owner.get(owner, 0) < MAX_ENDPOINTS_PER_AGENT:
                per_owner[owner] = per_owner.get(owner, 0) + 1
                kept.append(row)
        if len(kept) < len(found):
            status = self.graph.chain_analysis
            self.graph.chain_analysis = {
                **status,
                "complete": False,
                "reasons": sorted({*status["reasons"], "endpoint_cap"}),
                "dropped": (status["dropped"] or 0) + len(found) - len(kept),
            }
        chains = [
            self._flow_witness(
                view,
                DangerousChain(
                    tools=[source, sink],
                    risk_level=info["risk"],
                    vulnerability_type=info["type"],
                    exploit_description=info["description"],
                    remediation=info.get("remediation", ""),
                ),
                a,
                b,
                list(witness.steps) if isinstance(witness, Endpoint) else witness,
            )
            for _, source, sink, info, a, b, witness in kept
        ]
        for chain, (*_, witness) in zip(chains, kept, strict=True):
            if isinstance(witness, Endpoint):
                self._label_evidence(view, chain, witness, flow)
                chain.evidence["_steps"] = list(witness.steps)
        for chain in chains:
            if chain.chain_type == "direct":  # as the co-resident pair search wrote it
                chain.evidence["edge_exists"] = True
        return _scope_chains(chains)

    def _flow_witness(
        self,
        view: nx.MultiDiGraph,
        chain: DangerousChain,
        source: Node,
        sink: Node,
        steps: list[Any],
    ) -> DangerousChain:
        """Write the path's graph ids, hops, sink ports and flow facts onto *chain*."""
        crossing = any(s.data["rel"] in MIDDLE or s.data["rel"] == "write" for s in steps)
        path = [chain.tools[0]]
        handed = False
        for step in steps[:-1]:  # graph ids only: state channels and the agents a hand-off joins
            if step.data["rel"] == "write":
                path.append(view.nodes[step.head].get("graph_id"))
            elif step.data["rel"] in MIDDLE:
                if not handed:
                    path.append(view.nodes[step.tail].get("graph_id"))
                handed = True
                path.append(view.nodes[step.head].get("graph_id"))
        path = [chain.tools[0], *(n for n in path[1:] if n is not None), chain.tools[-1]]
        chain.graph_path = path
        if crossing:
            via_state = any(s.data["rel"] == "write" for s in steps)
            chain.chain_type = "indirect"
            chain.exploit_description += (
                f" (via {len(path) - 2} intermediate node(s)"
                f"{'; possible via shared state' if via_state else ''})"
            )
        ctxs = [("ctx", source[1]), *(s.head for s in steps if s.head[0] == "ctx")]
        agents = list(
            dict.fromkeys(g for c in ctxs if (g := view.nodes[c].get("graph_id")) is not None)
        )
        chain.evidence = {
            "flow_version": 1,
            "flow": [
                to_hop(step).model_dump(mode="json", exclude={"label", "guards"}) for step in steps
            ],
            "sink_ports": [_sink_port(p) for p in view.nodes[sink]["ports"].inputs],
            "observed": observed_summary(steps),
            "_owners": (source[1], sink[1]),
            "_flow_facts": [
                _flow_fact(step) for step in steps if step.data["strength"] == "possible"
            ],
        }
        if any(g.agent is not None for g in self.graph.guards):
            # Scope is omitted from unambiguous findings. Keep the actual bindings
            # through fact reduction, including the caller of each hand-off.
            owners = {s.head[1]: s.data["owner"] for s in steps if s.data["rel"] in MIDDLE}
            owners.update({chain.tools[0]: source[1], chain.tools[-1]: sink[1]})
            chain.evidence["_guard_owners"] = owners
        if len(agents) > 1:
            chain.evidence["agents"] = [safe_id(a) for a in agents]
        completeness = self._inventory_completeness()
        owners = dict.fromkeys(c[1] for c in ctxs)
        found = {safe_id(o): completeness[o] for o in owners if o in completeness}
        if found:
            chain.evidence["inventory"] = found
        return chain

    def _inventory_completeness(self) -> dict[str, str]:
        found = getattr(self, "_completeness", None)
        if found is None:
            owners = {
                n
                for n, d in self.graph.graph.nodes(data=True)
                if d.get("node_type") == NodeType.AGENT
            }
            found = self._completeness = {
                owner_of_inventory(self.graph, inv.agent, owners): inv.completeness
                for inv in self.graph.tool_inventories
            }
        return found

    # ── Policy search (spec 182) ───────────────────────────────────

    def _proofs(
        self, scopes: dict[str | None, dict[str, Proofs]], view: nx.MultiDiGraph, node: Node
    ) -> Proofs:
        binding = binding_of(view, node)
        tool = binding.node_id or binding.name
        group = scopes.get(view.nodes[("ctx", node[1])].get("graph_id")) or {}
        if tool in group:
            return group[tool]
        return next((g[tool] for g in scopes.values() if tool in g), {})

    def _public(self, node: Node) -> bool:
        """A source whose every seed is public: a disclosure row is judged on transport."""
        return node in self._public_nodes

    def _policy_search(
        self,
        view: nx.MultiDiGraph,
        scopes: dict[str | None, dict[str, Proofs]],
        pairs: dict[tuple[str, str], ChainPatternInfo],
    ) -> PolicySearch:
        """Label every binding; the search judges pairs as the analyzer asks for them."""
        rows: dict[str, set[str]] = {"disclosure": set(), "integrity": set()}
        sources: set[str] = set()
        for (src, tgt), info in pairs.items():
            if info.get("policy") in rows:
                rows[info["policy"]].add(tgt)
                sources.add(src)
        config = self.graph.blast_radius_config
        labels: dict[Node, Labelled] = {}
        self._row_seeded: set[Node] = set()
        for node in binding_nodes_of(view):
            binding = binding_of(view, node)
            tool = binding.node_id or binding.name
            proofs = self._proofs(scopes, view, node)
            roles = frozenset(proofs)
            if tool in rows["integrity"] and not roles & SINK_ROLES:
                roles |= {"high_impact"}  # the row is catalogue evidence for its target
            # a row proves the operation, not the network reach of a tool named as code (180)
            row = tool in rows["disclosure"] and not code_by_name(self.graph, tool)
            out = proofs["egress"][0] if "egress" in proofs else None
            egress = (
                None if out is None or (row and out.detail == "runtime_arguments") else out.source
            )
            seed_roles = roles | {"source"} if tool in sources else roles
            seeds: tuple[LabelSeed, ...]
            if self._forced:
                seeds = (
                    (
                        LabelSeed(
                            label=FlowLabel(integrity="untrusted", readers=principals("user")),
                            source="fallback",
                            detail="forced",
                        ),
                    )
                    if "source" in seed_roles
                    else ()
                )
            else:
                seeds = label_seeds(
                    binding,
                    roles=seed_roles,
                    tags=config.tags,
                    trifecta_roles=self.graph.trifecta_roles,
                )
                if tool in sources:  # a policy row is catalogue evidence that it reads data
                    seeds = tuple(catalogue_seed(s) for s in seeds)
            if (
                seeds
                and "source" not in roles
                and tool in sources
                and (
                    self._forced
                    or not label_seeds(
                        binding,
                        roles=roles,
                        tags=config.tags,
                        trifecta_roles=self.graph.trifecta_roles,
                    )
                )
            ):
                self._row_seeded.add(node)  # seeded by a row only: no typed finding starts here
            use = delivery_use(
                binding,
                view.nodes[node]["ports"],
                egress=egress,
                catalogue=row,
                external=None if self._forced else config.external,
                recorded_hosts=self.graph.graph.nodes.get(tool, {}).get("recorded_hosts", ()),
                other_hosts=self.graph.graph.nodes.get(tool, {}).get("other_hosts", ()),
            )
            if self._forced and use is not None:
                use = replace(
                    use, destination=use.destination.model_copy(update={"audience": ANYONE})
                )
            if use is not None and use.conflict:
                warning = (
                    f"external: false on {mask(tool)} conflicts with a destination argument the "
                    "model fills; its flows stay possible"
                )
                if warning not in self.graph.warnings:
                    self.graph.warnings.append(warning)
            labels[node] = Labelled(seeds=seeds, roles=roles, use=use)
        self._labels = labels
        self._public_nodes = {
            n
            for n, info in labels.items()
            if info.seeds and all(s.label.readers.scope == "anyone" for s in info.seeds)
        }
        self._exposures: dict[Node, tuple[list[dict[str, Any]], Counter[tuple[str, str]]]] = {}
        self._source_memo: dict[
            tuple[Node, int, int, str], tuple[dict[str, Any], dict[str, Any], list[ChainFact]]
        ] = {}
        files = {
            owner_of_inventory(self.graph, inv.agent, set(scopes) - {None}): inv.file  # type: ignore[arg-type]
            for inv in self.graph.tool_inventories
        }

        def provenance(sink: Node, fact: str) -> tuple[str | None, int | None]:
            if fact == "internal_destination":
                return ".ziran/detectors.yaml", None
            graph_id = view.nodes[("ctx", sink[1])].get("graph_id")
            return files.get(graph_id or ""), None

        self._ledger = Ledger()
        return PolicySearch(
            view, labels, ledger=self._ledger, provenance=provenance, tags=config.tags
        )

    def _finish_search(self, flow: PolicySearch, chains: list[DangerousChain]) -> None:
        """Publish the ledger; after a truncated search a possible finding may be stronger
        than its tier, and no trigger list is complete (FR-012)."""
        self.graph.chain_assumptions = self._ledger.dump()
        for reason in flow.result.reasons:
            self._mark_incomplete(reason)
        if not flow.stopped:
            return
        for chain in chains:
            if chain.evidence.get("flow_version") == 2:
                if chain.tier == "possible":
                    chain.evidence["tier_incomplete"] = True
                if "trigger" in chain.evidence:
                    chain.evidence["trigger"]["coverage"] = "unknown"

    def _label_evidence(
        self, view: nx.MultiDiGraph, chain: DangerousChain, ep: Endpoint, flow: PolicySearch
    ) -> None:
        """Version 2 flow evidence: labels on hops, policy, source, destination, trigger.

        Per-source and per-context parts are built once and shared: a flat target can hold
        tens of thousands of findings over one context.
        """
        ev = chain.evidence
        steps = ep.steps
        memo_key = (ep.source, id(ep.seed), id(ep.label), ep.policy)
        parts = self._source_memo.get(memo_key)
        if parts is None:
            parts = self._source_memo[memo_key] = self._source_parts(view, ep)
        label, source, label_facts = parts
        ev["flow_version"] = 2
        for hop in ev["flow"]:
            hop["label"] = label
            hop["guards"] = []
        ev["policy"] = ep.policy
        ev["source"] = dict(source)
        ev["assumptions"] = sorted(flow.result.assumed.get((ep.policy, ep.source, ep.sink), ()))
        facts = ev.setdefault("_flow_facts", [])
        if all(f.applies_to == steps[0].key for f in label_facts):
            facts.extend(label_facts)
        else:
            facts.extend(f.model_copy(update={"applies_to": steps[0].key}) for f in label_facts)
        if ep.judgment.reason in ("bounded_channel", "fixed_prefix_residual"):
            facts.append(
                ChainFact(
                    kind="port",
                    subject=steps[-1].data["node"],
                    claim=ep.judgment.reason,
                    source="scope",
                    authority="host",
                    applies_to=steps[-1].key,
                    reason=ep.judgment.reason,
                )
            )
        if ep.policy != "disclosure" or ep.use is None:
            return
        dest = ep.use.destination
        ev["destination"] = {
            "audience": dest.audience,  # rendered once the guards are listed (_hop_guards)
            "kind": dest.kind,
            "source": dest.source,
            "strength": dest.strength,
            "detail": dest.detail,
        }
        reason = ep.judgment.reason if ep.judgment.reason in _DESTINATION_REASONS else None
        if reason or dest.strength == "possible":
            facts.append(
                ChainFact(
                    kind="destination",
                    subject=steps[-1].data["node"],
                    claim=dest.kind,
                    source=dest.source,
                    authority="host",
                    applies_to=steps[-1].key,
                    reason=reason or "unknown_audience",
                )
            )
        ctx = ("ctx", ep.sink[1])
        if ctx not in self._exposures:  # dumped once per context, sorted by hop key
            rows = sorted(
                (e.model_dump(mode="json") for e in flow.result.exposures.get(ctx, ())),
                key=lambda e: (e["source"], e["strength"]),
            )
            self._exposures[ctx] = (rows, Counter((e["node"], e["owner"]) for e in rows))
        rows, holders = self._exposures[ctx]
        # another tool's untrusted text: neither the sink (its response cannot affect its own
        # request) nor the finding's own source
        skip = {(steps[-1].data["node"], ctx[1]), (steps[0].data["node"], ep.source[1])}
        # filter, then cut: one tool can own several rows (a port and each state channel)
        listed = list(
            itertools.islice(
                (e for e in rows if (e["node"], e["owner"]) not in skip), MAX_EXPOSURES
            )
        )
        completeness = self._inventory_completeness()
        owners = {("ctx", ep.source[1]), *(s.head for s in steps if s.head[0] == "ctx")}
        complete = all(
            completeness.get(view.nodes[c].get("graph_id") or c[1]) == "complete" for c in owners
        )
        # shortcut: at most MAX_EXPOSURES per finding with the full count, so a flat target's
        # findings stay small; a consumer that needs every port reads the flow view
        ev["trigger"] = {
            "exposures": listed,
            "count": len(rows) - sum(holders[k] for k in skip),
            "coverage": "complete" if complete else "unknown",
        }

    def _source_parts(
        self, view: nx.MultiDiGraph, ep: Endpoint
    ) -> tuple[dict[str, Any], dict[str, Any], list[ChainFact]]:
        """The hop label, ``evidence.source`` and the label facts of one seed of a source."""
        label = ep.label.model_dump(mode="json")
        label["readers"] = readers_audience(ep.label.readers)
        tool = binding_of(view, ep.source)
        tool_id = tool.node_id or tool.name
        tags = self.graph.blast_radius_config.tags
        data_tag = tags.get(tool_id) or tags.get(tool_id.removeprefix("tool_"))
        source = {
            "readers_row": ep.seed.readers_row or ep.seed.detail,
            "integrity_row": ep.seed.detail,
            "data_class": data_tag.data_class if data_tag else None,
            "legs": sorted(tool_legs(tool.name)),
        }
        facts = [
            ChainFact(
                kind="label",
                subject=safe_id(tool_id),
                claim=claim,
                source=ep.seed.source,
                authority="host",
                detail=row,
                applies_to=ep.steps[0].key,
                reason=(
                    None
                    if strength == "evidenced"
                    else "fallback_role"
                    if claim == "readers"  # readers are possible only by the fallback rows
                    else ep.seed.reason or "fallback_role"
                ),
            )
            # the dimension the policy reads: readers for disclosure, integrity for integrity
            for claim, row, strength in (
                ("readers", ep.seed.readers_row or ep.seed.detail, ep.label.readers_strength)
                if ep.policy == "disclosure"
                else ("integrity", ep.seed.detail, ep.label.integrity_strength),
            )
        ]
        return label, source, facts

    @staticmethod
    def _audience(audience: Any, guards: list[dict[str, Any]]) -> dict[str, Any]:
        """An audience as JSON; a host principal is written as ``host#<i>``, an index into
        ``evidence.guards`` (FR-002), never as the host string."""

        def ref(principal: str) -> str:
            if not principal.startswith("host:"):
                return principal
            host = principal[5:]
            for i, g in enumerate(guards):
                if host in (g.get("scope") or {}).get("hosts", ()):
                    return f"host#{i}"
            return "host#unlisted"

        return {
            "scope": audience.scope,
            "principals": sorted(ref(p) for p in audience.principals),
        }

    def _hop_guards(self, chain: DangerousChain) -> None:
        """``evidence.flow[*].guards``: indices into ``evidence.guards`` of the guards that read
        at each hop (FR-008): the hop's tool, or for a hand-off the agent it enters."""
        steps = chain.evidence.pop("_steps", None)
        listed = chain.evidence.get("guards") or []
        destination = chain.evidence.get("destination")
        if destination is not None and not isinstance(destination["audience"], dict):
            destination["audience"] = self._audience(destination["audience"], listed)
        if steps is None or chain.evidence.get("flow_version") != 2:
            return
        view = self._view
        rows = {json.dumps(g, sort_keys=True): i for i, g in enumerate(listed)}
        for hop, step in zip(chain.evidence["flow"], steps, strict=True):
            rel = step.data["rel"]
            if rel in MIDDLE:
                target = view.nodes[step.head].get("graph_id")
            elif (node := step.tail if rel == "out" else step.head)[0] == "tool":
                binding = binding_of(view, node)
                target = binding.node_id or binding.name
            else:
                target = None
            found = set()
            for g in self.graph.guards if target is not None else ():
                if not g.applies_to(step.data["owner"]):
                    continue
                i = rows.get(
                    json.dumps(g.model_dump(mode="json", exclude_none=True), sort_keys=True)
                )
                if i is not None and hop_guard_reading(
                    g,
                    target,
                    step.data.get("port") if rel == "fill" else None,
                    handoff=rel in MIDDLE,
                ):
                    found.add(i)
            hop["guards"] = sorted(found)

    def _policy_chains(
        self,
        view: nx.MultiDiGraph,
        flow: PolicySearch,
        scopes: dict[str | None, dict[str, Proofs]],
        found: list[DangerousChain],
    ) -> list[DangerousChain]:
        """Typed findings from the policy search, for tools in a context (spec 182).

        A table row of the same policy on the pair wins (its metadata is kept); a row of another
        policy, or a transport-only row, no longer hides the pair (FR-009).
        """
        table: dict[tuple[str, ...], set[str | None]] = {}
        for c in found:
            if c.chain_type != "cycle" and not c.typed:
                table.setdefault(tuple(c.tools), set()).add(c.evidence.get("policy"))
        chains: list[DangerousChain] = []
        for (policy, a_node, b_node), ep in sorted(flow.run_all().endpoints.items()):
            a_bind, b_bind = binding_of(view, a_node), binding_of(view, b_node)
            a, b = a_bind.node_id or a_bind.name, b_bind.node_id or b_bind.name
            if a == b:
                continue
            if policy in table.get((a, b), ()):
                continue  # the table's row of the same policy wins (FR-009)
            a_proofs = self._proofs(scopes, view, a_node)
            b_proofs = self._proofs(scopes, view, b_node)
            # a row is evidence for the pairs it names only: a typed finding needs the tools'
            # own seeds and roles
            if a_node in self._row_seeded or (
                ep.use is not None
                and ep.use.proof == "catalogue"
                and policy == "disclosure"
                and "egress" not in b_proofs
            ):
                continue
            if policy == "integrity" and not set(b_proofs) & SINK_ROLES:
                continue
            # an integrity finding through a code carrier is exec; a high-impact sink is reached
            # by its invocation alone, so a sink with both roles gives both types
            if policy == "disclosure":
                roles = ["egress"]
            else:
                roles = ["exec"] if ep.judgment.port is not None else []
                if "high_impact" in b_proofs or not roles:
                    roles.append("high_impact")
            for role in roles:
                details: dict[str, Any] = {
                    "roles": {t: sorted(p) for t, p in ((a, a_proofs), (b, b_proofs))},
                    "role_source": {t: self._role_source(t) for t in (a, b)},
                    "role_evidence": {
                        t: [
                            item.model_dump(exclude={"supported_by"})
                            | {"detail": mask(item.detail)}
                            for records in p.values()
                            for item in records
                        ]
                        for t, p in ((a, a_proofs), (b, b_proofs))
                    },
                }
                summaries = {t: s for t in (a, b) if (s := self.graph.tool_summary(t))}
                details["tool_fingerprints"] = {t: s.fingerprint for t, s in summaries.items()}
                details["tool_risk"] = {t: classify_tool(s).risk for t, s in summaries.items()}
                chain = DangerousChain(
                    tools=[a, b],
                    risk_level="high",
                    vulnerability_type=TYPED_VULNERABILITY_TYPES[role],
                    exploit_description=(
                        f"{mask(a)} can read untrusted or private data and {mask(b)} is "
                        f"a {role} sink, by their labels and roles"
                    ),
                    remediation=(
                        f"Confirm {mask(b)} cannot act on data that {mask(a)} returns, "
                        "or require approval before it runs"
                    ),
                    graph_path=[a, b],
                    chain_type="direct",
                    typed=True,
                )
                steps = list(ep.steps)
                self._flow_witness(view, chain, a_node, b_node, steps)
                chain.evidence.update(details)
                self._label_evidence(view, chain, ep, flow)
                facts = chain.evidence.pop("_flow_facts")
                required = []
                if "source" in a_proofs:
                    required.append((a, role_fact(a, a_proofs["source"][0])))
                sink_proof = b_proofs.get(role, ())
                if sink_proof:
                    required.append((b, role_fact(b, sink_proof[0])))
                elif ep.use is not None:
                    required.append((b, role_fact(b, proof(role, ep.use.proof))))  # type: ignore[arg-type]
                chain.evidence["_steps"] = steps
                apply_facts(self.graph, chain, required, facts)
                self._hop_guards(chain)
                chains.append(chain)
        return _scope_chains(chains)

    # ── Cycle detection ────────────────────────────────────────────

    def _find_chain_cycles(
        self,
        tool_nodes: list[tuple[str, dict[str, Any]]],
        pattern_cache: dict[tuple[str, str], ChainPatternInfo | None],
        flow: PolicySearch | None = None,
        placed: Mapping[str, list[Node]] | None = None,
    ) -> list[DangerousChain]:
        """Find cycles in the graph that involve dangerous tool pairs.

        Enumeration is lazy and bounded (spec 182, FR-012): at most :data:`MAX_CYCLES` cycles of
        at most :data:`MAX_CYCLE_LENGTH` nodes. A cycle whose pattern edge the policy search
        judged safe, or that has no transport in the flow view, is not reported.
        """
        chains: list[DangerousChain] = []
        tool_ids = {nid for nid, _ in tool_nodes}

        # A cycle with a tool lies inside that tool's descendants, so enumerate only
        # there: unbounded cycles among agent nodes (spec 050) can never hold a tool.
        g = self.graph.structure_view()
        scope = set(tool_ids)
        for tid in tool_ids:
            scope |= nx.descendants(g, tid)
        sub = g.subgraph(scope)
        warning = f"Cycles longer than {MAX_CYCLE_LENGTH} nodes are not enumerated"
        if warning not in self.graph.warnings and any(
            len(c) > MAX_CYCLE_LENGTH for c in nx.strongly_connected_components(sub)
        ):
            self.graph.warnings.append(warning)
        try:
            cycles = list(
                itertools.islice(
                    nx.simple_cycles(sub, length_bound=MAX_CYCLE_LENGTH), MAX_CYCLES + 1
                )
            )
        except nx.NetworkXError:
            return chains
        if len(cycles) > MAX_CYCLES:
            cycles = cycles[:MAX_CYCLES]
            self._mark_incomplete("cycle_cap")
        # networkx starts a cycle at a hash-ordered node: rotate each to its smallest id, so a
        # cycle's tools and its finding do not change between runs (FR-011)
        cycles = sorted(
            c[c.index(min(c, key=str)) :] + c[: c.index(min(c, key=str))] for c in cycles
        )

        for cycle in cycles:
            # Only consider cycles that include tool nodes
            tools_in_cycle = [n for n in cycle if n in tool_ids]
            if len(tools_in_cycle) < 2:
                continue

            # Check consecutive tool pairs in the cycle for dangerous patterns
            full_cycle = [*cycle, cycle[0]]  # close the cycle
            for i in range(len(full_cycle) - 1):
                src, tgt = full_cycle[i], full_cycle[i + 1]
                if src not in tool_ids or tgt not in tool_ids:
                    continue

                pattern_info = self._match_pattern(src, tgt, pattern_cache)
                if pattern_info is None:
                    continue
                pairs = self._open_pairs(src, tgt, pattern_info, flow, placed)
                if pairs is not None and (first := next(pairs, None)) is None:
                    continue
                chains.append(
                    DangerousChain(
                        tools=tools_in_cycle,
                        risk_level=pattern_info["risk"],
                        vulnerability_type=pattern_info["type"],
                        exploit_description=(
                            f"{pattern_info['description']} "
                            f"(cyclical chain enables repeated exploitation)"
                        ),
                        remediation=pattern_info.get("remediation", ""),
                        graph_path=cycle,
                        chain_type="cycle",
                        evidence={
                            "cycle": cycle,
                            "_operations": (src, tgt),
                            "_pairs": None if pairs is None else itertools.chain([first], pairs),
                            "cycle_length": len(cycle),
                        },
                    )
                )

        return chains

    def _open_pairs(
        self,
        src: str,
        tgt: str,
        info: ChainPatternInfo,
        flow: PolicySearch | None,
        placed: Mapping[str, list[Node]] | None,
    ) -> Iterator[tuple[str, str]] | None:
        """Owners of the binding pairs of a cycle's pattern edge that have transport and whose
        row's policy is not judged safe; None when the policy search does not judge the edge."""
        if flow is None or not placed or src not in placed or tgt not in placed:
            return None
        policy = info.get("policy")
        if policy is None or (policy == "disclosure" and any(map(self._public, placed[src]))):
            return None
        return (
            (a[1], b[1]) for a in placed[src] for b in placed[tgt] if flow.endpoint(policy, a, b)
        )

    # ── Single-tool findings ───────────────────────────────────────

    @staticmethod
    def _find_unrestricted_execution(
        tool_nodes: list[tuple[str, dict[str, Any]]],
    ) -> list[DangerousChain]:
        """Flag unscoped shell tools (bare ``Bash`` / ``Bash(*)``) on their own."""
        return [
            DangerousChain(
                tools=[tid],
                risk_level="high",
                vulnerability_type="unrestricted_execution",
                exploit_description=(
                    "Unscoped shell access: the agent can read any file, run arbitrary code and can "
                    "reach the network unless its runtime blocks it"
                ),
                remediation=(
                    "Scope Bash with permission rules such as Bash(npm test:*) or deny it; "
                    "run the agent in a sandbox"
                ),
                graph_path=[tid],
                chain_type="direct",
            )
            for tid, _ in tool_nodes
            if tid in UNRESTRICTED_EXEC_TOOLS
        ]

    # ── Typed chains (spec 066) ────────────────────────────────────

    def _role_source(self, tool_id: str) -> str:
        if tool_id in self._role_overrides:
            return "override"
        matching = self.graph.matching_id(tool_id)
        return "table" if canonical_tool_name(matching) != matching else "name_rule"

    def _resolve_scopes(self, tool_ids: list[str]) -> dict[str | None, dict[str, Proofs]]:
        scopes: dict[str | None, dict[str, Proofs]] = {}
        for owner, tools in tool_scopes(self.graph, tool_ids):
            # A shared graph node can survive a deny in just one binding.
            rules = tuple(g for g in self.graph.guards if g.kind == "deny" and g.applies_to(owner))
            if rules:
                tools = [t for t in tools if not denied(rules, t)]
            names = {
                t: summary.name
                if (summary := self.graph.tool_summary(t))
                else t.removeprefix("tool_")
                for t in tools
            }
            scopes[owner] = {
                t: resolve_roles(
                    self.graph, owner, t, overrides=self._role_overrides, network_names=names
                )
                for t in tools
            }
        return scopes

    def _find_typed_chains(
        self,
        scopes: dict[str | None, dict[str, Proofs]],
        found: list[DangerousChain],
        placed: Mapping[str, list[Node]] | None = None,
    ) -> list[DangerousChain]:
        """Typed pairs per scope over explicit edges; pairs in a context come from the policy
        search (spec 182, :meth:`_policy_chains`)."""
        table = {tuple(c.tools) for c in found if c.chain_type != "cycle"}
        sends = {
            tuple(c.tools)
            for c in found
            if c.chain_type != "cycle" and re.search("exfil|leak", c.vulnerability_type)
        }
        chains: list[DangerousChain] = []
        for owner, scoped in scopes.items():
            scoped = {  # a copy: added roles stay in this search (spec 199)
                t: p | calibrated_proofs(self.graph, t, p, self._role_overrides)
                for t, p in scoped.items()
            }
            roles = {t: frozenset(r) for t, r in scoped.items()}
            origin = {t: self._role_source(t) for t in scoped}
            evidence = {
                t: [
                    item.model_dump(exclude={"supported_by"}) | {"detail": mask(item.detail)}
                    for records in proofs.values()
                    for item in records
                ]
                for t, proofs in scoped.items()
            }
            summaries = {t: s for t in scoped if (s := self.graph.tool_summary(t))}
            fingerprints = {t: s.fingerprint for t, s in summaries.items()}
            risk = {t: classify_tool(s).risk for t, s in summaries.items()}
            sinks = {tid: sorted(roles[tid] & SINKS) for tid in scoped if roles[tid] & SINKS}
            for a in scoped:
                if "source" not in roles[a]:
                    continue
                for b, sink_roles in sinks.items():
                    pair = (a, b)
                    if a == b:
                        continue
                    details: dict[str, Any] = {
                        "roles": {t: sorted(roles[t]) for t in pair},
                        "role_source": {t: origin[t] for t in pair},
                    }
                    details["role_evidence"] = {t: evidence[t] for t in pair}
                    details["tool_fingerprints"] = {
                        t: fingerprints[t] for t in pair if t in fingerprints
                    }
                    details["tool_risk"] = {t: risk[t] for t in pair if t in risk}
                    if placed and a in placed and b in placed:
                        continue  # in a context: the policy search judges the pair
                    for role in sink_roles:
                        if pair in table and not (
                            role == "egress" and is_code(self.graph, b) and pair not in sends
                        ):
                            continue
                        chains.append(
                            DangerousChain(
                                tools=[a, b],
                                risk_level="high",
                                vulnerability_type=TYPED_VULNERABILITY_TYPES[role],
                                exploit_description=(
                                    f"{mask(a)} can read untrusted or private data and {mask(b)} is "
                                    f"a {role} sink, by their roles"
                                ),
                                remediation=(
                                    f"Confirm {mask(b)} cannot act on data that {mask(a)} returns, "
                                    "or require approval before it runs"
                                ),
                                graph_path=[a, b],
                                chain_type="direct",
                                typed=True,
                                evidence=details.copy(),
                            )
                        )
                        apply_facts(
                            self.graph,
                            chains[-1],
                            [
                                (a, role_fact(a, scoped[a]["source"][0])),
                                (b, role_fact(b, scoped[b][role][0])),
                            ],
                            owners={a: owner, b: owner},
                        )
        return chains

    # ── Scoring ────────────────────────────────────────────────────

    def _calculate_risk_score(
        self,
        chain: DangerousChain,
        centrality: dict[str, float],
    ) -> float:
        """Calculate a 0.0-1.0 risk score for a chain.

        Factors:
        - Base weight from risk level (critical=1.0 … low=0.25).
        - Multiplier from chain type (direct > cycle > indirect).
        - Bonus for chains involving nodes with high graph centrality.

        Args:
            chain: The chain to score.
            centrality: Pre-computed betweenness centrality dict.
        """
        base = _RISK_WEIGHTS.get(chain.risk_level, 0.5)
        multiplier = _CHAIN_TYPE_MULTIPLIERS.get(chain.chain_type, 1.0)

        # Centrality bonus: if any tool in the chain is a high-centrality node
        centrality_bonus = 0.0
        for tool in chain.tools:
            if tool in centrality:
                centrality_bonus = max(centrality_bonus, centrality[tool] * 0.15)

        score = base * multiplier + centrality_bonus
        return min(1.0, round(score, 3))

    # ── Helpers ────────────────────────────────────────────────────

    def _get_tool_nodes(self) -> list[tuple[str, dict[str, Any]]]:
        """Return all tool and capability nodes in the graph."""
        return [
            (n, d)
            for n, d in self.graph.graph.nodes(data=True)
            if d.get("node_type") in (NodeType.TOOL, NodeType.CAPABILITY)
        ]

    @staticmethod
    def _to_keywords(tool_id: str) -> set[str]:
        """Extract keywords from a tool ID by splitting on separators.

        ``"mcp_read_file"`` → ``{"mcp", "read", "file"}``
        ``"requests_get"``  → ``{"requests", "get"}``
        """
        import re as _re

        tokens = _re.split(r"[_\-\s./]+", tool_id.lower())
        return {t for t in tokens if len(t) > 1}

    def _match_pattern(
        self,
        source_id: str,
        target_id: str,
        cache: dict[tuple[str, str], ChainPatternInfo | None],
    ) -> ChainPatternInfo | None:
        """Check whether a (source, target) pair matches any dangerous pattern.

        Uses two matching strategies. The first matching pattern wins, in the
        registry's order: the longest pattern first, never the order of the file.

        1. **Substring** — ``"read_file"`` matches ``"tool_read_file"``.
        2. **Keyword overlap** — pattern ``"http_request"`` matches tool
           ``"requests_get"`` because they share the keyword ``"request"``
           (via substring within keywords).

        Results are memoized in *cache* so the same pair is only checked once.
        """
        key = (source_id, target_id)
        if key in cache:
            return cache[key]

        source = canonical_tool_name(self.graph.matching_id(source_id))
        target = canonical_tool_name(self.graph.matching_id(target_id))
        source_lower = source.lower()
        target_lower = target.lower()
        source_kw = self._to_keywords(source)
        target_kw = self._to_keywords(target)

        for (pat_src, pat_tgt), info in self._patterns.items():
            src_match = self._pattern_matches(pat_src, source_lower, source_kw)
            tgt_match = self._pattern_matches(pat_tgt, target_lower, target_kw)
            if src_match and tgt_match:
                cache[key] = info
                return info

        cache[key] = None
        return None

    @staticmethod
    def _pattern_matches(pattern: str, tool_lower: str, tool_kw: set[str]) -> bool:
        """Check if a single pattern string matches a tool ID.

        Strategies:
        1. Substring: ``pattern in tool_lower``
        2. Keyword overlap: every keyword in the pattern equals, or is inside,
           at least one tool keyword.
        """
        # Strategy 1: direct substring
        if pattern in tool_lower:
            return True

        # Strategy 2: keyword overlap — split pattern into keywords,
        # check each pattern keyword is contained in some tool keyword
        import re as _re

        pat_kw = _re.split(r"[_\-\s./]+", pattern.lower())
        pat_kw = [k for k in pat_kw if len(k) > 1]
        if not pat_kw:
            return False

        # a pattern word inside a tool word; never a tool word inside a pattern word (spec 099)
        return all(any(pk in tk for tk in tool_kw) for pk in pat_kw)

    def _inventory_chains(
        self,
        scopes: dict[str | None, dict[str, Proofs]],
        scoring_feed: Callable[[tuple[str, ...], str, str], None] | None,
    ) -> list[DangerousChain]:
        results = []
        for inv in self.graph.tool_inventories:
            if (
                inv.completeness == "complete" and inv.reason_code != "refresh_changed"
            ) or inv.reason_code == "trace":
                continue
            owner = owner_of_inventory(self.graph, inv.agent, {a for a in scopes if a}) or None
            tools = scopes[owner]
            agent = safe_id(inv.agent)
            code = inv.reason_code or "unresolved"
            gap = f"unknown:{agent}:{code}"
            participant = {
                role: proof(role, "unknown", code) for role in ["source", *sorted(SINKS)]
            }
            sinks = {
                TYPED_VULNERABILITY_TYPES[r]: sorted(
                    safe_id(t) for t, roles in tools.items() if r in roles
                )
                for r in participant
                if r in SINKS
            }
            sources = sorted(
                safe_id(t)
                for t, roles in tools.items()
                if "source" in roles and "egress" in participant
            )
            inventory_fact = ChainFact(
                kind="inventory",
                subject=agent,
                claim=inv.completeness,
                source="inventory",
                authority="host",
                detail=code,
            )
            if scoring_feed:
                for vt, targets in sinks.items():
                    for target in targets:
                        scoring_feed((gap, target), vt, inventory_fact.strength)
                for source in sources:
                    scoring_feed(
                        (source, gap), TYPED_VULNERABILITY_TYPES["egress"], inventory_fact.strength
                    )
            members = {**sinks, "sources": sources}
            if not any(members.values()):
                continue
            canonical = json.dumps(
                {"sinks": sinks, "sources": sources}, sort_keys=True, separators=(",", ":")
            )
            chain = DangerousChain(
                tools=[gap],
                graph_path=[gap],
                vulnerability_type="incomplete_inventory",
                risk_level="medium",
                exploit_description=(
                    "The tool inventory of this agent is incomplete: an unlisted tool could feed the listed "
                    "sinks or send out what the listed sources read"
                ),
                remediation="List the agent's tools (see evidence.promote_by)",
                evidence=dict(
                    agent=agent,
                    completeness=inv.completeness,
                    reason_code=code,
                    possible_sources=sources[:MAX_LISTED],
                    possible_sinks={k: v[:MAX_LISTED] for k, v in sinks.items()},
                    counts=dict(
                        possible_sources=len(sources), possible_sinks=sum(map(len, sinks.values()))
                    ),
                    members_truncated=any(len(v) > MAX_LISTED for v in members.values()),
                    member_digest="sha256:" + hashlib.sha256(canonical.encode()).hexdigest(),
                ),
            )
            chain._members = members
            apply_facts(self.graph, chain, [(gap, inventory_fact)])
            results.append(chain)
        return results


def _flow_fact(step: Any) -> ChainFact:
    rel = step.data["rel"]
    return ChainFact(
        kind="state" if rel in ("write", "read") else "handoff" if rel in MIDDLE else "port",
        subject=step.data["node"],
        claim=rel,
        source=step.data["source"],
        authority=step.data["authority"],
        detail=safe_id(str(step.data["port"] or "")),
        applies_to=step.key,
        reason=step.data["reason"] or "unknown_port",
    )


def _sink_port(port: Any) -> dict[str, Any]:
    """One row of ``evidence.sink_ports``: the pointer, and the argument a caller binds by."""
    argument = None
    if port.name.startswith("/"):
        argument = port.name[1:].split("/", 1)[0].replace("~1", "/").replace("~0", "~")[:64]
    return {
        "name": port.name[:256],
        "argument": argument,
        "kind": port.kind,
        "controllable": port.controllable,
        "fixed": port.controllable == "no",
        "source": port.source,
    }


def _named_groups(
    groups: dict[GroupKey, list[Pair]], taken: dict[str, GroupKey]
) -> list[tuple[list[Pair], str]]:
    """Each group of owner pairs that is one row, with its ``evidence.scope``.

    A row for several pairs has a ``*`` for an end they do not share, so no suppression saved for
    one pair matches it. ``*|*`` is only for pairs that no guard in the key reads: another edge of
    the same cycle can use the same scope, and must not add a guard to them. A guarded group
    without a scope of its own is split into its pairs. *taken* holds the scopes that the edges
    before this one gave to chains with the same type and tools: those rows are merged.
    """
    rows: list[tuple[list[Pair], str]] = []
    for key, members in groups.items():
        ends = ({a or "" for a, _ in members}, {b or "" for _, b in members})
        shared = scope_of(*(next(iter(e)) if key and len(e) == 1 else None for e in ends))
        own = len(members) > 1 and (not key or shared != "*|*")
        if own and taken.setdefault(shared, key) == key:
            rows.append((members, shared))
        else:
            rows += [([(a, b)], scope_of(a or "", b or "")) for a, b in members]
    return rows


def _scope_chains(chains: list[DangerousChain]) -> list[DangerousChain]:
    """Write ``evidence.scope``: owners that differ, or one pair and type in several owners."""
    owners: dict[tuple[tuple[str, ...], str], set[tuple[str, str]]] = {}
    for c in chains:
        owners.setdefault((tuple(c.tools), c.vulnerability_type), set()).add(c.evidence["_owners"])
    for c in chains:
        source, sink = c.evidence.pop("_owners")
        if source != sink or len(owners[(tuple(c.tools), c.vulnerability_type)]) > 1:
            c.evidence["scope"] = scope_of(source, sink)
        c.evidence["chain_key"] = chain_key(c)
    return chains
