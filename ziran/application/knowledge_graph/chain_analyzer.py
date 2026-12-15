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
import hashlib
import json
import re
from dataclasses import dataclass
from functools import cache
from typing import TYPE_CHECKING, Any

import networkx as nx

from ziran.application.hybrid.mask import mask
from ziran.application.knowledge_graph.blast_radius import MAX_LISTED
from ziran.application.knowledge_graph.chain_evidence import (
    Proofs,
    apply_facts,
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
from ziran.application.knowledge_graph.graph import MAX_CENTRALITY_NODES, NodeType
from ziran.application.knowledge_graph.guards import denied
from ziran.application.knowledge_graph.role_typing import (
    SINKS,
    TYPED_VULNERABILITY_TYPES,
    tool_roles,
)
from ziran.application.knowledge_graph.tool_aliases import (
    UNRESTRICTED_EXEC_TOOLS,
    canonical_tool_name,
)
from ziran.application.knowledge_graph.trifecta import tool_scopes
from ziran.domain.entities.capability import DangerousChain
from ziran.domain.entities.chain_fact import ChainFact
from ziran.domain.tool_classifier import classify_tool
from ziran.infrastructure.logging.logger import get_logger
from ziran.infrastructure.telemetry.tracing import get_tracer

CHAIN_RULE_ID = "CC001"  # one SARIF rule id for every non-trifecta chain, in audit and scan

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Mapping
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


@dataclass
class ChainAnalysis:
    evidenced: list[DangerousChain]
    possible: list[DangerousChain]
    warnings: list[str]


def best_witnesses(chains: list[DangerousChain]) -> list[DangerousChain]:
    best: dict[tuple[tuple[str, ...], str, Any], DangerousChain] = {}

    def rank(c: DangerousChain) -> tuple[bool, int, list[str]]:
        return c.tier == "possible", len(c.graph_path), c.graph_path

    for chain in chains:
        key = tuple(chain.tools), chain.vulnerability_type, chain.evidence.get("agent")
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
        self._role_overrides = {
            t: tool_roles(t, r) for t, r in (role_overrides or {}).items() if r is not None
        }  # None is no override: the name rules stand and are labelled so
        if custom_patterns_path is not None:
            custom = ChainPatternRegistry.from_yaml(custom_patterns_path)
            merged = ChainPatternRegistry.default().merge(custom)
            self._patterns = merged.to_dangerous_patterns()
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
        chains: list[DangerousChain] = []
        _chain_span = _tracer.start_span("ziran.chain_analysis")

        # Cache tool nodes and pattern matches for the duration of this call
        tool_nodes = self._get_tool_nodes()
        guards = self.graph.guards
        blocked = {n for n, _ in tool_nodes if guards and denied(guards, n)}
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

        pairs = self._candidate_pairs(tool_nodes)
        chains.extend(self._find_direct_chains(tool_nodes, pairs))
        chains.extend(self._find_indirect_chains(pairs, pattern_cache, max_hops=3))
        if include_cycles:
            chains.extend(self._find_chain_cycles(tool_nodes, pattern_cache))
        chains.extend(self._find_unrestricted_execution(tool_nodes))
        if blocked:
            chains = [c for c in chains if blocked.isdisjoint(c.graph_path)]
        tool_ids = [tid for tid, _ in tool_nodes]
        scopes = self._resolve_scopes(tool_ids)

        # A flat graph can reuse the same frozen operation fact in thousands of pairs.
        # Keep the cache local so tool names do not outlive this analysis.
        @cache
        def catalogue_fact(tool: str, role: str) -> ChainFact:
            return role_fact(tool, proof(role, "catalogue"))

        chains = [c for c in chains if self._pattern_facts(c, scopes, catalogue_fact)]
        if self._typed:
            chains.extend(self._find_typed_chains(scopes, chains))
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
        return ChainAnalysis(
            evidenced,
            possible,
            [*self.graph.warnings]
            if self.graph.tool_inventories
            else [*self.graph.warnings, "Tool inventory coverage unavailable"],
        )

    def _pattern_facts(
        self,
        c: DangerousChain,
        scopes: dict[str | None, dict[str, Proofs]],
        catalogue_fact: Callable[[str, str], ChainFact],
    ) -> bool:
        src, tgt = c.evidence.pop("_operations", (c.tools[0], c.tools[-1]))
        # A shared tool can have different network witnesses in different owners.
        owners = [group for group in scopes.values() if tgt in group]
        common = [group for group in owners if src in group]
        candidates = [group[tgt] for group in common or owners]
        roles = candidates[0]
        exfil = re.search("exfil|leak", c.vulnerability_type)
        sink = (
            "egress"
            if exfil or ("egress" in roles and "exec" not in roles)
            else "exec"
            if "exec" in roles or c.vulnerability_type.endswith("_rce")
            else "high_impact"
        )
        if exfil and is_code(self.graph, tgt):
            proofs = [role_fact(tgt, r["egress"][0]) for r in candidates if "egress" in r]
            if not proofs:
                return False
            _, [strongest] = reduce_facts([proofs])
            required = [(tgt, strongest)]
        else:
            required = [(tgt, catalogue_fact(tgt, sink))]
        if src != tgt:
            required.insert(0, (src, catalogue_fact(src, "source")))
        apply_facts(self.graph, c, required)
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
        tool_lower = {tid: canonical_tool_name(tid).lower() for tid in tool_ids}
        tool_kw = {tid: self._to_keywords(canonical_tool_name(tid)) for tid in tool_ids}

        candidate_pairs: dict[tuple[str, str], ChainPatternInfo] = {}
        for (pat_src, pat_tgt), info in self._patterns.items():
            src_matches = [
                tid
                for tid in tool_ids
                if self._pattern_matches(pat_src, tool_lower[tid], tool_kw[tid])
            ]
            tgt_matches = [
                tid
                for tid in tool_ids
                if self._pattern_matches(pat_tgt, tool_lower[tid], tool_kw[tid])
            ]
            for s in src_matches:
                for t in tgt_matches:
                    if s != t and (s, t) not in candidate_pairs:
                        candidate_pairs[(s, t)] = info
        return candidate_pairs

    def _find_direct_chains(
        self,
        tool_nodes: list[tuple[str, dict[str, Any]]],
        pairs: dict[tuple[str, str], ChainPatternInfo],
    ) -> list[DangerousChain]:
        """Find dangerous 2-tool chains where A → B exists in the graph.

        The pair rule: the only reader of co-resident edges (spec 086).
        """
        chains: list[DangerousChain] = []

        for source_id, _source_data in tool_nodes:
            for target_id, _target_data in tool_nodes:
                if source_id == target_id:
                    continue
                if not self.graph.graph.has_edge(source_id, target_id):
                    continue

                pattern_info = pairs.get((source_id, target_id))
                if pattern_info is not None:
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
            if self.graph.graph.has_edge(source_id, target_id):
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

    # ── Cycle detection ────────────────────────────────────────────

    def _find_chain_cycles(
        self,
        tool_nodes: list[tuple[str, dict[str, Any]]],
        pattern_cache: dict[tuple[str, str], ChainPatternInfo | None],
    ) -> list[DangerousChain]:
        """Find cycles in the graph that involve dangerous tool pairs."""
        chains: list[DangerousChain] = []
        tool_ids = {nid for nid, _ in tool_nodes}

        # A cycle with a tool lies inside that tool's descendants, so enumerate only
        # there: unbounded cycles among agent nodes (spec 050) can never hold a tool.
        g = self.graph.structure_view()
        scope = set(tool_ids)
        for tid in tool_ids:
            scope |= nx.descendants(g, tid)
        try:
            cycles: list[list[str]] = list(nx.simple_cycles(g.subgraph(scope)))
        except nx.NetworkXError:
            return chains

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
                if pattern_info is not None:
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
                                "cycle_length": len(cycle),
                            },
                        )
                    )

        return chains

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

    def _resolve_scopes(self, tool_ids: list[str]) -> dict[str | None, dict[str, Proofs]]:
        scopes: dict[str | None, dict[str, Proofs]] = {}
        for owner, tools in tool_scopes(self.graph, tool_ids):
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
        scopes: dict[str | None, dict[str, Proofs]] | list[tuple[str, dict[str, Any]]],
        found: list[DangerousChain],
    ) -> list[DangerousChain]:
        if isinstance(scopes, list):
            scopes = self._resolve_scopes([t for t, _ in scopes])
        table = {tuple(c.tools) for c in found if c.chain_type != "cycle"}
        sends = {
            tuple(c.tools)
            for c in found
            if c.chain_type != "cycle" and re.search("exfil|leak", c.vulnerability_type)
        }
        chains: list[DangerousChain] = []
        for scoped in scopes.values():
            roles = {t: frozenset(r) for t, r in scoped.items()}
            origin = {
                t: "override"
                if t in self._role_overrides
                else "table"
                if canonical_tool_name(t) != t
                else "name_rule"
                for t in scoped
            }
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

        source = canonical_tool_name(source_id)
        target = canonical_tool_name(target_id)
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
            owner = (
                inv.agent
                if inv.agent in scopes
                else next(
                    (
                        a
                        for a in scopes
                        if a is not None and self.graph.graph.nodes[a].get("name") == inv.agent
                    ),
                    None,
                )
            )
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
