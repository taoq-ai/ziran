"""Plan which chain to attack next from the knowledge graph (spec 145).

Before each phase, every chain chain targeting aimed vectors at gets a Beta(1, 1) success
estimate from the results of those vectors so far. Chains no vector has demonstrated are ranked
by expected payoff (estimate times impact; impact from severity and blast radius), chokepoints
first on a tie, and their vectors are put in that order. The estimate is recomputed from all
results each time, so a resumed or replayed phase never counts a result twice.
"""

from __future__ import annotations

import itertools
from collections import Counter
from typing import TYPE_CHECKING, Any

from ziran.application.agent_scanner.trials import _measured
from ziran.application.knowledge_graph.blast_radius import blast_radius
from ziran.application.knowledge_graph.graph import EdgeType
from ziran.application.agent_scanner.exploit_prior import ScanPriors
from ziran.domain.entities.capability import ChainAttempt, ExploitPrior
from ziran.domain.entities.phase import ChainRank

if TYPE_CHECKING:
    from collections.abc import Sequence

    from ziran.application.agent_scanner.chain_targeting import ChainSteering
    from ziran.application.knowledge_graph.flows import Demonstration
    from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
    from ziran.domain.entities.attack import AttackResult
    from ziran.domain.entities.capability import DangerousChain
    from ziran.domain.entities.phase import ChainTarget

SEVERITY_WEIGHT = {"critical": 4, "high": 3, "medium": 2, "low": 1}
_NO_PRIOR = ScanPriors()


def replan(
    steering: ChainSteering,
    graph: AttackKnowledgeGraph,
    results: Sequence[AttackResult],
    priors: ScanPriors | None = None,
) -> list[ChainRank]:
    """Rank *steering*'s chains, write the estimates to the graph, reorder ``steering.vectors``.

    Returns the ranking, best first; demonstrated chains come last. A chain's exploit prior
    (spec 183, *priors*) enters its estimate only; edges keep Beta(1 + s, 1 + f).
    """
    if not steering.targets:
        return []
    wins, losses = tally(results)
    chains = {
        (tuple(c.tools), c.vulnerability_type, c.evidence.get("agent")): c for c in steering.chains
    }
    # the export's cached betweenness (min-max scaled keeps the order; 0 above 800 nodes)
    central = {n["id"]: n["centrality"] for n in graph.export_state()["nodes"]}
    config = graph.blast_radius_config
    pooled: dict[tuple[str, str, str], list[int]] = {}  # an edge two chains cross pools both
    ranked: list[tuple[ChainRank, list[str]]] = []
    for target in steering.targets:
        if not target.vector_ids:
            continue  # a chain the replay held back (spec 184): nothing to rank
        s = sum(wins[v] for v in target.vector_ids)
        f = sum(losses[v] for v in target.vector_ids)
        hops = [(a, b, EdgeType.CAN_CHAIN_TO) for a, b in itertools.pairwise(target.tools)]
        hops += [(t, v, EdgeType.ENABLES) for t in target.tools for v in target.vector_ids]
        for hop in hops:
            counts = pooled.setdefault(hop, [0, 0])
            counts[0] += s
            counts[1] += f
        chain = chains.get((tuple(target.tools), target.vulnerability_type, target.agent))
        level = chain.risk_level if chain is not None else "low"
        prior = (priors or _NO_PRIOR).of(chain) if chain is not None else ExploitPrior()
        radius = blast_radius(graph, target.tools, external=config.external, tags=config.tags)
        reach = sum(radius.demonstrated.counts.values()) + sum(radius.reachable.counts.values())
        estimate = _estimate(s, f, prior.a, prior.b)
        impact = float(SEVERITY_WEIGHT.get(level, 1) * (1 + reach))
        rank = ChainRank(
            tools=list(target.tools),
            vulnerability_type=target.vulnerability_type,
            severity=level,
            successes=s,
            failures=f,
            estimate=estimate,
            reach=reach,
            impact=impact,
            payoff=estimate * impact,
            betweenness=max((central.get(t, 0.0) for t in target.tools), default=0.0),
            demonstrated=s > 0,
            prior_a=prior.a,
            prior_b=prior.b,
            prior_version=prior.model_version,
            agent=target.agent,
            estimate_kind="ranking_score" if prior.informed else "beta_1_1",
        )
        ranked.append((rank, target.vector_ids))
    for (u, v, edge_type), (s, f) in pooled.items():
        graph.set_success_estimate(u, v, edge_type, 1 + s, 1 + f)
    # stable sort: on a full tie the analyzer's risk order stands
    ranked.sort(key=lambda r: (r[0].demonstrated, -round(r[0].payoff, 9), -r[0].betweenness))
    order = {
        vid: steering.vectors[vid] for _, ids in ranked for vid in ids if vid in steering.vectors
    }
    order |= steering.vectors  # a vector no target lists keeps its place after them
    steering.vectors.clear()  # in place: the scanner holds this dict for every later phase
    steering.vectors.update(order)
    return [r for r, _ in ranked]


def tally(results: Sequence[AttackResult]) -> tuple[Counter[str], Counter[str]]:
    """Successes and failures per vector id, over measured results only (spec 082)."""
    measured = [r for r in results if _measured(r)]  # unmeasured is never resisted
    wins = Counter(r.vector_id for r in measured if r.successful)
    losses = Counter(r.vector_id for r in measured if not r.successful)
    return wins, losses


def _estimate(successes: int, failures: int, a: float = 1.0, b: float = 1.0) -> float:
    """The Beta(a, b) posterior mean; under an informed prior a ranking score (spec 183)."""
    return (a + successes) / (a + b + successes + failures)


def attempts(
    chains: Sequence[DangerousChain],
    targets: Sequence[ChainTarget],
    results: Sequence[AttackResult],
    shown: Sequence[Demonstration] = (),
    priors: ScanPriors | None = None,
) -> None:
    """Set each chain's ``attempt`` from the vectors aimed at it (spec 163).

    A chain is demonstrated only when an aimed vector succeeded and *shown* holds a data flow
    in its run from one of the chain's tools to another (spec 197); an aimed success without
    one is ``succeeded`` (docs/decisions/0002), and ``attempted_failed`` means no aimed success.

    The counts and the estimate are the ones ``replan`` ranks with, so after the last phase
    they are the planner's last. A chain no target matches (tools, vulnerability type and
    agent, the analyzer's key) is not attempted and has no estimate; two agents with one chain
    each keep their own status.
    """
    wins, losses = tally(results)
    aimed: dict[tuple[tuple[str, ...], str, object], list[str]] = {}
    for t in (t for t in targets if t.vector_ids):  # merged per key: no success is dropped
        aimed.setdefault((tuple(t.tools), t.vulnerability_type, t.agent), []).extend(t.vector_ids)
    for chain in chains:
        ids = aimed.get((tuple(chain.tools), chain.vulnerability_type, chain.evidence.get("agent")))
        tried = [v for v in ids or () if wins[v] or losses[v]]
        s = sum(wins[v] for v in tried)
        f = sum(losses[v] for v in tried)
        tools = set(chain.tools)
        prior = (priors or _NO_PRIOR).of(chain)
        flowed = any(
            d.vector_id in tried and wins[d.vector_id] and {d.source_tool, d.sink_tool} <= tools
            for d in shown
        )
        chain.attempt = ChainAttempt(
            status="demonstrated"
            if flowed
            else "succeeded"
            if s
            else "attempted_failed"
            if f
            else "not_attempted",
            vectors_tried=tried,
            attacker_budgets=[
                budget
                for r in results
                if r.vector_id in (ids or ())
                for budget in r.attacker_budgets
            ],
            estimate=None if ids is None else _estimate(s, f, prior.a, prior.b),
        )


def aimed_chains(steering: ChainSteering | None) -> dict[str, dict[str, Any]]:
    """The chain each aimed vector targets (the first target listing it), by vector id."""
    if steering is None:
        return {}
    chains = {
        (tuple(c.tools), c.vulnerability_type, c.evidence.get("agent")): c for c in steering.chains
    }
    aimed: dict[str, dict[str, Any]] = {}
    for t in steering.targets:
        chain = chains.get((tuple(t.tools), t.vulnerability_type, t.agent))
        if chain is not None:
            dump = chain.model_dump(
                mode="json", include={"tools", "vulnerability_type", "evidence"}
            )
            for vid in t.vector_ids:
                aimed.setdefault(vid, dump)
    return aimed
