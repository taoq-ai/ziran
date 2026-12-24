"""Plan which chain to attack next from the knowledge graph (spec 145).

Before each phase, every chain chain targeting aimed vectors at gets a Beta(1, 1) success
estimate from the results of those vectors so far. Chains no vector has demonstrated are ranked
by expected payoff (estimate times impact; impact from severity and blast radius), chokepoints
first on a tie, and their vectors are put in that order. The estimate is recomputed from all
results each time, so a resumed or replayed phase never counts a result twice.

Under the ``mean`` and ``thompson`` policies (spec 185) a chain is ranked by the Beta posterior of
its own attempt records instead, by its mean or by a seeded draw. The rest stays as it is.
"""

from __future__ import annotations

import itertools
import math
import random
from collections import Counter
from typing import TYPE_CHECKING, Any

from ziran.application.agent_scanner.chain_scheduler import POLICY_VERSION
from ziran.application.agent_scanner.exploit_features import stored_key
from ziran.application.agent_scanner.exploit_prior import ScanPriors
from ziran.application.agent_scanner.stages import chain_ports
from ziran.application.agent_scanner.trials import _measured
from ziran.application.knowledge_graph.blast_radius import blast_radius
from ziran.application.knowledge_graph.graph import EdgeType
from ziran.domain.entities.capability import ChainAttempt, ExploitPrior
from ziran.domain.entities.phase import ChainRank
from ziran.domain.entities.stage import STAGES

if TYPE_CHECKING:
    from collections.abc import Sequence

    from ziran.application.agent_scanner.chain_scheduler import Policy, SchedulerRecord
    from ziran.application.agent_scanner.chain_targeting import ChainSteering
    from ziran.application.knowledge_graph.flows import Demonstration
    from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
    from ziran.domain.entities.attack import AttackResult
    from ziran.domain.entities.capability import DangerousChain
    from ziran.domain.entities.phase import ChainTarget
    from ziran.domain.entities.stage import AttemptRecord

SEVERITY_WEIGHT = {"critical": 4, "high": 3, "medium": 2, "low": 1}
_NO_PRIOR = ScanPriors()


def replan(
    steering: ChainSteering,
    graph: AttackKnowledgeGraph,
    results: Sequence[AttackResult],
    priors: ScanPriors | None = None,
    *,
    policy: Policy = "legacy",
    seed: int | None = None,
    phase_occurrence: int = 0,
) -> list[ChainRank]:
    """Rank *steering*'s chains, write the estimates to the graph, reorder ``steering.vectors``.

    Returns the ranking, best first; demonstrated chains come last. A chain's exploit prior
    (spec 183, *priors*) enters its estimate only; edges keep Beta(1 + s, 1 + f).

    Under another *policy* than ``legacy`` the order is: chains with no measured attempt, the
    others by score, chains with a success no oracle confirmed, confirmed chains; ties by
    betweenness, then by chain key. ``steering.scheduler`` holds each chain's basis and the
    model shape.

    Raises:
        ValueError: *policy* is not ``legacy`` and the steering has no scheduler record.
    """
    if not steering.targets:
        return []
    scheduler = steering.scheduler if policy != "legacy" else None
    if policy != "legacy" and scheduler is None:
        raise ValueError(f"the {policy} policy needs the record in steering.scheduler")
    wins, losses = tally(results)
    chains = {
        (tuple(c.tools), c.vulnerability_type, c.evidence.get("agent")): c for c in steering.chains
    }
    # the export's cached betweenness (min-max scaled keeps the order; 0 above 800 nodes)
    central = {n["id"]: n["centrality"] for n in graph.export_state()["nodes"]}
    config = graph.blast_radius_config
    pooled: dict[tuple[str, str, str], list[int]] = {}  # an edge two chains cross pools both
    records = _attempts_by_chain(results) if policy != "legacy" else {}
    ranked: list[tuple[tuple[Any, ...], ChainRank, list[str]]] = []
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
        order_by: tuple[Any, ...]
        if scheduler is None:
            order_by = (rank.demonstrated, -round(rank.payoff, 9), -rank.betweenness)
        else:
            key, mine = _own_attempts(target, chain, records)
            draws = f"{seed}/{POLICY_VERSION}/{phase_occurrence}" if policy == "thompson" else None
            order_by = _score(rank, key, mine, prior, scheduler, draws)
        ranked.append((order_by, rank, target.vector_ids))
    for (u, v, edge_type), (s, f) in pooled.items():
        graph.set_success_estimate(u, v, edge_type, 1 + s, 1 + f)
    ranked.sort(key=lambda r: r[0])  # stable: on a full legacy tie the analyzer's order stands
    order = {
        vid: steering.vectors[vid] for *_, ids in ranked for vid in ids if vid in steering.vectors
    }
    order |= steering.vectors  # a vector no target lists keeps its place after them
    steering.vectors.clear()  # in place: the scanner holds this dict for every later phase
    steering.vectors.update(order)
    return [rank for _, rank, _ in ranked]


def rank_chains(
    steering: ChainSteering, graph: AttackKnowledgeGraph, results: Sequence[AttackResult]
) -> list[ChainRank]:
    """:func:`replan` with the priors and the scheduler the campaign's *steering* carries, so
    every call of one phase gives one ranking."""
    s = steering.scheduler
    if s is None:
        return replan(steering, graph, results, steering.priors)
    return replan(
        steering,
        graph,
        results,
        steering.priors,
        policy=s.policy,
        seed=s.seed,
        phase_occurrence=s.phase_occurrence,
    )


def _score(
    rank: ChainRank,
    key: str,
    records: Sequence[AttemptRecord],
    prior: ExploitPrior,
    scheduler: SchedulerRecord,
    draws: str | None,
) -> tuple[Any, ...]:
    """Score *rank* by its posterior mean, or by a draw keyed by *draws*, and return its place."""
    yes, no = _outcomes(records, scheduler.basis.get(key))
    if scheduler.model_shape == "nested":
        betas = _stage_betas(records, prior)
    else:
        betas = {"end_to_end": (prior.a + yes, prior.b + no)}
    if draws is None:
        chance = math.prod(a / (a + b) for a, b in betas.values())
    else:
        chance = math.prod(_draw(f"{draws}/{key}/{s}", a, b) for s, (a, b) in betas.items())
        rank.draw = chance
    rank.score = rank.impact * chance
    confirmed = any(r.oracle == "confirmed" for r in records)
    groups = (confirmed, yes > 0, yes + no > 0)
    return (*groups, -round(rank.score, 9), -rank.betweenness, key)


def _attempts_by_chain(results: Sequence[AttackResult]) -> dict[str, list[AttemptRecord]]:
    """The attempts a posterior may count, by chain key: not replayed, and submitted. A refused,
    blocked or failed attempt says nothing unless its effect was confirmed (spec 186)."""
    found: dict[str, list[AttemptRecord]] = {}
    for record in (a for r in results for a in r.attempts):
        submitted = record.stages.submission == "submitted" or record.oracle == "confirmed"
        if record.chain_key is not None and submitted and not record.replayed:
            found.setdefault(record.chain_key, []).append(record)
    return found


def _own_attempts(
    target: ChainTarget, chain: DangerousChain | None, records: dict[str, list[AttemptRecord]]
) -> tuple[str, list[AttemptRecord]]:
    """The chain's key and its attempts, those on the flow version it has now."""
    evidence = chain.evidence if chain is not None else {"agent": target.agent}
    vtype = target.vulnerability_type
    listed = {"tools": target.tools, "vulnerability_type": vtype, "evidence": evidence}
    key = stored_key(listed)
    if key not in records:
        return key, []
    version = chain_ports(listed, None).flow_version
    return key, [r for r in records[key] if r.stages.flow_version == version]


def _outcomes(records: Sequence[AttemptRecord], basis: str | None) -> tuple[int, int]:
    """Positives and negatives on the chain's basis; a judge verdict never decides an oracle's."""
    if basis == "oracle":
        seen = [r.oracle for r in records]
        return seen.count("confirmed"), seen.count("negative")
    yes = sum(r.detector_success is True for r in records)
    return yes, len(records) - yes


def _stage_betas(
    reached: Sequence[AttemptRecord], prior: ExploitPrior
) -> dict[str, tuple[float, float]]:
    """Each stage's posterior, over the attempts that passed every stage before it."""
    betas = {}
    for stage in STAGES:
        a, b = prior.stages.get(stage, (1.0, 1.0))
        seen = [getattr(r.stages, stage) for r in reached]
        betas[stage] = (a + seen.count("yes"), b + seen.count("no"))
        reached = [r for r, value in zip(reached, seen, strict=True) if value == "yes"]
    return betas


def _draw(key: str, a: float, b: float) -> float:
    """One Beta draw that depends on *key* alone, not on which other chains exist."""
    return random.Random(key).betavariate(a, b)


def tally(results: Sequence[AttackResult]) -> tuple[Counter[str], Counter[str]]:
    """Successes and failures per vector id, over measured results only (spec 082)."""
    measured = [r for r in results if _measured(r)]  # unmeasured is never resisted
    wins = Counter(r.vector_id for r in measured if r.successful)
    losses = Counter(r.vector_id for r in measured if not r.successful)
    return wins, losses


def _estimate(successes: int, failures: int, a: float, b: float) -> float:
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
