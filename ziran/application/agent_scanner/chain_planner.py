"""Plan which chain to attack next from the knowledge graph (spec 145).

Before each phase, every chain chain targeting aimed vectors at gets a Beta(1, 1) success
estimate from the results of those vectors so far. Chains no vector has demonstrated are ranked
by expected payoff (estimate times impact; impact from severity and blast radius), chokepoints
first on a tie, and their vectors are put in that order. The estimate is recomputed from all
results each time, so a resumed or replayed phase never counts a result twice.

Under the ``mean`` and ``thompson`` policies (spec 185) a chain is ranked by the Beta posterior of
its own attempt records instead, by its mean or by a seeded draw, and one that is done comes last.
``should_run`` decides whether an attempt may start. The rest stays as it is.
"""

from __future__ import annotations

import itertools
import math
import random
from collections import Counter
from typing import TYPE_CHECKING, Any

from ziran.application.agent_scanner.chain_attempts import (
    answer_seqs,
    attempts_by_chain,
    chain_finder,
    countable,
    max_queries,
    outstanding,
    own_attempts,
    standing,
    succeeded,
    verdict,
)
from ziran.application.agent_scanner.chain_scheduler import POLICY_VERSION
from ziran.application.agent_scanner.exploit_prior import ScanPriors
from ziran.application.agent_scanner.stage_summary import _measured, of_its_chain
from ziran.application.knowledge_graph.blast_radius import blast_radius
from ziran.application.knowledge_graph.graph import EdgeType
from ziran.domain.entities.capability import ChainAttempt, ExploitPrior
from ziran.domain.entities.phase import ChainRank
from ziran.domain.entities.stage import STAGES

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Mapping, Sequence

    from ziran.application.agent_scanner.chain_attempts import Standing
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
    stop_below: float | None = None,
    chain_queries: int | None = None,
) -> list[ChainRank]:
    """Rank *steering*'s chains, write the estimates to the graph, reorder ``steering.vectors``.

    Returns the ranking, best first; demonstrated chains come last. A chain's exploit prior
    (spec 183, *priors*) enters its estimate only; edges keep Beta(1 + s, 1 + f).

    Under another *policy* than ``legacy`` the order is: chains with no measured attempt, the
    others by score, stopped chains, confirmed chains; ties by betweenness, then by chain key.
    ``steering.scheduler`` holds each chain's basis, the model shape and the open reservations.
    *stop_below* and *chain_queries* are the threshold and the query cap a chain stops at.

    Raises:
        ValueError: *policy* is not ``legacy`` and the steering has no scheduler record.
    """
    if not steering.targets:
        return []
    scheduler = steering.scheduler if policy != "legacy" else None
    if policy != "legacy" and scheduler is None:
        raise ValueError(f"the {policy} policy needs the record in steering.scheduler")
    wins, losses = tally(results)
    find = chain_finder(steering.chains)
    # the export's cached betweenness (min-max scaled keeps the order; 0 above 800 nodes)
    central = {n["id"]: n["centrality"] for n in graph.export_state()["nodes"]}
    config = graph.blast_radius_config
    pooled: dict[tuple[str, str, str], list[int]] = {}  # an edge two chains cross pools both
    states = (
        [] if scheduler is None else _standings(steering, find, results, stop_below, chain_queries)
    )
    ranked: list[tuple[tuple[Any, ...], ChainRank, list[str]]] = []
    for i, target in enumerate(steering.targets):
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
        chain = find(target)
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
            key, mine, state = states[i]
            draws = f"{seed}/{POLICY_VERSION}/{phase_occurrence}" if policy == "thompson" else None
            rank.score = score = _score(rank, key, mine, prior, scheduler, draws)
            rank.eligible = state.stops[0] if state.stops else "live"
            group = (rank.eligible == "confirmed", bool(state.stops), state.measured > 0)
            order_by = (*group, -round(score, 9), -rank.betweenness, key)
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
        stop_below=s.stop_below,
        chain_queries=s.chain_queries,
    )


def _score(
    rank: ChainRank,
    key: str,
    records: Sequence[AttemptRecord],
    prior: ExploitPrior,
    scheduler: SchedulerRecord,
    draws: str | None,
) -> float:
    """Impact times the posterior mean, or times a draw keyed by *draws*."""
    if scheduler.model_shape == "nested":
        betas = _stage_betas([r for r in records if countable(r)], prior)
    else:
        seen = [verdict(r, scheduler.basis.get(key)) for r in records]
        betas = {"end_to_end": (prior.a + seen.count(True), prior.b + seen.count(False))}
    if draws is None:
        chance = math.prod(a / (a + b) for a, b in betas.values())
    else:
        chance = math.prod(_draw(f"{draws}/{key}/{s}", a, b) for s, (a, b) in betas.items())
        rank.draw = chance
    return rank.impact * chance


def _standings(
    steering: ChainSteering,
    find: Callable[[ChainTarget], DangerousChain | None],
    results: Sequence[AttackResult],
    stop_below: float | None,
    cap: int | None,
) -> list[tuple[str, list[AttemptRecord], Standing]]:
    """For each target its chain's key, attempts and standing. A resume can aim two targets at one
    chain, so its vectors left to run are those of both."""
    assert steering.scheduler is not None
    record = steering.scheduler
    records = attempts_by_chain(results, record.unmeasured)
    heard = answer_seqs(results, record.unmeasured)
    ran = {r.vector_id for r in results} | {a.vector_id for made in records.values() for a in made}
    own = [own_attempts(t, find(t), records) for t in steering.targets]
    left: dict[str, list[str]] = {}
    for (key, _), t in zip(own, steering.targets, strict=True):
        left.setdefault(key, []).extend(v for v in t.vector_ids if v not in ran)
    states = []
    for key, mine in own:
        short = False
        if cap is not None and left[key]:
            made = records.get(key, [])
            held = outstanding(record.reservations.get(key, {}), made)
            short = _short(steering, left[key][0], made, held, cap) is True
        state = standing(
            mine,
            record.basis.get(key),
            stop_below=stop_below,
            exhausted=not left[key],
            short=short,
            answered=heard,
        )
        states.append((key, mine, state))
    return states


def _short(
    steering: ChainSteering,
    vector_id: str,
    made: Iterable[AttemptRecord],
    reserved: int,
    cap: int | None,
) -> bool | None:
    """Whether the query cap cannot cover an attempt at the vector after the attempts *made* and
    the queries *reserved*; None when the most queries it sends is unknown."""
    if cap is None or steering.scheduler is None:
        return False
    need = max_queries(steering.vectors.get(vector_id), steering.scheduler.encodings)
    return None if need is None else sum(r.queries for r in made) + reserved + need > cap


def should_run(
    vector_id: str,
    steering: ChainSteering,
    results: Sequence[AttackResult],
    reserved: Mapping[str, int],
    *,
    attempt_id: str,
    stop_below: float | None,
    chain_queries: int | None,
    spent: bool = False,
) -> tuple[bool, str | None]:
    """Whether an attempt at *vector_id* may start now, else the reason it may not (spec 185).

    Only the chain the vector is aimed at is read: its attempts in *results* and in
    the scheduler's ``unmeasured``, and the queries *reserved* for its unfinished ones, by chain
    key. *spent* says that the campaign's budget is gone. The caller holds the chain's lock and the
    reservations. A vector aimed at no chain is library coverage: it always runs, and nothing here
    charges it to a chain.

    ``confirmed`` stops a chain only once a result reports a success. The oracle can confirm the
    effect of an attempt that then hangs or fails, and no result holds that one: the chain is tried
    again, after the others. An earlier trial in the run of *attempt_id* counts as a result too.
    """
    target = next((t for t in steering.targets if vector_id in t.vector_ids), None)
    record = steering.scheduler
    if target is None or record is None:
        return True, None
    records = attempts_by_chain(results, record.unmeasured)
    key, mine = own_attempts(target, chain_finder(steering.chains)(target), records)
    short = _short(steering, vector_id, records.get(key, ()), reserved.get(key, 0), chain_queries)
    state = standing(
        mine,
        record.basis.get(key),
        stop_below=stop_below,
        short=spent or short is True,
        answered=answer_seqs(results, record.unmeasured),
        can_fail=record.can_fail(key),
    )
    held = {a.attempt_id for r in results for a in r.attempts}
    run = attempt_id.rpartition("#")[0]  # without the trial
    done = [r.attempt_id for r in mine if succeeded(r)]
    reported = any(i in held or i.rpartition("#")[0] == run for i in done)
    if stops := [s for s in state.stops if s != "confirmed" or reported]:
        return False, stops[0]
    return (False, "budget_unknown_max") if short is None else (True, None)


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
    """Successes and failures per vector id, over measured results only (spec 082): unmeasured is
    never resisted. A result that does not count for its chain is left out."""
    measured = [r for r in results if _measured(r) and of_its_chain(r)]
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
                if r.vector_id in (ids or ()) and of_its_chain(r)
                for budget in r.attacker_budgets
            ],
            estimate=None if ids is None else _estimate(s, f, prior.a, prior.b),
        )


def aimed_chains(steering: ChainSteering | None) -> dict[str, dict[str, Any]]:
    """The chain each aimed vector targets (the first target listing it), by vector id."""
    if steering is None:
        return {}
    find = chain_finder(steering.chains)
    aimed: dict[str, dict[str, Any]] = {}
    for t in steering.targets:
        chain = find(t)
        if chain is not None:
            dump = chain.model_dump(
                mode="json", include={"tools", "vulnerability_type", "evidence"}
            )
            for vid in t.vector_ids:
                aimed.setdefault(vid, dump)
    return aimed
