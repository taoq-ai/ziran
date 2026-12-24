"""What the campaign did about each chain (spec 163) and, under a chain scheduler, what its attempts
earned and why it stopped (spec 185)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, get_args

from ziran.application.agent_scanner.chain_attempts import (
    answer_seqs,
    attempts_by_chain,
    outstanding,
    own_attempts,
    reported,
    standing,
)
from ziran.application.agent_scanner.chain_planner import _NO_PRIOR, _estimate, _short, tally
from ziran.application.agent_scanner.exploit_features import stored_key
from ziran.application.agent_scanner.stage_summary import declined, of_its_chain
from ziran.domain.entities.capability import ChainAttacker, ChainAttempt, StopReason

if TYPE_CHECKING:
    from collections.abc import Sequence

    from ziran.application.agent_scanner.chain_targeting import ChainSteering
    from ziran.application.agent_scanner.exploit_prior import ScanPriors
    from ziran.application.knowledge_graph.flows import Demonstration
    from ziran.domain.entities.attack import AttackResult
    from ziran.domain.entities.capability import DangerousChain
    from ziran.domain.entities.phase import ChainTarget

CONFIDENCE = 0.95  # of stats.zero_success_upper, as standing() calls it


def attempts(
    chains: Sequence[DangerousChain],
    targets: Sequence[ChainTarget],
    results: Sequence[AttackResult],
    shown: Sequence[Demonstration] = (),
    priors: ScanPriors | None = None,
    *,
    steering: ChainSteering | None = None,
    spent: bool = False,
) -> None:
    """Set each chain's ``attempt`` from the vectors aimed at it (spec 163).

    A chain is demonstrated only when an aimed vector succeeded and *shown* holds a data flow
    in its run from one of the chain's tools to another (spec 197); an aimed success without
    one is ``succeeded`` (docs/decisions/0002), and ``attempted_failed`` means no aimed success.

    The counts and the estimate are the ones ``replan`` ranks with, so after the last phase
    they are the planner's last. A chain no target matches (tools, vulnerability type and
    agent, the analyzer's key) is not attempted and has no estimate; two agents with one chain
    each keep their own status.

    When *steering* has a scheduler, a target names its chain by key, and an aimed chain also gets
    its counts, its bound and its stop (spec 185). *chains* then holds the possible ones too.
    *spent* says that the campaign's budget is gone.
    """
    wins, losses = tally(results)
    aimed: dict[object, list[ChainTarget]] = {}
    for t in (t for t in targets if t.vector_ids):  # merged per key: no success is dropped
        key = t.chain_key or (tuple(t.tools), t.vulnerability_type, t.agent)
        aimed.setdefault(key, []).append(t)
    for chain in chains:
        plain = (tuple(chain.tools), chain.vulnerability_type, chain.evidence.get("agent"))
        found = aimed.get(stored_key(chain)) or aimed.get(plain)
        if found is None and chain.tier == "possible":
            continue  # no vector was aimed at it, so it has no attempt, as without a scheduler
        ids = [v for t in found or () for v in t.vector_ids]
        tried = [v for v in ids if wins[v] or losses[v]]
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
                if r.vector_id in ids and of_its_chain(r)
                for budget in r.attacker_budgets
            ],
            estimate=None if found is None else _estimate(s, f, prior.a, prior.b),
        )
        if found and steering is not None and steering.scheduler is not None:
            _earned(chain, chain.attempt, found[0], ids, steering, results, spent)


def _earned(
    chain: DangerousChain,
    attempt: ChainAttempt,
    target: ChainTarget,
    ids: Sequence[str],
    steering: ChainSteering,
    results: Sequence[AttackResult],
    spent: bool,
) -> None:
    """Fill the fields of spec 185. A stop is what the records and the marks of declined vectors
    say; ``exhausted`` holds only when nothing was declined."""
    record = steering.scheduler
    assert record is not None
    made = attempts_by_chain(results, record.unmeasured)
    key, mine = own_attempts(target, chain, made)
    state = standing(
        mine,
        record.basis.get(key),
        stop_below=record.stop_below,
        answered=answer_seqs(results, record.unmeasured),
        can_fail=record.can_fail(key),
    )
    counted = [r for r in results if r.vector_id in ids]
    won = attempt.status in ("demonstrated", "succeeded") or any(
        r.goal_met for r in counted if of_its_chain(r)
    )
    if won and state.outcome in ("survived", "no_measurable_outcome"):  # no record holds it
        state = state._replace(
            outcome="unverified_success",
            upper_bound=None,
            bound_reason="unverified_success",
            stops=tuple(s for s in state.stops if s != "futile"),
        )
    told = reported(mine, results)  # a confirmation no result reports stops nothing (FR-008)
    stops: set[str] = {s for s in state.stops if s != "confirmed" or told}
    marks = [declined(r.evidence) for r in counted]
    reasons = {why for m in marks for why in (m.library, m.skipped, m.why) if why is not None}
    stops |= {"budget" if why == "budget_unknown_max" else why for why in reasons}
    failed = [a for some in record.unmeasured.values() for a in some if a.vector_id in ids]
    seen = {r.vector_id for r in results} | {a.vector_id for a in failed}
    left = [v for v in ids if v not in seen]
    undone = any(m.trials for m in marks)
    held = outstanding(record.reservations.get(key, {}), made.get(key, ()))
    if (spent and (left or undone)) or (
        left and _short(steering, left[0], made.get(key, ()), held, record.chain_queries)
    ):
        stops.add("budget")
    lost = any(a.chain_key is None for a in failed)  # declined, and its library form failed
    if not (left or undone or reasons or lost):
        stops.add("exhausted")
    first, *others = [s for s in get_args(StopReason) if s in stops] or [None]
    # shortcut: every attacker vector of a scan has one profile, so the last one is the strongest;
    # choose by rung once a chain has rungs (T019)
    profile = attempt.attacker_budgets[-1].profile if attempt.attacker_budgets else None
    who = profile.model_dump(include={"version", "model", "access_level"}) if profile else {}
    attacker = ChainAttacker(profile=profile.profile_id if profile else "library", **who)
    fields: dict[str, Any] = {
        "attempts": len(mine),
        "requests": sum(r.queries > 0 for r in mine),
        "measured": state.measured,
        "queries": sum(r.queries for r in mine),
        "attacker": attacker if mine else None,
        "upper_bound": state.upper_bound,
        "confidence": CONFIDENCE,
        "bound_basis": record.basis.get(key),
        "bound_reason": state.bound_reason,
        "outcome": state.outcome,
        "stop": first,
        "stop_also": others,
    }
    chain.attempt = attempt.model_copy(update=fields)
