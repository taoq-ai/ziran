"""What the campaign did about each chain (spec 163) and, under a chain scheduler, what its attempts
earned, which planned runs did not happen and why it stopped (spec 185)."""

from __future__ import annotations

from collections import Counter
from typing import TYPE_CHECKING, Any, get_args

from ziran.application.agent_scanner.chain_attempts import (
    answer_seqs,
    attempts_by_chain,
    chain_finder,
    own_attempts,
    reported,
    standing,
)
from ziran.application.agent_scanner.chain_planner import _NO_PRIOR, _estimate, tally
from ziran.application.agent_scanner.exploit_features import stored_key
from ziran.application.agent_scanner.stage_summary import chain_measure, of_its_chain
from ziran.domain.entities.capability import (
    ChainAttacker,
    ChainAttempt,
    DangerousChain,
    NotRun,
    StopReason,
)
from ziran.domain.entities.chain_plan import SchedulerSettings

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from ziran.application.agent_scanner.chain_scheduler import SchedulerRecord
    from ziran.application.agent_scanner.chain_targeting import ChainSteering
    from ziran.application.agent_scanner.exploit_prior import ScanPriors
    from ziran.application.knowledge_graph.flows import Demonstration
    from ziran.domain.entities.attack import AttackResult
    from ziran.domain.entities.phase import ChainTarget
    from ziran.domain.entities.stage import AttemptRecord

CONFIDENCE = 0.95  # of stats.zero_success_upper, as standing() calls it
CUT = "CancelledError"  # the stop reason of an attempt that a time limit or an interruption ended


def attempts(
    chains: Sequence[DangerousChain],
    targets: Sequence[ChainTarget],
    results: Sequence[AttackResult],
    shown: Sequence[Demonstration] = (),
    priors: ScanPriors | None = None,
    *,
    steering: ChainSteering | None = None,
    spent: bool = False,
) -> dict[str, Any]:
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
    *spent* says that the campaign's budget is gone. Returns what the result's metadata holds of the
    scheduler: its settings, and the aimed chains that *chains* no longer lists.
    """
    wins, losses = tally(results)
    record = steering.scheduler if steering is not None else None
    aimed: dict[object, list[ChainTarget]] = {}
    for t in (t for t in targets if t.vector_ids):  # merged per key: no success is dropped
        key = t.chain_key or (tuple(t.tools), t.vulnerability_type, t.agent)
        aimed.setdefault(key, []).append(t)
    plans: dict[object, ChainTarget] = {}
    lost = []
    if steering is not None and record is not None:
        plans = {key: found[0] for key, found in aimed.items()} | dict(record.aimed.items())
        find, listed = chain_finder(steering.chains), {stored_key(c) for c in chains}
        for name, target in plans.items():
            if name not in listed:  # the target stopped listing a tool during the scan
                lost.append((find(target) or _stand_in(target)).model_copy())
    for chain in [*chains, *lost]:
        plain = (tuple(chain.tools), chain.vulnerability_type, chain.evidence.get("agent"))
        found = aimed.get(stored_key(chain)) or aimed.get(plain)
        plan = plans.get(stored_key(chain))
        if found is None and plan is None and chain.tier == "possible":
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
            estimate=None if found is None and plan is None else _estimate(s, f, prior.a, prior.b),
        )
        if plan is not None and record is not None:
            _earned(chain, chain.attempt, plan, ids, record, results, spent)
    if record is None:
        return {}
    metadata: dict[str, Any] = {"scheduler": record.model_dump(include={*_SHOWN})}
    if lost:
        metadata["chains_lost"] = [_lost(c, results, record) for c in lost]
    return metadata


_SHOWN = SchedulerSettings.model_fields


def _stand_in(target: ChainTarget) -> DangerousChain:
    """A chain that only its target still tells of, after a resume that no longer found it."""
    return DangerousChain(
        tools=target.tools,
        risk_level="high",
        vulnerability_type=target.vulnerability_type,
        exploit_description="",
        evidence={"agent": target.agent, "chain_key": target.chain_key},
    )


def _lost(
    chain: DangerousChain, results: Sequence[AttackResult], record: SchedulerRecord
) -> dict[str, Any]:
    made = attempts_by_chain(results, record.unmeasured).get(stored_key(chain), [])
    measure = chain_measure(chain, made, adaptive=True)
    kept = {"tools", "vulnerability_type", "tier", "evidence", "attempt"}
    return chain.model_dump(mode="json", include=kept) | {
        "measure": measure.model_dump(mode="json") if measure is not None else None
    }


def _earned(
    chain: DangerousChain,
    attempt: ChainAttempt,
    target: ChainTarget,
    ids: Sequence[str],
    record: SchedulerRecord,
    results: Sequence[AttackResult],
    spent: bool,
) -> None:
    """Fill the fields of spec 185. ``exhausted`` is counted, never concluded: every planned run,
    each aimed vector times the trials, has its own record of a request that was not cut short."""
    made = attempts_by_chain(results, record.unmeasured)
    key, mine = own_attempts(target, chain, made)
    planned = list(dict.fromkeys([*ids, *target.vector_ids]))  # also what a resume left out
    not_run = _not_run(planned, key, mine, made, record, results, spent)
    state = standing(
        mine,
        record.basis.get(key),
        stop_below=record.stop_below,
        exhausted=not not_run,
        answered=answer_seqs(results, record.unmeasured),
        can_fail=record.can_fail(key),
    )
    counted = [r for r in results if r.vector_id in ids and of_its_chain(r)]
    won = attempt.status in ("demonstrated", "succeeded") or any(r.goal_met for r in counted)
    if won and state.outcome in ("survived", "no_measurable_outcome"):  # no record holds it
        state = state._replace(
            outcome="unverified_success",
            upper_bound=None,
            bound_reason="unverified_success",
            stops=tuple(s for s in state.stops if s != "futile"),
        )
    told = reported(mine, results)  # a confirmation no result reports stops nothing (FR-008)
    stops: set[str] = {s for s in state.stops if s != "confirmed" or told}
    if any(n.reason in ("budget", "budget_unknown_max") for n in not_run):
        stops.add("budget")  # another reason for a missing run says nothing about the whole chain
    first, *others = [s for s in get_args(StopReason) if s in stops] or [None]
    # shortcut: every attacker vector of a scan has one profile, so the last one is the strongest;
    # choose by rung once a chain has rungs (T019)
    profile = attempt.attacker_budgets[-1].profile if attempt.attacker_budgets else None
    who = profile.model_dump(include={"version", "model", "access_level"}) if profile else {}
    attacker = ChainAttacker(profile=profile.profile_id if profile else "library", **who)
    fields: dict[str, Any] = {
        "planned": len(planned) * record.trials,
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
        "not_run": not_run,
    }
    if (
        attempt.status == "not_attempted" and state.outcome == "survived"
    ):  # its vector left no result
        fields["status"] = "attempted_failed"
    chain.attempt = attempt.model_copy(update=fields)


def _not_run(
    planned: Sequence[str],
    key: str,
    mine: Sequence[AttemptRecord],
    made: Mapping[str, Sequence[AttemptRecord]],
    record: SchedulerRecord,
    results: Sequence[AttackResult],
    spent: bool,
) -> list[NotRun]:
    """The planned runs without a request of their own, or cut short, by vector and reason. *mine*
    are the attempts that count for the chain of *key*, *made* those of every chain."""
    aimed = made.get(key, ())
    found = []
    for v in planned:
        reasons: Counter[tuple[str, bool]] = Counter()
        rest = record.missed.get(v)  # why the runs that were left did not start
        if any(a.vector_id == v for other, some in made.items() if other != key for a in some):
            rest = "planned for another chain after a resume"
        for trial in range(record.trials):
            own = [a for a in mine if a.vector_id == v and a.trial == trial]
            sent = [a for a in own if a.queries]
            if any(a.stages.stop_reason != CUT for a in sent):
                continue
            why = record.missed.get(f"{v}#{trial}")
            if why is None and own:
                last = own[-1].stages.stop_reason or own[-1].stages.submission
                why = rest or "interrupted" if last == CUT else f"no request sent ({last})"
            elif why is None and (
                other := [a for a in aimed if (a.vector_id, a.trial) == (v, trial)]
            ):
                cached = other[-1].replayed
                why = "answered from the scan cache" if cached else "ran on an earlier path"
            why = why or rest or ("budget" if spent else "reason not recorded")
            reasons[why, bool(sent)] += 1
        library = _library(v, record, results) if reasons else None
        found += [
            NotRun(vector=v, trials=n, planned=record.trials, reason=why, cut=cut, library=library)
            for (why, cut), n in reasons.items()
        ]
    return found


def _library(vector_id: str, record: SchedulerRecord, results: Sequence[AttackResult]) -> Any:
    """Whether the vector of a stopped chain ran as the library has it, and whether it succeeded."""
    own = [r for r in results if r.vector_id == vector_id and "library_form" in r.evidence]
    if any(r.successful for r in own):
        return "succeeded"
    made = [r.attempts for r in own] + list(record.unmeasured.values())
    plain = (a for some in made for a in some if a.vector_id == vector_id and not a.chain_key)
    return "ran" if any(a.queries for a in plain) else None
