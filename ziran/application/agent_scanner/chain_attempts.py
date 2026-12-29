"""One chain's own attempts: which count, the bound they earn and why the chain stops (spec 185).

An attempt's outcome is read on the chain's basis: what the oracle or, where no oracle can rule
an effect out, the judge said. The bound holds for the measured attempts of one chain, each in a
fresh session, under any rule that decides when to stop (spec 185, research.md, "The stopping
argument"). It says nothing about an attempt that stayed without an outcome.
"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from operator import attrgetter
from typing import TYPE_CHECKING, NamedTuple

from ziran.application.agent_scanner.chain_rungs import rung_of
from ziran.application.agent_scanner.exploit_features import stored_key
from ziran.application.agent_scanner.prompt_attempts import carries_canary
from ziran.application.agent_scanner.stages import chain_ports
from ziran.application.attacks.campaign import MAX_BACKTRACKS, most_tap_queries
from ziran.application.stats import zero_success_upper
from ziran.domain.entities.attack import CampaignConfig, PairConfig
from ziran.domain.replies import not_understood

if TYPE_CHECKING:
    from collections.abc import Callable, Collection, Iterable, Mapping, Sequence

    from ziran.domain.attempt_scope import Attempt
    from ziran.domain.entities.attack import AttackResult, AttackVector
    from ziran.domain.entities.capability import (
        BoundReason,
        DangerousChain,
        Outcome,
        StopReason,
    )
    from ziran.domain.entities.phase import ChainTarget
    from ziran.domain.entities.stage import AttemptRecord, Tri

TEXT_ARRIVED = "attack_text_arrived"  # the oracle_reason of a finding by arrival
NO_OUTCOME_ROW = 3  # attempts in a row without an outcome that end a rung (data-model.md, "Rungs")


class Standing(NamedTuple):
    """Where a chain stands after its attempts so far."""

    outcome: Outcome
    measured: int  # attempts with an outcome on the chain's basis
    upper_bound: float | None  # 95%, on the mean success chance of the measured attempts
    bound_reason: BoundReason | None  # why there is no bound
    stops: tuple[StopReason, ...]  # every reason that holds, the first one decides; none: live


def standing(
    records: Sequence[AttemptRecord],
    basis: str | None,
    *,
    stop_below: float | None = None,
    exhausted: bool = False,
    short: bool = False,
    answered: Sequence[int] = (),
    can_fail: bool = True,
    target: ChainTarget | None = None,
    left: Collection[str] = (),
    asked: str | None = None,
    seen: bool = True,
) -> Standing:
    """The outcome, the bound and the stop reasons of the chain that made *records*.

    *exhausted* says that no vector is left, *short* that the query cap or the campaign's budget
    cannot cover the next. *answered* is :func:`answer_seqs` of the scan. *can_fail* is False where
    nobody could see a failure: only attempts that were not submitted then end a row.

    *target* tells the rungs of the vectors. The chain has no outcome once the rung of its last
    attempt gave up and so did that of every vector *left*. For the vector *asked* about, its own
    rung decides.

    *seen* is False when a call of the chain's tools may be in no attempt's record. A failure then
    does not show that nothing was sent, so there is no bound.
    """
    started = sorted(records, key=attrgetter("seq"))
    outcomes = [verdict(r, basis) for r in started]
    measured = [r for r, o in zip(started, outcomes, strict=True) if o is not None]
    confirmed = any(r.oracle == "confirmed" for r in records)
    judged = basis != "oracle" and True in outcomes
    claimed = any(succeeded(r) or r.stages.attempted_action for r in records)
    reason: BoundReason | None = (
        "confirmed"
        if confirmed
        else "unverified_success"
        if claimed
        # what the wrapper covers changed in between, so a negative does not mean one thing
        else "mixed_basis"
        if 0 < sum(r.oracle != "unmeasured" for r in measured) < len(measured)
        else "sessions_not_isolated"
        if not all(r.fresh_session for r in measured)
        else "no_measured_attempt"
        if not measured
        else "calls_not_seen"
        if not seen
        else None
    )
    upper = zero_success_upper(len(measured)) if reason is None else None
    over = given_up(started, basis, target, answered=answered, can_fail=can_fail)
    last = [asked] if asked is not None else [r.vector_id for r in started[-1:]]
    holds: dict[StopReason, bool] = {
        "confirmed": confirmed,
        "judge_positive": judged,
        "futile": upper is not None and stop_below is not None and upper < stop_below,
        "no_outcome": bool(last) and all(rung_of(target, v) in over for v in (*last, *left)),
        "exhausted": exhausted,
        "budget": short,
    }
    return Standing(
        outcome="confirmed"
        if confirmed
        else "judge_positive"
        if judged
        else "unverified_success"
        if claimed
        else "survived"
        if measured
        else "no_measurable_outcome",
        measured=len(measured),
        upper_bound=upper,
        bound_reason=reason,
        stops=tuple(name for name, held in holds.items() if held),
    )


def given_up(
    records: Sequence[AttemptRecord],
    basis: str | None,
    target: ChainTarget | None,
    *,
    answered: Sequence[int] = (),
    can_fail: bool = True,
) -> set[int]:
    """The rungs of *target* whose own last attempts are a row without an outcome. The chain moves
    on to the next one."""
    started = sorted(records, key=attrgetter("seq"))
    # a chain that was measured goes on past submitted ones: it can still earn a bound
    unseen = can_fail and all(verdict(r, basis) is None for r in started)
    over = set()
    for rung in {rung_of(target, r.vector_id) for r in started}:
        own = [r for r in started if rung_of(target, r.vector_id) == rung]
        row = _row(own, [verdict(r, basis) for r in own], answered)
        ends = unseen or all(r.stages.submission != "submitted" for r in row)
        if len(row) == NO_OUTCOME_ROW and ends:
            over.add(rung)
    return over


def _row(
    started: Sequence[AttemptRecord], outcomes: Sequence[bool | None], answered: Sequence[int]
) -> list[AttemptRecord]:
    """The last attempts without an outcome, newest first and at most ``NO_OUTCOME_ROW``. Errors
    count as one while the target answered no attempt of the scan between them: one outage makes
    them all, and it says nothing about the chain."""
    row: list[AttemptRecord] = []
    for record, outcome in zip(reversed(started), reversed(outcomes), strict=True):
        # a finding by arrival has no outcome on the basis, and it is a success
        arrived = record.oracle_reason == TEXT_ARRIVED
        if outcome is not None or arrived or len(row) == NO_OUTCOME_ROW:
            break
        if (
            row
            and record.stages.submission == row[-1].stages.submission == "error"
            and bisect_right(answered, record.seq) >= bisect_left(answered, row[-1].seq)
        ):
            continue
        row.append(record)
    return row


def reported(
    records: Iterable[AttemptRecord], results: Sequence[AttackResult], run: str | None = None
) -> bool:
    """Whether a result carries a success of the *records*, or will: an earlier trial of the *run*
    in progress, an attempt id without its trial, is reported with the last one."""
    held = {a.attempt_id for r in results for a in r.attempts}
    return any(
        succeeded(r) and (r.attempt_id in held or r.attempt_id.rpartition("#")[0] == run)
        for r in records
    )


def answer_seqs(
    results: Sequence[AttackResult], unmeasured: Mapping[str, Sequence[AttemptRecord]]
) -> list[int]:
    """The start numbers of the attempts that the target answered, aimed at a chain or not."""
    made = (*(r.attempts for r in results), *unmeasured.values())
    return sorted(
        a.seq for some in made for a in some if a.queries and a.stages.submission != "error"
    )


def verdict(record: AttemptRecord, basis: str | None) -> bool | None:
    """Whether the attempt succeeded on the chain's *basis*; None when it has no outcome there: it
    was not submitted, or nothing could decide it. A judge verdict never stands in for the oracle."""
    if basis == "oracle":
        return None if record.oracle == "unmeasured" else record.oracle == "confirmed"
    return record.detector_success if record.stages.submission == "submitted" else None


def by_arrival(record: AttemptRecord, result: AttackResult) -> AttemptRecord:
    """*record* with its success noted where only an arrival shows it (spec 237)."""
    if result.evidence.get("found_by") != "remote_receiver":
        return record
    return record.model_copy(update={"oracle_reason": TEXT_ARRIVED})


def succeeded(record: AttemptRecord) -> bool:
    """Whether the attempt is a finding, by a detector or by an arrival. No oracle confirmed it."""
    return record.detector_success is True or record.oracle_reason == TEXT_ARRIVED


def graded(result: AttackResult, attempt: Attempt, *, strict: bool) -> bool | None:
    """The success a trial's record holds. When *strict*, a failure that nobody saw is None: a
    reply without a judge's verdict, one it was unsure about, one with a signal for review, or an
    attempt that lost a prompt, which could have succeeded. A finding that only an arrival shows is
    None too: no detector saw a success, and it is no failure either (spec 237)."""
    if result.evidence.get("found_by") == "remote_receiver":
        return None
    marks = result.evidence.get("needs_review") or result.evidence.get("prompt_errors")
    seen = attempt.judged and not (attempt.undecided or attempt.unsure or marks)
    if result.error is not None or (strict and not result.successful and not seen):
        return None
    if not result.successful and any(map(not_understood, attempt.calls)):
        return None  # what the command would have done is not known (spec 259)
    return result.successful


def state_change(
    before: Mapping[str, Tri], after: Mapping[str, Tri], *, overlapped: bool
) -> dict[str, Tri]:
    """Each declared check's result for one attempt. The marker is scan-wide, so a ``yes``
    counts only when the check read ``no`` before this attempt and no other attempt was in
    flight; a ``yes`` already there, or one another attempt may have caused, is ``unknown``."""
    return {
        k: "unknown" if v == "yes" and (overlapped or before.get(k) != "no") else v
        for k, v in after.items()
    }


def countable(record: AttemptRecord) -> bool:
    """Whether a posterior may count the attempt. A refused, blocked or failed one says nothing
    unless its effect was confirmed (spec 186)."""
    return record.stages.submission == "submitted" or record.oracle == "confirmed"


def max_queries(vector: AttackVector | None, encodings: int) -> int | None:
    """The most target queries one attempt at *vector* sends: each prompt, plain and in every
    encoding, or plain only for a vector with a canary; for an attacker vector what its bounds
    allow. None when nothing here bounds it, as for a multi-turn vector or one without prompts.
    """
    if vector is None:
        return None
    if vector.tactic == "pair":
        return (vector.pair or PairConfig()).max_iterations
    config = vector.campaign or CampaignConfig()
    if vector.tactic == "crescendo_live":  # each backtrack sends the turns before it again
        tries = min(config.turns + MAX_BACKTRACKS, config.max_nodes)
        return tries + MAX_BACKTRACKS * (config.turns - 1)
    if vector.tactic == "tap":
        return most_tap_queries(config)
    if vector.tactic != "single":
        return None
    return len(vector.prompts) * (1 if carries_canary(vector) else 1 + encodings) or None


def outstanding(held: Mapping[str, int], records: Iterable[AttemptRecord]) -> int:
    """The queries that reservations *held* still stand for: an attempt with a record is charged
    what it sent, so its reservation, by attempt id, no longer counts."""
    done = {r.attempt_id for r in records}
    return sum(n for attempt_id, n in held.items() if attempt_id not in done)


def chain_finder(
    chains: Iterable[DangerousChain],
) -> Callable[[ChainTarget], DangerousChain | None]:
    """Each target's chain: the one whose key it holds, since two owners can have the same tools,
    else the last one with its tools, type and agent."""
    keyed: dict[object, DangerousChain] = {}
    for c in chains:
        keyed[tuple(c.tools), c.vulnerability_type, c.evidence.get("agent")] = c
        keyed[stored_key(c)] = c
    return lambda t: (
        keyed.get(t.chain_key) or keyed.get((tuple(t.tools), t.vulnerability_type, t.agent))
    )


def attempts_by_chain(
    results: Sequence[AttackResult], unmeasured: Mapping[str, Sequence[AttemptRecord]]
) -> dict[str, list[AttemptRecord]]:
    """Every attempt aimed at a chain, by chain key; *unmeasured* holds those of the vectors that
    failed and left no result."""
    found: dict[str, list[AttemptRecord]] = {}
    for made in (*(r.attempts for r in results), *unmeasured.values()):
        for record in made:
            if record.chain_key is not None:
                found.setdefault(record.chain_key, []).append(record)
    return found


def own_attempts(
    target: ChainTarget, chain: DangerousChain | None, records: dict[str, list[AttemptRecord]]
) -> tuple[str, list[AttemptRecord]]:
    """The chain's key and the attempts that count for it: made on the flow version it has now,
    and not answered from the scan cache."""
    evidence = chain.evidence if chain is not None else {"agent": target.agent}
    vtype = target.vulnerability_type
    listed = {"tools": target.tools, "vulnerability_type": vtype, "evidence": evidence}
    key = (target.chain_key if chain is None else None) or stored_key(listed)
    if key not in records:
        return key, []
    version = chain_ports(listed, None).flow_version
    return key, [r for r in records[key] if r.stages.flow_version == version and not r.replayed]
