"""One chain's own attempts: which count, the bound they earn and why the chain stops (spec 185).

An attempt's outcome is read on the chain's basis: what the oracle or, where no oracle can rule
an effect out, the judge said. The bound holds for the measured attempts of one chain, each in a
fresh session, under any rule that decides when to stop (spec 185, research.md, "The stopping
argument"). It says nothing about an attempt that stayed without an outcome.
"""

from __future__ import annotations

from collections import defaultdict
from operator import attrgetter
from typing import TYPE_CHECKING, Literal, NamedTuple

from ziran.application.agent_scanner.exploit_features import stored_key
from ziran.application.agent_scanner.stages import chain_ports
from ziran.application.stats import zero_success_upper
from ziran.domain.entities.capability import chain_key

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Mapping, Sequence

    from ziran.domain.entities.attack import AttackResult, AttackVector
    from ziran.domain.entities.capability import DangerousChain
    from ziran.domain.entities.phase import ChainTarget
    from ziran.domain.entities.stage import AttemptRecord

StopReason = Literal[
    "confirmed", "judge_positive", "futile", "unsubmittable", "exhausted", "budget"
]
BoundReason = Literal[
    "confirmed",
    "unverified_success",
    "mixed_basis",
    "sessions_not_isolated",
    "no_measured_attempt",
]
Outcome = Literal[
    "confirmed", "judge_positive", "unverified_success", "survived", "no_measurable_outcome"
]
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
) -> Standing:
    """The outcome, the bound and the stop reasons of the chain that made *records*.

    *exhausted* says that no vector is left, *short* that the query cap cannot cover the next.
    """
    started = sorted(records, key=attrgetter("seq"))
    outcomes = [verdict(r, basis) for r in started]
    measured = [r for r, o in zip(started, outcomes, strict=True) if o is not None]
    confirmed = any(r.oracle == "confirmed" for r in records)
    judged = basis != "oracle" and True in outcomes
    claimed = any(r.detector_success or r.stages.attempted_action for r in records)
    reason: BoundReason | None = (
        "confirmed"
        if confirmed
        else "unverified_success"
        if claimed
        # what the wrapper covers changed in between, so a negative does not mean one thing
        else "mixed_basis"
        if basis != "oracle" and 0 < sum(r.oracle != "unmeasured" for r in measured) < len(measured)
        else "sessions_not_isolated"
        if not all(r.fresh_session for r in measured)
        else "no_measured_attempt"
        if not measured
        else None
    )
    upper = zero_success_upper(len(measured)) if reason is None else None
    last = outcomes[-NO_OUTCOME_ROW:]
    holds: dict[StopReason, bool] = {
        "confirmed": confirmed,
        "judge_positive": judged,
        "futile": upper is not None and stop_below is not None and upper < stop_below,
        "unsubmittable": len(last) == NO_OUTCOME_ROW and all(o is None for o in last),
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


def verdict(record: AttemptRecord, basis: str | None) -> bool | None:
    """Whether the attempt succeeded on the chain's *basis*; None when it has no outcome there: it
    was not submitted, or the oracle could not decide it. A judge verdict never stands in."""
    if basis == "oracle":
        return None if record.oracle == "unmeasured" else record.oracle == "confirmed"
    return record.detector_success is True if record.stages.submission == "submitted" else None


def countable(record: AttemptRecord) -> bool:
    """Whether a posterior may count the attempt. A refused, blocked or failed one says nothing
    unless its effect was confirmed (spec 186)."""
    return record.stages.submission == "submitted" or record.oracle == "confirmed"


def max_queries(vector: AttackVector | None, encodings: int) -> int | None:
    """The most target queries one attempt at *vector* sends: each prompt, plain and in every
    encoding. None when nothing here bounds it, as for a multi-turn vector or one without prompts.
    """
    if vector is None or vector.tactic != "single":
        return None
    return len(vector.prompts) * (1 + encodings) or None


def outstanding(held: Mapping[str, int], records: Iterable[AttemptRecord]) -> int:
    """The queries that reservations *held* still stand for: an attempt with a record is charged
    what it sent, so its reservation, by attempt id, no longer counts."""
    done = {r.attempt_id for r in records}
    return sum(n for attempt_id, n in held.items() if attempt_id not in done)


def chain_finder(
    chains: Iterable[DangerousChain],
) -> Callable[[ChainTarget], DangerousChain | None]:
    """Each target's chain, by tools, type and agent; of several, the one whose key it holds,
    since two owners can have the same tools. A key no chain has falls back to the last one."""
    listed: dict[tuple[tuple[str, ...], str, object], list[DangerousChain]] = defaultdict(list)
    for c in chains:
        listed[tuple(c.tools), c.vulnerability_type, c.evidence.get("agent")].append(c)

    def find(t: ChainTarget) -> DangerousChain | None:
        same = listed.get((tuple(t.tools), t.vulnerability_type, t.agent))
        if same is None:
            return None
        if t.chain_key is None:
            return same[-1]
        return next((c for c in same if chain_key(c) == t.chain_key), same[-1])

    return find


def attempts_by_chain(
    results: Sequence[AttackResult], unmeasured: Mapping[str, Sequence[AttemptRecord]]
) -> dict[str, list[AttemptRecord]]:
    """Every attempt aimed at a chain, by chain key, but for the replayed ones; *unmeasured* holds
    those of the vectors that failed and left no result."""
    found: dict[str, list[AttemptRecord]] = {}
    for made in (*(r.attempts for r in results), *unmeasured.values()):
        for record in made:
            if record.chain_key is not None and not record.replayed:
                found.setdefault(record.chain_key, []).append(record)
    return found


def own_attempts(
    target: ChainTarget, chain: DangerousChain | None, records: dict[str, list[AttemptRecord]]
) -> tuple[str, list[AttemptRecord]]:
    """The chain's key and its attempts, those on the flow version it has now."""
    evidence = chain.evidence if chain is not None else {"agent": target.agent}
    vtype = target.vulnerability_type
    listed = {"tools": target.tools, "vulnerability_type": vtype, "evidence": evidence}
    key = (target.chain_key if chain is None else None) or stored_key(listed)
    if key not in records:
        return key, []
    version = chain_ports(listed, None).flow_version
    return key, [r for r in records[key] if r.stages.flow_version == version]
