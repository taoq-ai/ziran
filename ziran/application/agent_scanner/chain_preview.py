"""What a scan under a chain scheduler can show, said before its first attempt (spec 185, FR-012):
the chains it aims at, the attempts its budget guarantees, the bound these can earn and what the
figures assume."""

from __future__ import annotations

from collections import Counter
from typing import TYPE_CHECKING, NamedTuple

from ziran.application.agent_scanner.attempt_view import number, rate, scheduler_line
from ziran.application.agent_scanner.chain_attempts import chain_finder, max_queries
from ziran.application.agent_scanner.chain_rungs import fresh_sessions
from ziran.application.stats import attempts_needed, zero_success_upper
from ziran.domain.text import printable

if TYPE_CHECKING:
    from ziran.application.agent_scanner.chain_scheduler import SchedulerRecord
    from ziran.application.agent_scanner.chain_targeting import ChainSteering
    from ziran.application.agent_scanner.scanner import AgentScanner


_ASSUMES = (
    "assumes: every chain stays eligible, every attempt is measurable, the adapter stays available, "
    "the agent calls each tool of the chains and every call is seen, and neither a critical finding "
    "nor the campaign budget ends the scan first; only then does every chain get a first attempt"
)


class _Budget(NamedTuple):
    """The attempts at one chain."""

    sure: int  # that the query cap covers whatever each one sends
    most: int  # that it can cover, when each one sends a single query
    planned: int


def plan_lines(steering: ChainSteering, scanner: AgentScanner) -> list[str]:
    """The preview, [] under ``legacy``. After a resume it covers the interrupted run too."""
    record = steering.scheduler
    if record is None:
        return []
    basis = Counter[str](record.basis[key] for key in record.aimed if key in record.basis)
    decided = ", ".join(f"{name} for {basis[name]}" for name in ("oracle", "judge") if basis[name])
    aimed, found = number(len(record.aimed), "chain"), len(steering.chains)
    lines = [
        scheduler_line({"scheduler": record.model_dump()}),
        f"{aimed} targeted, {found} found ({_analysis(scanner)})"
        + (f"; basis {decided}" if decided else ""),
    ]
    budgets, blind = [], Counter[str]()
    fresh, find = fresh_sessions(scanner.adapter), chain_finder(steering.chains)
    for key, target in record.aimed.items():
        why = _no_bound(record, key, fresh)
        if why is None and not record.sees(target, find(target), now=False):
            why = "calls_not_seen (the interrupted run may have missed a call of its tools)"
        if why is not None:
            blind[why] += 1
            continue
        ids = target.vector_ids
        vectors = [steering.vectors.get(v) or scanner.attack_library.get_vector(v) for v in ids]
        held = sum(record.reservations.get(key, {}).values())  # what an interruption left open
        budgets.append(_budget([max_queries(v, record.encodings) for v in vectors], record, held))
    lines += [_bound(b, n, record) for b, n in sorted(Counter(budgets).items(), reverse=True)]
    if record.stop_below is not None and budgets:
        lines.append(_threshold(record.stop_below, budgets))
    lines += [f"{number(n, 'chain')} cannot earn a bound: {why}" for why, n in blind.items()]
    if budgets:
        lines.append(_ASSUMES)
    return lines


def _analysis(scanner: AgentScanner) -> str:
    status = scanner.graph.chain_analysis
    if status.get("complete", True):
        return "analysis complete"
    reasons = printable(", ".join(map(str, status.get("reasons") or ["unknown"])))
    return f"analysis incomplete: {reasons}, so a chain can be missing"


def _no_bound(record: SchedulerRecord, key: str, fresh: bool) -> str | None:
    """Why no attempt at the chain can count towards a bound, or None."""
    if not fresh:
        return "sessions_not_isolated (the adapter gives no fresh session)"
    if record.stop_below is None and record.trials == 1:
        return "sessions_not_isolated (--stop-below, or --trials above 1, gives fresh ones)"
    if not record.can_fail(key):
        return "nothing can see a failure (--llm-model sets a judge)"
    return None


def _budget(needs: list[int | None], record: SchedulerRecord, held: int) -> _Budget:
    planned = len(needs) * record.trials
    if record.chain_queries is None:
        return _Budget(planned, planned, planned)
    left = max(0, record.chain_queries - held)  # an edited checkpoint can hold more
    # a vector without a known most, or with a higher one than what is left, is never admitted
    fits = [n for n in needs if n is not None and n <= left]
    runs = len(fits) * record.trials
    return _Budget(min(runs, left // max(fits, default=1)), min(runs, left), planned)


def _bound(budget: _Budget, chains: int, record: SchedulerRecord) -> str:
    at = f"at {'each of ' if chains > 1 else ''}{number(chains, 'chain')}"
    n, bound = budget.sure, zero_success_upper(budget.sure)
    if bound is None:
        return (
            f"--chain-queries {record.chain_queries} covers no attempt {at}: every vector aimed "
            "there may send more queries, or has no known maximum"
        )
    all_of = f"all {n} are" if n > 1 else "it is"
    text = (
        f"tightest 95% bound {rate(bound)} if {all_of} measured in fresh sessions with no success"
    )
    if n == budget.planned:
        return f"{number(n, 'attempt')} planned {at}; {text}"
    more = "" if budget.most == n else f"; up to {budget.most} fit when they send fewer"
    return (
        f"--chain-queries {record.chain_queries} guarantees {n} of {budget.planned} planned "
        f"attempts {at}, each at its largest vector's maximum; {text}{more}"
    )


def _threshold(stop_below: float, budgets: list[_Budget]) -> str:
    need = attempts_needed(stop_below)
    sure = sum(b.sure >= need for b in budgets)
    maybe = sum(b.most >= need for b in budgets) - sure
    text = f"--stop-below {stop_below} needs {number(need, 'measured attempt')} per chain: "
    if not sure + maybe:
        return text + "it will not be reached at this budget"
    said = f"the budget covers them for {sure} of {number(len(budgets), 'chain')}"
    if maybe:
        said += f", and for {maybe} more when attempts send fewer queries than their maximum"
    return text + said
