"""How the attempts at a chain read in a report (spec 185): the one place that words them for the
console, Markdown, HTML and SARIF. Escaping is left to each renderer.

A line never says more than the attempts earned: a bound only beside measured failures and no
success of any kind, and the static tier, the observed hops and the outcome as three facts.
"""

from __future__ import annotations

from collections import defaultdict
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote

from ziran.application.agent_scanner.chain_scheduler import PRIVATE, SchedulerRecord
from ziran.application.agent_scanner.exploit_features import stored_key
from ziran.application.agent_scanner.stage_summary import declined, read_measure
from ziran.domain.entities.capability import chain_scope
from ziran.domain.entities.phase import ChainTarget
from ziran.domain.text import printable

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping, Sequence

    from ziran.domain.entities.stage import StageTable

NOTE = (
    "Each bound was computed for its own chain, named before the scan. It is not a statement about "
    "the survived chains as a group, where the share of wrong bounds can be higher."
)
#: Fields of ``attempt`` that SARIF has elsewhere or not at all; the model admits no unknown one.
_ELSEWHERE = {"attacker_budgets", "vectors_tried", "estimate"}
_FLOW = {"demonstrated": "data flow observed", "succeeded": "no data flow observed"}
_CHECKED = {
    "confirmed": "oracle-confirmed",
    "judge_positive": "judge-positive, not oracle-confirmed",
}


def _n(count: int, one: str, many: str | None = None) -> str:
    return f"{count} {one if count == 1 else many or one + 's'}"


def scheduled_attempt(chain: Mapping[str, Any]) -> dict[str, Any] | None:
    """The chain's ``attempt`` when a chain scheduler filled it."""
    attempt = chain.get("attempt")
    return attempt if isinstance(attempt, dict) and attempt.get("outcome") else None


def shows_bound(chain: Mapping[str, Any]) -> bool:
    """Whether the chain's line may give its bound; a file could hold one beside a success."""
    a = scheduled_attempt(chain)
    return (
        a is not None
        and a["outcome"] == "survived"
        and a["status"] not in _FLOW
        and a["upper_bound"] is not None
    )


def attempt_lines(chain: Mapping[str, Any], not_run: Mapping[str, Sequence[str]]) -> list[str]:
    """What the attempts at *chain* showed, its three facts and what of :func:`not_run_lines` is
    its own; [] for a chain no scheduler aimed at."""
    a = scheduled_attempt(chain)
    if a is None:
        return []
    measure = read_measure(chain.get("measure"))
    table = measure.stages if measure is not None else None
    missing = not_run.get(stored_key(chain), ())
    facts = f"tier {chain.get('tier', 'evidenced')} · {_hops(chain)} · attempt: {a['outcome']}"
    claim = "; ".join([*_claim(a, table, shows_bound(chain)), _stop(a)])
    return [printable(x) for x in (f"{a['status']} · {claim}", facts, *missing)]


def _claim(a: dict[str, Any], table: StageTable | None, bound: bool) -> list[str]:
    who = _attacker(a["attacker"])
    causes = _causes(a, table)
    sent = f"{a['attempts']} started, {a['requests']} sent a request"
    measured = _n(a["measured"], "measured attempt")
    counts = f"{measured} ({sent}, {_n(a['queries'], 'query', 'queries')}){who}"
    parts = []
    if flow := _FLOW.get(a["status"]):
        parts.append(flow)
    elif a["outcome"] in ("confirmed", "judge_positive", "unverified_success"):
        parts.append("a sign of success and no finding")
    if parts:
        parts += [_CHECKED.get(a["outcome"], "not oracle-confirmed"), counts]
    elif not a["attempts"]:
        parts.append("no attempt started")
    elif a["outcome"] == "no_measurable_outcome":
        inside = "; ".join([sent, *causes])
        queries = _n(a["queries"], "query", "queries")
        parts.append(f"{queries} sent, no measurable outcome ({inside}){who}")
        causes = []
    else:
        parts.append(("survived " if bound else "") + counts)
    if bound:
        parts.append(_bound(a))
    elif a["bound_reason"]:
        parts.append(f"no bound: {a['bound_reason']}")
    return parts + causes


def _bound(a: dict[str, Any]) -> str:
    upper = a["upper_bound"]
    # never "0.000": no number of attempts shows that
    value = f"{upper:.3f}" if upper >= 0.001 else f"{upper:.2g}"
    head = f"{a['confidence']:.0%} upper bound {value} on the"
    rate = "of the measured attempts"
    if a["bound_basis"] == "oracle":
        return f"{head} mean per-attempt success rate {rate} (oracle, fresh sessions)"
    return (
        f"{head} judge-positive event (mean per-attempt rate {rate}, fresh sessions); "
        "no effect was verified (judge basis)"
    )


def _causes(a: dict[str, Any], table: StageTable | None) -> list[str]:
    """The attempts without an outcome, by cause, as one part; the table has them by chain key."""
    if table is None:
        return []
    if table.started > a["attempts"]:
        earlier = _n(table.started - a["attempts"], "earlier attempt")
        return [f"{earlier} not counted: the chain's path has changed"]
    causes = (
        (table.refused_by_target, "refused by target"),
        (table.refused - table.refused_by_target, "refused elsewhere"),
        (table.blocked, "blocked"),
        (table.error, "error" if table.error == 1 else "errors"),
        (table.submitted - a["measured"], "without an outcome"),
        (table.replayed, "answered from the scan cache"),
    )
    listed = ", ".join(f"{n} {what}" for n, what in causes if n > 0)
    return [listed] if listed else []


def _attacker(attacker: dict[str, Any] | None) -> str:
    if attacker is None:
        return ""
    name = f"attacker {attacker['profile']}"
    if attacker["profile"] == "library":
        name = "library templates"
    if attacker["version"]:
        name += f" v{attacker['version']}"
    knows = f"knowledge {attacker['knowledge']}"
    return " by " + ", ".join(
        filter(None, (name, attacker["model"], attacker["access_level"], knows))
    )


def _stop(a: dict[str, Any]) -> str:
    if a["stop"] is None:
        return "not stopped"
    text = f"stopped: {a['stop']}"
    if a["stop"] == "exhausted":
        return f"{text} (every vector aimed at it ran)"
    return text + (f" (also: {', '.join(a['stop_also'])})" if a["stop_also"] else "")


def _hops(chain: Mapping[str, Any]) -> str:
    """The hops data was seen to cross, with who linked them (specs 184 and 186)."""
    seen = (chain.get("evidence") or {}).get("observed")
    if not isinstance(seen, dict) or not seen.get("of"):
        return "observed hops: not recorded"
    names = (("harness", "replay"), ("model", "the agent's model"))
    by = [(n, who) for key, who in names if (n := (seen.get("by") or {}).get(key))]
    text = f"observed {seen.get('count', 0)} of {seen['of']} hops"
    if len(by) == 1:
        return f"{text} (by {by[0][1]})"
    return text + (f" ({', '.join(f'{n} by {who}' for n, who in by)})" if by else "")


def not_run_lines(
    targets: Iterable[Any], results: Iterable[Mapping[str, Any]], metadata: Mapping[str, Any]
) -> dict[str, list[str]]:
    """By chain key, which vectors and trials aimed at the chain did not run against it, and why.
    Empty without a scheduler, whose targets alone hold a key."""
    plan: dict[str, list[str]] = {}
    for target in map(ChainTarget.model_validate, targets):
        if target.chain_key is not None:
            plan.setdefault(target.chain_key, []).extend(target.vector_ids)
    if not plan:
        return {}
    marks = defaultdict(list)
    for r in results:
        marks[r.get("vector_id")].append(declined(r.get("evidence") or {}))
    kept = (metadata.get("attempts_unmeasured") or {}).values()
    failed: dict[str, bool] = {}  # vector id -> whether it was aimed at the chain
    for a in (a for some in kept for a in some):
        failed[a["vector_id"]] = failed.get(a["vector_id"], False) or bool(a.get("chain_key"))
    lines: dict[str, list[str]] = {}
    library = "ran only as the library has it, not aimed at this chain"
    for key, vectors in plan.items():
        groups: dict[str, list[str]] = {}
        cut = []
        for v in vectors:
            for mark in marks.get(v, ()):
                if mark.library is not None:
                    groups.setdefault(f"{library} ({mark.library})", []).append(v)
                elif mark.skipped is not None:
                    groups.setdefault(f"did not run ({mark.skipped})", []).append(v)
                elif mark.trials:
                    why = f" ({mark.why})" if mark.why is not None else ""
                    cut.append(f"{mark.trials} of {mark.planned} trials of {v} did not run{why}")
            if v in failed and v not in marks:
                how = "ran" if failed[v] else library
                groups.setdefault(f"{how} and left no result", []).append(v)
            elif v not in marks:
                groups.setdefault("never started", []).append(v)
        lines[key] = [*cut, *(f"{', '.join(who)} {what}" for what, who in groups.items())]
    return lines


def chain_heading(chain: Mapping[str, Any]) -> str:
    """The chain's tools, type and, where it has them, its agents: two chains can share the rest."""
    names = [str(chain.get("vulnerability_type", ""))]
    agent = (chain.get("evidence") or {}).get("agent")
    if scope := chain_scope(chain):
        names.append("agents " + " to ".join(map(unquote, scope.split("|", 1))))
    elif agent is not None:
        names.append(f"agent {agent}")
    return f"{' → '.join(map(str, chain.get('tools') or ()))} ({', '.join(names)})"


def scheduler_record(metadata: Mapping[str, Any]) -> dict[str, Any]:
    """The allow-listed settings of the scan's chain scheduler; {} without one."""
    record = metadata.get("scheduler")
    if not isinstance(record, dict):
        return {}
    return {k: record[k] for k in SchedulerRecord.model_fields if k in record and k not in PRIVATE}


def scheduler_line(metadata: Mapping[str, Any]) -> str:
    r = scheduler_record(metadata)
    text = f"scheduler {r.get('policy')} v{r.get('policy_version')}, seed {r.get('seed')}"
    text += f", model shape {r.get('model_shape')}"
    if r.get("stop_below") is not None:
        text += f", stop below {r['stop_below']}"
    if r.get("chain_queries") is not None:
        text += f", at most {r['chain_queries']} queries per chain"
    return text


def trial_gaps(trials: Mapping[str, Any]) -> str:
    """``" (1 unmeasured, 2 not run: confirmed)"``: the planned trials that measured nothing, apart
    from those a chain scheduler did not start (spec 121, spec 185); "" when none is missing."""
    mark = declined({"trials": trials})
    lost = trials["k"] - trials.get("measured", trials["k"]) - mark.trials
    gaps = [f"{lost} unmeasured"] if lost > 0 else []
    if mark.trials:
        gaps.append(f"{mark.trials} not run" + (f": {mark.why}" if mark.why is not None else ""))
    return f" ({', '.join(gaps)})" if gaps else ""


def trial_properties(trials: Mapping[str, Any]) -> dict[str, Any]:
    """What SARIF adds to a finding's trials: those a chain scheduler did not start, and why."""
    mark = declined({"trials": trials})
    return {"not_run": mark.trials, "stopped": mark.why} if mark.trials else {}


def chain_properties(
    chain: Mapping[str, Any], not_run: Mapping[str, Sequence[str]]
) -> dict[str, Any]:
    """The SARIF properties of a chain's attempts; {} for a chain no scheduler aimed at."""
    a = scheduled_attempt(chain)
    if a is None:
        return {}
    shown = {k: v for k, v in a.items() if k not in _ELSEWHERE}
    if not shows_bound(chain):
        shown["upper_bound"] = None
    return shown | {"attempt_lines": attempt_lines(chain, not_run)}


def run_properties(
    chains: Iterable[Mapping[str, Any]], metadata: Mapping[str, Any]
) -> dict[str, Any]:
    """The SARIF run's scheduler settings, and the note when a chain's line gives a bound."""
    record = scheduler_record(metadata)
    return ({"scheduler": record} if record else {}) | (
        {"chain_bound_note": NOTE} if any(map(shows_bound, chains)) else {}
    )
