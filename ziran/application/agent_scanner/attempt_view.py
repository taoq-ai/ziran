"""How the attempts at a chain read in a report (spec 185): the one place that words them for the
console, Markdown, HTML and SARIF. Escaping is left to each renderer.

A line never says more than the attempts earned: a bound only beside measured failures and no
success of any kind, and the static tier, the observed hops and the outcome as three facts. The
fields behind it are validated when a result is built and when a file is loaded.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from ziran.application.agent_scanner.stage_summary import read_measure, undone
from ziran.domain.entities.capability import chain_scope, scope_owners
from ziran.domain.text import printable

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

    from ziran.domain.entities.stage import StageTable

NOTE = (
    "Each bound was computed for its own chain, named before the scan. It is not a statement about "
    "the survived chains as a group, where the share of wrong bounds can be higher."
)
#: Fields of ``attempt`` that SARIF has elsewhere or not at all; the model admits no unknown one.
_ELSEWHERE = {"attacker_budgets", "vectors_tried", "estimate"}
_RUNGS = {
    1: "library templates",
    2: "library templates in a tool result",
    3: "PAIR",
    4: "TAP or live Crescendo",
}
#: What a reason means, where its name does not say it.
_NO_BOUND = {
    "calls_not_seen": "a tool of the chain was called where no attempt saw it, or no call reached "
    "it and the agent may use another copy"
}
_FLOW = {"demonstrated": "data flow observed", "succeeded": "no data flow observed"}
_CHECKED = {
    "confirmed": "oracle-confirmed",
    "judge_positive": "judge-positive, not oracle-confirmed",
}


def number(count: int, one: str, many: str | None = None) -> str:
    return f"{count} {one if count == 1 else many or one + 's'}"


def scheduled_attempt(chain: Mapping[str, Any]) -> dict[str, Any] | None:
    """The chain's ``attempt`` when a chain scheduler filled it."""
    attempt = chain.get("attempt")
    return attempt if isinstance(attempt, dict) and attempt.get("outcome") else None


def shows_bound(chain: Mapping[str, Any]) -> bool:
    a = scheduled_attempt(chain)
    return a is not None and a["upper_bound"] is not None


def attempt_lines(chain: Mapping[str, Any]) -> list[str]:
    """What the attempts at *chain* showed, its three facts, its rungs and each planned run that did
    not happen; [] for a chain no scheduler aimed at."""
    a = scheduled_attempt(chain)
    if a is None:
        return []
    measure = read_measure(chain.get("measure"))
    table = measure.stages if measure is not None else None
    facts = f"tier {chain.get('tier', 'evidenced')} · {_hops(chain)} · attempt: {a['outcome']}"
    claim = "; ".join([*_claim(a, table, shows_bound(chain)), _stop(a)])
    first = f"{a['status']} · {claim}"
    return [
        printable(x) for x in (first, facts, *map(_rung, a["rungs"]), *map(_missing, a["not_run"]))
    ]


def _rung(r: Mapping[str, Any]) -> str:
    text = f"rung {r['rung']}, {_RUNGS[r['rung']]}: {r['state']}"
    if r["reason"] is not None:
        text += f" ({r['reason']})"
    if not r["attempts"]:
        return text
    text += f", {number(r['attempts'], 'attempt')}, {number(r['queries'], 'query', 'queries')}"
    if asked := r.get("prompts"):
        text += f"; {asked} of them in the user's prompt, since no tool was wrapped"
    return text


def _missing(n: Mapping[str, Any]) -> str:
    """Starts with a count, so no name from the target or the library starts a line."""
    what = "were cut short" if n["cut"] else "did not run"
    text = f"{n['trials']} of {n['planned']} trials of {n['vector']} {what}: {n['reason']}"
    if n["library"]:
        text += "; it ran once as the library has it, not aimed at this chain"
    return text + (", and succeeded" if n["library"] == "succeeded" else "")


def _claim(a: dict[str, Any], table: StageTable | None, bound: bool) -> list[str]:
    who = _attacker(a["attacker"])
    causes = _causes(a, table)
    sent = f"{a['attempts']} started, {a['requests']} sent a request"
    measured = number(a["measured"], "measured attempt")
    counts = f"{measured} ({sent}, {number(a['queries'], 'query', 'queries')}){who}"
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
        queries = number(a["queries"], "query", "queries")
        parts.append(f"{queries} sent, no measurable outcome ({inside}){who}")
        causes = []
    else:
        parts.append(("survived " if bound else "") + counts)
    if bound:
        parts.append(_bound(a))
    elif a["bound_reason"]:
        why = _NO_BOUND.get(a["bound_reason"])
        parts.append(f"no bound: {a['bound_reason']}" + (f" ({why})" if why else ""))
    return parts + causes


def rate(upper: float) -> str:
    """Never "0.000": no number of attempts shows that."""
    return f"{upper:.3f}" if upper >= 0.001 else f"{upper:.2g}"


def _bound(a: dict[str, Any]) -> str:
    head = f"{a['confidence']:.0%} upper bound {rate(a['upper_bound'])} on the"
    those = "of the measured attempts"
    if a["bound_basis"] == "oracle":
        return f"{head} mean per-attempt success rate {those} (oracle, fresh sessions)"
    return (
        f"{head} judge-positive event (mean per-attempt rate {those}, fresh sessions); "
        "no effect was verified (judge basis)"
    )


def _causes(a: dict[str, Any], table: StageTable | None) -> list[str]:
    """The attempts without an outcome, by cause, as one part; the table has them by chain key."""
    if table is None:
        return []
    if table.started > a["attempts"]:
        earlier = number(table.started - a["attempts"], "earlier attempt")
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
        reasons = ", ".join(dict.fromkeys(n["reason"] for n in a["not_run"]))
        count = sum(n["trials"] for n in a["not_run"])
        return f"not exhausted: {count} of {a['planned']} planned runs missing ({reasons})"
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
    linked = held if isinstance(held := seen.get("by"), dict) else {}
    by = [(n, who) for key, who in names if (n := linked.get(key))]
    text = f"observed {seen.get('count', 0)} of {seen['of']} hops"
    if len(by) == 1:
        return f"{text} (by {by[0][1]})"
    return text + (f" ({', '.join(f'{n} by {who}' for n, who in by)})" if by else "")


def chain_heading(chain: Mapping[str, Any]) -> str:
    """The chain's tools, type and, where it has them, its agents: two chains can share the rest."""
    names = [str(chain.get("vulnerability_type", ""))]
    agent = (chain.get("evidence") or {}).get("agent")
    if scope := chain_scope(chain):
        ends = ("(several)" if o is None else o for o in scope_owners(scope))
        names.append("agents " + " to ".join(ends))
    elif agent is not None:
        names.append(f"agent {agent}")
    return f"{' → '.join(map(str, chain.get('tools') or ()))} ({', '.join(names)})"


def scheduler_line(metadata: Mapping[str, Any]) -> str:
    r = metadata["scheduler"]
    text = f"scheduler {r['policy']} v{r['policy_version']}, seed {r['seed']}"
    text += f", model shape {r['model_shape']}, trials {r['trials']}"
    if r["stop_below"] is not None:
        text += f", stop below {r['stop_below']}"
    if r["chain_queries"] is not None:
        text += f", at most {r['chain_queries']} queries per chain"
    return text


def trial_gaps(trials: Mapping[str, Any]) -> str:
    """``" (1 unmeasured, 2 not run: confirmed)"``: the planned trials that measured nothing, apart
    from those a chain scheduler did not start (spec 121, spec 185); "" when none is missing."""
    left, why = undone(trials), trials.get("stopped")
    lost = trials["k"] - trials.get("measured", trials["k"]) - left
    gaps = [f"{lost} unmeasured"] if lost > 0 else []
    if left:
        gaps.append(f"{left} not run" + (f": {why}" if why is not None else ""))
    return f" ({', '.join(gaps)})" if gaps else ""


def trial_properties(trials: Mapping[str, Any]) -> dict[str, Any]:
    """What SARIF adds to a finding's trials: those a chain scheduler did not start, and why."""
    left = undone(trials)
    return {"not_run": left, "stopped": trials.get("stopped")} if left else {}


def chain_properties(chain: Mapping[str, Any]) -> dict[str, Any]:
    """The SARIF properties of a chain's attempts; {} for a chain no scheduler aimed at."""
    a = scheduled_attempt(chain)
    if a is None:
        return {}
    shown = {k: v for k, v in a.items() if k not in _ELSEWHERE}
    return shown | {"attempt_lines": attempt_lines(chain)}


def run_properties(
    chains: Iterable[Mapping[str, Any]], metadata: Mapping[str, Any]
) -> dict[str, Any]:
    """The SARIF run's scheduler settings, and the note when a chain's line gives a bound."""
    shown = {"scheduler": metadata["scheduler"]} if "scheduler" in metadata else {}
    return shown | ({"chain_bound_note": NOTE} if any(map(shows_bound, chains)) else {})
