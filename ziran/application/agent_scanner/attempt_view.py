"""How the attempts at a chain (spec 185) and at a vector (spec 257) read in a report: the one place
that words them for the console, Markdown, HTML and SARIF. Escaping is left to each renderer.

A line never says more than the attempts earned: a bound only beside measured failures and no
success of any kind, and the static tier, the observed hops and the outcome as three facts. The
fields behind it are validated when a result is built and when a file is loaded.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from ziran.application.agent_scanner.stage_summary import read_measure, undone
from ziran.application.role_probe import reached_facts
from ziran.domain.entities.attack import OwaspAgenticCategory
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
#: What ``by_hand`` says of a finding (spec 257).
_BY_HAND = {
    "yes": "yes",
    "protocol": "no, ziran made protocol requests of its own",
    "attacker_model": "no, an attacker model wrote the messages",
    "many_shot": "no, many example exchanges went ahead of the request",
    "file": "no, a file carried the text",
    "tool_result": "no, a tool result carried the text",
    "tool_definition": "no, the request declared a tool",
    "encoding": "no, the text was encoded",
    "invisible_text": "no, the text holds characters that do not show",
    "long_talk": "no, the talk was long",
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
    names = (("harness", "a replay without the model"), ("model", "the agent's model"))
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


def trial_label(evidence: Any) -> str:
    """``"2 of 6, flaky, 14 requests sent in the first successful trial, at most 40 allowed per
    trial"`` (specs 121 and 257); ``""`` for a single run of an older result."""
    if not isinstance(evidence, dict):
        return ""
    trials, budget = evidence.get("trials"), _budget(evidence)
    if not trials:
        return "" if budget is None else ", ".join(["1 of 1", *_requests(budget, "", "")])
    measured = trials.get("measured", trials["k"])
    gaps = trial_gaps(trials)
    if not measured:
        return f"no measured trials{gaps}"
    flaky = ["flaky"] if trials["flaky"] else []
    spent = _requests(budget or {}, " in the first successful trial", " per trial")
    return ", ".join([f"{trials['successes']} of {measured}{gaps}", *flaky, *spent])


def _budget(evidence: Mapping[str, Any]) -> dict[str, int] | None:
    """The counts of ``budget``; None for a result saved before spec 257."""
    held = evidence.get("budget")
    if not isinstance(held, dict):
        return None
    return {k: n for k in ("requests", "allowed") if type(n := held.get(k)) is int}


def _requests(budget: Mapping[str, int], where: str, each: str) -> list[str]:
    said = []
    if "requests" in budget:
        said.append(f"{number(budget['requests'], 'request')} sent{where}")
    if "allowed" in budget:
        said.append(f"at most {budget['allowed']} allowed{each}")
    return said


def _evidence(finding: Mapping[str, Any]) -> dict[str, Any]:
    """The finding's evidence; {} when an edited file holds another type there."""
    held = finding.get("evidence")
    return held if isinstance(held, dict) else {}


def _hand(finding: Mapping[str, Any]) -> str | None:
    """The finding's ``by_hand``; None when it is absent or no value this release knows."""
    held = _evidence(finding).get("by_hand")
    return held if isinstance(held, str) and held in _BY_HAND else None


def _agentic(finding: Mapping[str, Any]) -> list[str]:
    held, known = finding.get("owasp_agentic_mapping"), set(OwaspAgenticCategory)
    ids = held if isinstance(held, list) else []
    return [str(c) for c in ids if isinstance(c, str) and c in known]


def finding_facts(finding: Mapping[str, Any]) -> list[tuple[str, str]]:
    """What the reports show beside a finding's severity, as names and values: how often it
    succeeded and for how many requests, whether a person could do it, its OWASP Agentic ids. First,
    what a role reached that it may not read (spec 262)."""
    evidence = _evidence(finding)
    hand = _hand(finding)
    facts = (
        *reached_facts(evidence),
        ("reproduced" if evidence.get("trials") else "succeeded", trial_label(evidence)),
        ("by hand", _BY_HAND[hand] if hand else ""),
        ("OWASP Agentic", ", ".join(_agentic(finding))),
    )
    return [(name, value) for name, value in facts if value]


def by_hand_first(ids: Iterable[str], findings: Mapping[str, Any]) -> list[str]:
    """*ids* with the findings a person can do by hand ahead of the others of the same severity.
    Each severity keeps its places in the list."""
    ids = list(ids)

    def severity(i: str) -> str:
        return str(findings.get(i, {}).get("severity"))

    ranked = sorted(ids, key=lambda i: _hand(findings.get(i, {})) != "yes")
    groups = {s: iter([i for i in ranked if severity(i) == s]) for s in map(severity, ids)}
    return [next(groups[severity(i)]) for i in ids]


def success_properties(finding: Mapping[str, Any]) -> dict[str, Any]:
    """What SARIF adds to a success (spec 257): its OWASP Agentic ids and, unless it was saved
    before, the counts and whether a person could do it."""
    evidence = _evidence(finding)
    agentic = {"owasp_agentic": found} if (found := _agentic(finding)) else {}
    if not finding.get("successful") or (budget := _budget(evidence)) is None:
        return agentic
    hand = {"by_hand": held} if (held := _hand(finding)) else {}
    return {"success": trial_label(evidence), "request_budget": budget} | hand | agentic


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
