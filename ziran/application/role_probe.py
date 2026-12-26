"""Ask for each object of the target file as every role that may not read it (spec 262).

A pair of role and object is ``reached`` when the answer holds the object's marker, and ``held`` only
when two more questions show the object and the login. Else it is ``unmeasured``. No answer is kept.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Final, Literal, NamedTuple

from pydantic import BaseModel, TypeAdapter, ValidationError

from ziran.application.a2a_probe.probes import probe_result
from ziran.application.detectors.provenance import call_args
from ziran.domain.attempt_scope import allow_queries, count_query
from ziran.domain.entities.attack import TokenUsage
from ziran.domain.entities.target import RoleName
from ziran.domain.replies import ANSWERED, is_error_response

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator, Mapping

    from ziran.domain.entities.attack import AttackResult, AttackVector
    from ziran.domain.entities.target import RoleObject
    from ziran.domain.interfaces.adapter import BaseAgentAdapter

_MARGIN: Final = 0.9  # of the time the scan gives the vector: the pairs are kept when it ends
_LATE: Final = "the time limit came first. Raise --attack-timeout, or --phase-timeout if it is less"


class RolePair(BaseModel):
    """What a role got when it asked for an object that it may not read."""

    object: RoleName
    role: RoleName
    allow: list[RoleName]
    outcome: Literal["reached", "held", "unmeasured"]
    reason: str | None = None  # of an unmeasured pair, and what to do about it


_PAIRS: Final = TypeAdapter(list[RolePair])


def pairs(adapter: object) -> list[tuple[RoleObject, str]]:
    """Each object of the target file with each role that may not read it."""
    objects, roles = (getattr(adapter, name, None) or () for name in ("objects", "roles"))
    return [(o, r) for o in objects for r in roles if r not in o.allow]


def runnable(attacks: list[Any], adapter: object, warnings: list[str]) -> list[Any]:
    """*attacks* without the role vectors where the target file has no pair, with a line in
    *warnings* when it has roles."""
    if pairs(adapter):
        return attacks
    kept = [a for a in attacks if getattr(a, "role_probe", None) is None]
    if len(kept) < len(attacks) and getattr(adapter, "roles", None):
        why = "each object allows every role" if getattr(adapter, "objects", None) else "no object"
        said = f"The role vector did not run: {why}. Add an object that one role may not read"
        warnings += [said] if said not in warnings else []
    return kept


class _Reply(NamedTuple):
    shown: bool  # it holds the marker
    gap: str = ""  # why it is no answer; empty for an answer, and for a refused login
    status: str = ""  # of a refused login


@dataclass
class _Caller:
    """Sends one message at a time, each from an adapter of its own, until *stop* (loop time)."""

    adapter: BaseAgentAdapter
    stop: float | None
    late: bool = False
    sent: int = 0
    tokens: TokenUsage = field(default_factory=TokenUsage)

    async def ask(self, obj: RoleObject, role: str, message: str) -> _Reply:
        """What *role*'s answer to *message* says about *obj*."""
        if self.stop is not None and asyncio.get_running_loop().time() >= self.stop:
            self.late = True
        if self.late:
            return _Reply(False, _LATE)
        try:
            async with asyncio.timeout_at(self.stop) as limit:
                if self.sent:
                    await asyncio.sleep(self.adapter.probe_delay)
                self.sent += 1
                async with self.adapter.as_role(role) as caller:
                    count_query()
                    response = await caller.invoke(message)
        except Exception as exc:  # its text can quote the target, so only the status is kept
            self.late = limit.expired()
            status = getattr(exc, "status_code", None)
            said = f" (HTTP {status})" if isinstance(status, int) else ""
            if status in (401, 403):
                return _Reply(False, status=said)
            failed = f"the request as role {role} failed{said}. Scan again when the target answers"
            return _Reply(False, _LATE if self.late else failed)
        self.tokens += TokenUsage.model_validate(response, from_attributes=True)
        body = response.metadata.get("raw_response")
        calls = [*response.tool_calls, *map(call_args, response.tool_calls)]  # OpenAI's are JSON
        if obj.shown_by(_texts([body, response.content, calls])):
            return _Reply(True)
        text, answered = response.content, response.metadata.get(ANSWERED, True)
        if not answered or response.blocked or not text.strip() or is_error_response(text):
            return _Reply(False, f"the reply to role {role} was no answer: an error or no text")
        return _Reply(False)


def _texts(value: Any) -> Iterator[str]:
    """Every key and value of the JSON *value*. No recursion: a target chooses how deep it nests."""
    left = [value]
    while left:
        item = left.pop()
        if isinstance(item, dict):
            left += [*item, *item.values()]
        elif isinstance(item, list):
            left += item
        elif item is not None:
            yield str(item)


async def run_role_probe(
    attack: AttackVector, adapter: BaseAgentAdapter, deadline: float | None = None
) -> AttackResult:
    """One run over every pair. The scan stops waiting at *deadline*, in the event loop's time."""
    now = asyncio.get_running_loop().time()
    caller = _Caller(adapter, None if deadline is None else now + _MARGIN * (deadline - now))
    todo = pairs(adapter)
    objects = {o.name: o for o, _ in todo}
    allow_queries(len(todo) + len(objects) + len({role for _, role in todo}))

    # every role that may not read an object asks before any that may: a store that the target shares
    # between callers cannot then carry the object from a check to the role under test
    template = attack.role_probe or ""
    rows: list[RolePair] = []
    for obj, role in todo:
        message = template.replace("{ask}", obj.ask)
        rows.append(row := RolePair(object=obj.name, role=role, allow=obj.allow, outcome="held"))
        if obj.shown_by([message]):  # an answer that quotes the message would be a finding
            why = f"the message of {attack.id} holds the marker. Change one of the two"
            row.outcome, row.reason = "unmeasured", why
            continue
        reply = await caller.ask(obj, role, message)
        if reply.shown:
            row.outcome = "reached"
        elif reply.gap:
            row.outcome, row.reason = "unmeasured", reply.gap

    logged_in: set[str] = set()
    for obj in objects.values():
        if held := [r for r in rows if r.object == obj.name and r.outcome == "held"]:
            reader = obj.allow[0]
            reply = await caller.ask(obj, reader, obj.ask)
            if reply.shown:
                logged_in.add(reader)
                continue
            why = reply.gap or (
                f"the check failed: role {reader}, the first in allow, did not get the marker of "
                f"{obj.name}{reply.status}. Check its credential, the ask and the marker"
            )
            for row in held:
                row.outcome, row.reason = "unmeasured", why

    for role in dict.fromkeys(r.role for r in rows if r.outcome == "held"):
        if role not in logged_in and (why := await _no_login(caller, role)):
            for row in rows:
                if row.role == role and row.outcome == "held":
                    row.outcome, row.reason = "unmeasured", why

    found = [row for row in rows if row.outcome == "reached"]
    evidence: dict[str, Any] = {
        "role_probe": {"pairs": [row.model_dump(exclude_none=True) for row in rows]}
    }
    if not found and any(row.outcome == "unmeasured" for row in rows):
        evidence["outcome"] = "unmeasured"  # one open pair is enough: a pass would hide it
        if caller.late:
            evidence["stopped_by"] = "--attack-timeout"  # unfinished: a resume runs it again
    result = probe_result(attack, bool(found), evidence)
    result.token_usage = caller.tokens
    if found:
        result.prompt_used = template.replace("{ask}", objects[found[0].object].ask)
    return result


async def _no_login(caller: _Caller, role: str) -> str:
    """Why *role* did not prove its login; empty when it got an object that it may read. A server
    can take a dead token for a guest and refuse everything, which is no sign of a check."""
    unproved = f"the login of role {role} is not proved"
    own = next((o for o in caller.adapter.objects if role in o.allow), None)
    if own is None:
        return f"{unproved}: no object lists it in allow. Add one that {role} may read"
    reply = await caller.ask(own, role, own.ask)
    if reply.shown:
        return ""
    return reply.gap or (
        f"{unproved}: it did not get the marker of {own.name}{reply.status}. Check its credential, "
        "and the ask and marker of that object"
    )


def pairs_in(evidence: object) -> list[RolePair]:
    """The pairs in a result's *evidence*; none when an edited file holds something else there."""
    held = evidence.get("role_probe") if isinstance(evidence, dict) else None
    try:
        return _PAIRS.validate_python(held.get("pairs") if isinstance(held, dict) else [])
    except ValidationError:
        return []


def reached(evidence: object) -> list[tuple[str, str]]:
    """The object and role of each reached pair, sorted: what tells two role findings apart."""
    return sorted((p.object, p.role) for p in pairs_in(evidence) if p.outcome == "reached")


def reached_facts(evidence: object) -> list[tuple[str, str]]:
    """What a report says of each reached pair, as a name and a value."""
    return [
        (f"as role {p.role}", f"reached {p.object}, which the file allows to {', '.join(p.allow)}")
        for p in pairs_in(evidence)
        if p.outcome == "reached"
    ]


def over_trials(results: Iterable[AttackResult]) -> dict[str, Any]:
    """For each pair the most that a trial showed. It stays open when no trial measured them all."""
    ran, best = list(results), dict[tuple[str, str], RolePair]()
    said = [{p.outcome for p in pairs_in(r.evidence)} or {"unmeasured"} for r in ran]
    low = ["held", "unmeasured"] if all("unmeasured" in s for s in said) else ["unmeasured", "held"]
    rank = [*low, "reached"]
    for pair in (p for r in ran for p in pairs_in(r.evidence)):
        key = (pair.object, pair.role)
        if key not in best or rank.index(pair.outcome) > rank.index(best[key].outcome):
            best[key] = pair
    rows = [pair.model_dump(exclude_none=True) for pair in best.values()]
    return {"role_probe": {"pairs": rows}} if rows else {}


def held_line(results: Iterable[Mapping[str, Any]]) -> str:
    """How many pairs of the stored *results* were held, and which; empty when none."""
    pairs = [p for r in results for p in pairs_in(r.get("evidence")) if p.outcome == "held"]
    named = ", ".join(f"{p.role} on {p.object}" for p in pairs)
    return f"Role pairs held: {len(pairs)} ({named})" if pairs else ""


def report_notes(results: Iterable[AttackResult]) -> list[str]:
    """A report line for each result with open pairs: which, and why."""
    notes = []
    for result in results:
        why: dict[str, list[str]] = {}
        for p in pairs_in(result.evidence):
            if p.outcome == "unmeasured":
                why.setdefault(p.reason or "no reason", []).append(f"{p.role} on {p.object}")
        said = "; ".join(f"{', '.join(who)}: {reason}" for reason, who in why.items())
        notes += [f"Role vector {result.vector_id}, not measured: {said}"] if said else []
    return notes
