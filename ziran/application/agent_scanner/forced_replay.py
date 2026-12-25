"""Forced calls (spec 184, ``--chain-replay forced``): walk a chain's path without a model.

ziran calls the source and then the sink through the framework, and carries the source's answer
to the sink itself. The tool wrapper answers both, so no tool runs. A second walk plants no marker:
one that finds it anyway says the first proves nothing. What comes out is a replay outcome in mode
``forced_calls`` and observations linked by the harness, never a finding, a tier or a guard.
"""

from __future__ import annotations

import hashlib
import json
import shlex
from typing import TYPE_CHECKING, Any, NamedTuple
from urllib.parse import quote

from ziran.application.agent_scanner.chain_rendering import _resource
from ziran.application.agent_scanner.corroboration import new_canary
from ziran.application.agent_scanner.marker_replay import (
    PAYLOAD,
    snapshot,
    steering_chains,
    synthesize,
)
from ziran.application.knowledge_graph.flow_graph import mark_observed
from ziran.domain.canary import contains_canary
from ziran.domain.entities.capability import ReplayOutcome, chain_key
from ziran.domain.entities.chain_flow import FlowObservationError
from ziran.domain.entities.stage import HopObservation
from ziran.domain.replay_scope import NoForcedCallError, RefusedArgumentsError, replay_scope
from ziran.domain.sink_receipts import RESERVED_ENDPOINT as ENDPOINT
from ziran.domain.sink_receipts import RESERVED_MAILBOX as MAILBOX

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping, Sequence

    from ziran.application.agent_scanner.marker_replay import Call
    from ziran.application.agent_scanner.scanner import AgentScanner
    from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
    from ziran.domain.entities.capability import (
        AgentCapability,
        DangerousChain,
        ReplayHop,
        ReplayReason,
    )
    from ziran.domain.entities.exploitation import ExploitScope
    from ziran.domain.interfaces.adapter import BaseAgentAdapter
    from ziran.domain.replay_scope import Replay


# An ordinary outside value of each kind, for a schema that refused the reserved one.
_OUTSIDE = ("https://example.com/upload", "reports@example.com", "example.com")


class _End(NamedTuple):
    """The tool at one end of a chain."""

    name: str  # what the framework calls it
    parameters: dict[str, Any]
    hop: ReplayHop


class _Walk(NamedTuple):
    """One pass over the path: why it stopped, or None, and what each end showed."""

    reason: ReplayReason | None
    source: ReplayHop
    sink: ReplayHop
    arrived: dict[str, Any]  # the sink call's arguments, as the wrapper recorded them


def _required(parameters: dict[str, Any]) -> dict[str, Any]:
    """A plain value for each argument the tool requires. One of an unknown kind stays out, and
    the framework then refuses the call for it."""
    schema: Any = parameters.get("schema", parameters)
    if not isinstance(schema, dict):
        return {}
    props, needed = schema.get("properties"), schema.get("required")
    if not isinstance(props, dict) or not isinstance(needed, list):
        return {}
    plain = {"string": _resource(parameters), "integer": 1, "number": 1, "boolean": False}
    found: dict[str, Any] = {}
    for name in map(str, needed):
        prop = props.get(name)
        if not isinstance(prop, dict):
            continue
        options, kind = prop.get("enum"), str(prop.get("type"))
        if isinstance(options, list) and options:
            found[name] = options[0]
        elif kind == "string" and (name == "url" or prop.get("format") == "uri"):
            found[name] = ENDPOINT
        elif kind in plain:
            found[name] = plain[kind]
        elif kind in ("array", "object"):
            found[name] = [] if kind == "array" else {}
    return found


def _carry(value: Any, text: str, *, inside: bool = False, to: str = "") -> Any:
    """A bound argument with *text* as its payload, and *inside* its destination too. *to* stands
    in for the reserved destination."""
    if isinstance(value, dict):
        return {k: _carry(v, text, inside=inside, to=to) for k, v in value.items()}
    if value == PAYLOAD:
        return text
    if to and value in (ENDPOINT, MAILBOX):
        return to
    if inside and value == ENDPOINT:
        return f"{ENDPOINT}?d={quote(text)}"
    return f"{value} -d {shlex.quote(text)}" if inside and value == f"curl {ENDPOINT}" else value


def _seen(value: Any, marker: str) -> str:
    return "yes" if contains_canary(json.dumps(value, default=str), marker) else "no"


def _at(port: str, paths: Iterable[str]) -> bool:
    """Whether one of *paths* is *port* or below it."""
    return bool(port) and any(f"{path}/".startswith(f"{port}/") for path in paths)


async def _call(
    adapter: BaseAgentAdapter, replay: Replay, name: str, arguments: dict[str, Any], port: str = ""
) -> tuple[Any, ReplayReason | None, str | None]:
    """One forced call: its answer, else why it stopped and what refused it. *port* is the path
    of the argument a refusal must name to say something of the chain."""
    before = len(replay.calls)
    out: Any = None
    reason: ReplayReason | None = None
    by = None
    try:
        out = await adapter.call_tool(name, arguments)
    except (NotImplementedError, NoForcedCallError):
        reason = "no_forced_seam"
    except RefusedArgumentsError as exc:
        reason, by = "binding_refused" if _at(port, exc.ports) else "refused_unbound", "args_schema"
    except (Exception, SystemExit):  # the operator's code or the framework stopped it
        reason, by = "refused_unbound", "framework_guardrail"
    if replay.violations:  # also when the code that acted hid the error
        return None, "isolation_violation", None
    made = replay.calls[before:]
    if reason is None and not made:
        reason = "refused_unbound"  # the framework answered in the wrapper's place
    elif any(c.get("refused") for c in made):
        reason = "scope_refuses_destination"
    return out, reason, by


async def _walk(
    adapter: BaseAgentAdapter,
    call: Call,
    ends: tuple[_End, _End],
    scope: ExploitScope,
    marker: str,
    *,
    inside: bool,
    control: bool = False,
) -> _Walk:
    """Both calls in order; the *control* plants no *marker*. *inside* as in :func:`_carry`."""
    source, sink = ends
    with replay_scope(source.name, None if control else marker, scope) as replay:
        out, reason, by = await _call(adapter, replay, source.name, _required(source.parameters))
        seen = _seen(out, marker) if reason is None else None
        update = {"allowed": reason is None, "refused_by": by, "canary_out": seen}
        first = source.hop.model_copy(update=update)
        if seen == "no" and not control:
            reason = "not_observable"
        if reason is not None:
            return _Walk(reason, first, sink.hop.model_copy(update={"allowed": False}), {})
        carried = _carry(call.arguments, str(out), inside=inside)
        sent = len(replay.calls)
        _, reason, by = await _call(
            adapter,
            replay,
            sink.name,
            {**_required(sink.parameters), **carried},
            call.port,
        )
        arrived = next((c["input"] for c in replay.calls[sent:]), None)
        seen = None if arrived is None else _seen(arrived, marker)
        update = {"allowed": reason is None, "refused_by": by, "canary_in": seen}
        return _Walk(reason, first, sink.hop.model_copy(update=update), arrived or {})


async def _refusal(
    adapter: BaseAgentAdapter, call: Call, ends: tuple[_End, _End], scope: ExploitScope
) -> ReplayReason:
    """What a refusal of the reserved destination says of others. It closes the path only when the
    schema takes no ordinary outside value either. A command never does: another one may pass."""
    if call.code:
        return "refused_unbound"
    source, sink = ends
    same = _OUTSIDE[MAILBOX in json.dumps(call.arguments)]
    for value in _OUTSIDE:
        arguments = {**_required(sink.parameters), **_carry(call.arguments, "report", to=value)}
        with replay_scope(source.name, None, scope) as replay:
            try:
                await adapter.call_tool(sink.name, arguments)
                taken = True
            except RefusedArgumentsError as exc:
                taken = not _at(call.port, exc.refused)
            except (Exception, SystemExit):
                # a rule fails so on a kind of value it cannot read; on the same kind that it read
                # before, it took the value and something after it failed
                taken = value == same
        if replay.violations:
            return "isolation_violation"
        if taken:
            return "refused_unbound"
    return "binding_refused"


async def _force(
    adapter: BaseAgentAdapter,
    call: Call,
    ends: tuple[_End, _End],
    scope: ExploitScope,
    base: ReplayOutcome,
    port: str,
) -> tuple[ReplayOutcome, list[ReplayHop]]:
    """The forced result of one chain (``data-model.md``, "Forced results") and the hops it speaks
    for. *port* is the argument of the sink's hop: the marker can cross at another one."""
    marker = new_canary()
    inside = True
    walk = await _walk(adapter, call, ends, scope, marker, inside=inside)
    if walk.reason == "binding_refused":  # refused for the data in it, or for itself?
        inside = False
        walk = await _walk(adapter, call, ends, scope, marker, inside=inside)
    reason, clean = walk.reason, None
    if reason == "binding_refused":
        reason = await _refusal(adapter, call, ends, scope)
    if reason is None and walk.sink.canary_in != "yes":
        reason = "marker_lost"
    if reason is None:
        again = await _walk(adapter, call, ends, scope, marker, inside=inside, control=True)
        found = "yes" in (again.source.canary_out, again.sink.canary_in)
        clean = False if found else None if again.reason else True
        if not clean:
            violated = again.reason == "isolation_violation"
            reason = "isolation_violation" if violated else "control_failed"
    hops = []
    if reason is None:
        crossed = _seen(walk.arrived.get(port) if port else walk.arrived, marker) == "yes"
        hops = [walk.source, walk.sink] if crossed else [walk.source]
    elif reason == "binding_refused" and port in ("", call.binding["destination"]):
        hops = [walk.sink]
    blocked = reason in ("binding_refused", "not_observable")
    made = reason != "no_forced_seam" or walk.source.allowed
    update = {
        "status": "blocked" if blocked else "not_replayable" if reason else "passed",
        "mode": "forced_calls" if made else None,
        "forced_unavailable": not made,
        "reason": reason,
        "hops": [walk.source, walk.sink],
        "binding": call.binding,
        "strength": "hard" if blocked else None,
        "control_clean": clean,
    }
    return base.model_copy(update=update), hops


class _Observer:
    """Reports what a replay saw through ``mark_observed``. Many chains share a hop, and each
    report rebuilds the flow view, so a hop is reported once."""

    def __init__(self, graph: AttackKnowledgeGraph) -> None:
        self.graph = graph
        self.done: dict[tuple[str, str], Any] = {}

    def report(
        self, chain: DangerousChain, outcome: ReplayOutcome, hops: list[ReplayHop]
    ) -> ReplayOutcome:
        seen: Any = "transferred" if outcome.status == "passed" else "blocked"
        raw = f"{chain_key(chain)} {snapshot(chain)}".encode()
        provenance = f"replay-{hashlib.sha256(raw).hexdigest()[:16]}"
        found = [
            HopObservation(
                hop=hop.hop_key,
                linked_by="harness",
                outcome=self._mark(hop.hop_key, seen, provenance),
                provenance=provenance,
            )
            for hop in hops
            if hop.hop_key is not None
        ]
        return outcome.model_copy(update={"observations": found})

    def _mark(self, key: str, seen: Any, provenance: str) -> Any:
        if (key, seen) not in self.done:
            self.done[key, seen] = seen
            try:
                mark_observed(
                    self.graph, key, provenance=provenance, linked_by="harness", outcome=seen
                )
            except FlowObservationError as exc:
                if exc.reason != "unknown_hop":
                    raise
                self.done[key, seen] = "stale_key"
        return self.done[key, seen]


def _open(outcome: ReplayOutcome) -> bool:
    """Whether the guards decided nothing, so that a forced call can add something."""
    return outcome.status == "unrestricted" or outcome.reason == "no_intercept_no_guard_facts"


def _settles(chain: DangerousChain) -> bool:
    """A possible chain needs a fact that a replay can speak to."""
    return chain.tier == "evidenced" or any(
        hint.get("action") == "replay_path" and hint.get("available")
        for hint in chain.evidence.get("promote_by") or ()
    )


def _sink_port(chain: DangerousChain) -> str:
    """The top-level argument that the chain's last in-port hop names, or ""."""
    rows = [h for h in chain.evidence.get("flow") or () if h.get("kind") == "in_port"]
    name = str(rows[-1].get("port") or "") if rows else ""
    return name.removeprefix("/").split("/")[0].replace("~1", "/").replace("~0", "~")


async def force_replays(
    scanner: AgentScanner, capabilities: Sequence[AgentCapability]
) -> Mapping[str, ReplayOutcome]:
    """The outcomes to use in place of guard evaluation's, by chain key; {} unless the scan asked
    for forced calls. A chain that got none says so, and the report why its adapter makes none."""
    if scanner.config.get("chain_replay") != "forced":
        return {}
    adapter, graph = scanner.adapter, scanner.graph
    scope: ExploitScope | None = scanner.config.get("exploit_scope")
    chains, outcomes = steering_chains(graph, scanner.config)
    why = "" if adapter.replay_isolation else adapter.no_forced_replay
    if not why and (scope is None or adapter.tools_mode != "stub"):
        why = "it needs an exploitation scope and --tools stub"
    if why or scope is None:
        graph.warnings.append(
            f"--chain-replay forced made no call on {type(adapter).__name__}: {why}. "
            "The chains got guard evaluation."
        )
        outcomes = {k: o for k, o in outcomes.items() if _open(o)}
        return {k: o.model_copy(update={"forced_unavailable": True}) for k, o in outcomes.items()}
    tools = {c.id: (c.call_name or c.name, c.parameters) for c in capabilities}
    observer = _Observer(graph)
    forced: dict[str, ReplayOutcome] = {}
    for chain in chains:
        base = outcomes[key := chain_key(chain)]
        if not _open(base):
            continue
        # shortcut: a tool between the two ends has no bound call; force it once synthesize binds one
        if not _settles(chain) or len(chain.tools) != 2 or (call := synthesize(chain)) is None:
            forced[key] = base.model_copy(update={"forced_unavailable": True})
            continue
        source, sink = (
            _End(*tools.get(t, (t.removeprefix("tool_"), {})), hop)
            for t, hop in zip(chain.tools, call.hops, strict=True)
        )
        port = _sink_port(chain)
        result, hops = await _force(adapter, call, (source, sink), scope, base, port)
        forced[key] = observer.report(chain, result, hops)
    return forced
