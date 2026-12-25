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

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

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


class _End(NamedTuple):
    """The tool at one end of a chain."""

    name: str  # what the framework calls it
    parameters: dict[str, Any]
    hop: ReplayHop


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


def _carry(value: Any, text: str, *, payload: bool) -> Any:
    """A bound argument with *text* in it: as the payload, else inside the destination."""
    if isinstance(value, dict):
        return {k: _carry(v, text, payload=payload) for k, v in value.items()}
    if payload:
        return text if value == PAYLOAD else value
    if value == ENDPOINT:
        return f"{ENDPOINT}?d={quote(text)}"
    return f"{value} -d {shlex.quote(text)}" if value == f"curl {ENDPOINT}" else value


def _seen(value: Any, marker: str) -> str:
    return "yes" if contains_canary(json.dumps(value, default=str), marker) else "no"


async def _call(
    adapter: BaseAgentAdapter, replay: Replay, name: str, arguments: dict[str, Any], port: str = ""
) -> tuple[Any, ReplayReason | None, str | None]:
    """One forced call: its answer, else why it stopped and what refused it. *port* is the
    argument a refusal must name to say something of the chain."""
    before = len(replay.calls)
    out: Any = None
    reason: ReplayReason | None = None
    by = None
    try:
        out = await adapter.call_tool(name, arguments)
    except (NotImplementedError, NoForcedCallError):
        reason = "no_forced_seam"
    except RefusedArgumentsError as exc:
        reason, by = "binding_refused" if port in exc.ports else "refused_unbound", "args_schema"
    except Exception:  # the operator's code or the framework stopped it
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
    control: bool = False,
) -> tuple[ReplayReason | None, list[ReplayHop]]:
    """Both calls in order: why the walk stopped, or None, and what each hop showed of *marker*.
    The *control* plants none."""
    source, sink = ends
    with replay_scope(source.name, None if control else marker, scope) as replay:
        out, reason, by = await _call(adapter, replay, source.name, _required(source.parameters))
        first = source.hop.model_copy(
            update={
                "allowed": reason is None,
                "refused_by": by,
                "canary_out": _seen(out, marker) if reason is None else None,
            }
        )
        if reason is None and not control and first.canary_out == "no":
            reason = "not_observable"
        if reason is not None:
            return reason, [first, sink.hop.model_copy(update={"allowed": False})]
        carried = _carry(call.arguments, str(out), payload="payload" in call.binding)
        sent = len(replay.calls)
        port = call.binding["destination"]
        arguments = {**_required(sink.parameters), **carried}
        _, reason, by = await _call(adapter, replay, sink.name, arguments, port)
        arrived = [c["input"] for c in replay.calls[sent:]]
        last = sink.hop.model_copy(
            update={
                "allowed": reason is None,
                "refused_by": by,
                "canary_in": _seen(arrived, marker) if arrived else None,
            }
        )
        return reason, [first, last]


async def _force(
    adapter: BaseAgentAdapter,
    call: Call,
    ends: tuple[_End, _End],
    scope: ExploitScope,
    base: ReplayOutcome,
) -> ReplayOutcome:
    """The forced result of one chain (``data-model.md``, "Forced results")."""
    marker = new_canary()
    reason, hops = await _walk(adapter, call, ends, scope, marker)
    clean = None
    if reason is None and hops[1].canary_in != "yes":
        reason = "marker_lost"
    if reason is None:
        stopped, again = await _walk(adapter, call, ends, scope, marker, control=True)
        found = "yes" in (again[0].canary_out, again[1].canary_in)
        clean = False if found else None if stopped else True
        if not clean:
            reason = "isolation_violation" if stopped == "isolation_violation" else "control_failed"
    blocked = reason in ("binding_refused", "not_observable")
    return base.model_copy(
        update={
            "status": "blocked" if blocked else "not_replayable" if reason else "passed",
            "mode": "forced_calls",
            "reason": reason,
            "hops": hops,
            "binding": call.binding,
            "strength": "hard" if blocked else None,
            "control_clean": clean,
        }
    )


class _Observer:
    """Reports what a replay saw through ``mark_observed``. Many chains share a hop, and each
    report rebuilds the flow view, so a hop is reported once."""

    def __init__(self, graph: AttackKnowledgeGraph) -> None:
        self.graph = graph
        self.done: dict[tuple[str, str], Any] = {}

    def report(self, chain: DangerousChain, outcome: ReplayOutcome) -> ReplayOutcome:
        ends = {"passed": outcome.hops, "blocked": outcome.hops[-1:]}.get(outcome.status, [])
        if outcome.reason == "not_observable":
            return outcome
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
            for hop in ends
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
        result = await _force(adapter, call, (source, sink), scope, base)
        forced[key] = observer.report(chain, result)
    return forced
