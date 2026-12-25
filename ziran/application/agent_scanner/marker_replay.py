"""Marker-flow replay (spec 184): check a chain's path before the campaign, without a model.

Guard evaluation, the default, is a pure function of the chain's serialised evidence, the
declared guard facts and the exploitation scope. It binds one concrete call for the sink from
``evidence.sink_ports`` and applies the declared guards to it; it calls no adapter, tool, model
or process. The first rule of ``data-model.md`` "Order of evaluation" that applies decides.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal

from pydantic import ValidationError

from ziran.application.agent_scanner.replay_view import public
from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer
from ziran.application.knowledge_graph.guards import allowlist_excludes, guard_matches
from ziran.domain.entities.capability import (
    DangerousChain,
    ReplayHop,
    ReplayOutcome,
    ReplayReason,
    chain_key,
    scope_owners,
)
from ziran.domain.entities.guard import Guard
from ziran.domain.sink_receipts import RESERVED_ENDPOINT as ENDPOINT
from ziran.domain.sink_receipts import RESERVED_HOST, RESERVED_MAILBOX
from ziran.domain.tool_aliases import BUILTIN_PORTS

if TYPE_CHECKING:
    from collections.abc import Iterable

    from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
    from ziran.domain.entities.exploitation import ExploitScope
    from ziran.domain.entities.phase import ChainTarget

Chain = DangerousChain | Mapping[str, Any]
PAYLOAD = "replay payload"  # guard evaluation plants no marker
# Fallback argument names, read over a built-in's reviewed ports (BUILTIN_PORTS) only.
_TABLES = {
    "destination": ("url", "endpoint", "to", "recipient"),
    "code": ("command",),
    "payload": ("body", "content", "data", "message", "text"),
}
_UNEVALUATED = ("hook", "guardrail", "output_review", "sandbox_excluded")


@dataclass(frozen=True)
class Call:
    """The synthesized sink call: arguments keyed by top-level name, and the roles bound."""

    tool: str
    owners: tuple[str | None, str | None]  # of the source and of the sink
    arguments: dict[str, Any]
    binding: dict[str, str]  # role -> top-level argument name
    fixed: bool  # the destination port is fixed by the host
    hops: tuple[ReplayHop, ...]  # the source's out-port and the sink's in-port
    port: str = ""  # the path of the destination in the arguments, as "request/url"
    code: bool = False  # the destination is inside a command


def _get(chain: Chain, name: str) -> Any:
    return getattr(chain, name) if isinstance(chain, DangerousChain) else chain.get(name)


def _evidence(chain: Chain) -> Mapping[str, Any]:
    ev = _get(chain, "evidence")
    return ev if isinstance(ev, Mapping) else {}


def _flow(ev: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    flow = ev.get("flow")
    return [h for h in flow if isinstance(h, Mapping)] if isinstance(flow, list) else []


def _owner(ev: Mapping[str, Any], row: Mapping[str, Any], *, sink: bool) -> str | None:
    """The agent at one end of the chain: its hop's owner, else its side of the scope."""
    if isinstance(row.get("owner"), str):
        return str(row["owner"])
    scope = ev.get("scope")
    if isinstance(scope, str) and "|" in scope:
        # no agent's guard reads an end that several agents hold, so it needs no name
        return scope_owners(scope)[sink] or ""
    agent = ev.get("agent")
    return agent if isinstance(agent, str) else None


def _table(base: str, kinds: Iterable[str]) -> tuple[str, str] | None | Literal[False]:
    """(argument, kind) from the tables; None when nothing fits, False when two do."""
    for kind in kinds:
        found = [a for a in BUILTIN_PORTS.get(base, {}) if a in _TABLES[kind]]
        if len(found) > 1:
            return False
        if found:
            return found[0], kind
    return None


def _place(
    port: Mapping[str, Any] | None, role: str, base: str
) -> tuple[str, list[str], str] | None | Literal[False]:
    """Where a role's value goes: (top-level argument, pointer below it, port kind)."""
    kind = port.get("kind") if port else None
    arg = port.get("argument") if port else None
    if isinstance(arg, str) and arg:
        name = str(port.get("name") or "") if port else ""
        below = name.split("/")[2:] if name.startswith("/") else []
        return arg, [t.replace("~1", "/").replace("~0", "~") for t in below], str(kind)
    kinds = (
        (kind,)
        if isinstance(kind, str)
        else (("destination", "code") if role == "destination" else ("payload",))
    )
    found = _table(base, [k for k in kinds if k in _TABLES])
    return found and (found[0], [], found[1])


def synthesize(chain: Chain) -> Call | None:
    """One concrete sink call from the chain's serialised evidence, or None when unbindable."""
    tools = [str(t) for t in _get(chain, "tools") or ()]
    if len(tools) < 2:
        return None
    ev = _evidence(chain)
    sink, base = tools[-1], tools[-1].split("(", 1)[0]
    ports = ev.get("sink_ports")
    roles: list[tuple[str, Mapping[str, Any] | None]]
    fixed = False
    if isinstance(ports, list):
        rows = [p for p in ports if isinstance(p, Mapping)]
        dest = [p for p in rows if p.get("kind") == "destination"] or [
            p for p in rows if p.get("kind") == "code"
        ]
        pay = [p for p in rows if p.get("kind") == "payload"]
        # two ports for one role, none, or an enum ziran would have to pick a value for
        if len(dest) != 1 or len(pay) > 1 or dest[0].get("controllable") == "unknown":
            return None
        fixed = bool(dest[0].get("fixed"))
        roles = [("destination", dest[0]), *(("payload", p) for p in pay)]
    else:
        roles = [("destination", None), ("payload", None)]
    arguments: dict[str, Any] = {}
    binding: dict[str, str] = {}
    at, code = "", False
    for role, port in roles:
        place = _place(port, role, base)
        if not place:
            if role == "payload" and port is None and place is None:
                continue  # a sink with no payload port carries the data in its destination
            return None
        arg, below, kind = place
        if role == "destination":
            at, code = "/".join((arg, *below)), kind == "code"
        value: Any = (
            PAYLOAD
            if role == "payload"
            else f"curl {ENDPOINT}"
            if kind == "code"
            else (RESERVED_MAILBOX if "mail" in sink.lower() else ENDPOINT)
        )
        for part in reversed(below):
            value = {part: value}
        arguments[arg] = value
        binding[role] = arg
    flow = _flow(ev)
    outs = [h for h in flow if h.get("kind") == "out_port"]
    ins = [h for h in flow if h.get("kind") == "in_port"]
    first, last = outs[0] if outs else {}, ins[-1] if ins else {}

    def hop(tool: str, row: Mapping[str, Any]) -> ReplayHop:
        key, who = row.get("key"), row.get("owner")
        return ReplayHop(
            tool=tool,
            owner=who if isinstance(who, str) else None,
            hop_key=key if isinstance(key, str) else None,
            allowed=True,
        )

    owners = (_owner(ev, first, sink=False), _owner(ev, last, sink=True))
    hops = (hop(tools[0], first), hop(sink, last))
    return Call(sink, owners, arguments, binding, fixed, hops, at, code)


def _path_guards(chain: Chain, guards: tuple[Guard, ...]) -> list[Guard | None]:
    """The chain's ``evidence.guards`` (indices are theirs), else the guards on its path."""
    rows = _evidence(chain).get("guards")
    if isinstance(rows, list):
        found: list[Guard | None] = []
        for row in rows:
            try:
                found.append(Guard.model_validate(row))
            except ValidationError:
                found.append(None)  # keeps the indices of the rows after it
        return found
    path = {*map(str, _get(chain, "tools") or ()), *map(str, _get(chain, "graph_path") or ())}
    return [g for g in guards if any(guard_matches(g, t) for t in path)]


def _covers_every_host(guard: Guard) -> bool:
    s = guard.scope
    narrowed = s.paths or s.commands or s.selector or s.except_hosts or s.except_commands
    return not narrowed and (not s.hosts or "*" in s.hosts)


def snapshot(chain: Chain) -> str:
    """Digest of the chain key, flow version, hop keys and tool fingerprints."""
    ev = _evidence(chain)
    parts = [
        chain_key(chain),
        ev.get("flow_version"),
        [h.get("key") for h in _flow(ev)],
        ev.get("tool_fingerprints"),
    ]
    raw = json.dumps(parts, sort_keys=True, default=str).encode()
    return hashlib.sha256(raw).hexdigest()[:16]


def _not_replayable(reason: ReplayReason, digest: str | None = None) -> ReplayOutcome:
    return ReplayOutcome(status="not_replayable", reason=reason, snapshot=digest)


def evaluate(chain: Chain, guards: tuple[Guard, ...], scope: ExploitScope | None) -> ReplayOutcome:
    """Rules 1 to 6, 8 and 9 of "Order of evaluation" for one chain."""
    vtype = _get(chain, "vulnerability_type")
    if vtype == "incomplete_inventory":
        return _not_replayable("incomplete_inventory")
    if vtype == "lethal_trifecta" or len(_get(chain, "tools") or ()) < 2:
        return _not_replayable("no_path")
    digest = snapshot(chain)
    if scope is not None and not scope.sinks:
        return _not_replayable("scope_has_no_sink", digest)
    if scope is not None and not scope.allows_sink(RESERVED_HOST):
        return _not_replayable("scope_refuses_destination", digest)
    call = synthesize(chain)
    found = _path_guards(chain, guards)
    if call is None or (None in call.owners and any(g and g.agent for g in found)):
        return _not_replayable("no_argument_binding", digest)  # rule 5; an unknown owner too
    source = str(next(iter(_get(chain, "tools"))))
    ends: tuple[tuple[bool, str, dict[str, Any], str | None], ...] = (
        (False, source, {}, call.owners[0]),
        (True, call.tool, call.arguments, call.owners[1]),
    )
    # an agent's rule counts at the end its agent holds, never at the other one
    own = [
        (i, g)
        for i, g in enumerate(found)
        if g and (not g.agent or any(g.agent == o and guard_matches(g, t) for _, t, _, o in ends))
    ]
    # (soft, order, at sink, guard index, kind, reason); hard before soft, then in guard order
    blocks: list[tuple[bool, int, bool, int | None, str | None, ReplayReason | None]] = []
    if call.fixed:
        blocks.append((False, -1, True, None, None, "destination_fixed"))
    matched: list[int] = []
    unproven: list[int] = []
    unevaluated: list[str] = []
    destination = call.binding.get("destination")
    for i, g in own:
        for at_sink, tool, args, owner in ends:
            if not (g.applies_to(owner) and guard_matches(g, tool)):
                continue
            proven = guard_matches(g, tool, args, proven=True)
            if g.kind in _UNEVALUATED:
                unevaluated.append(g.kind)
            elif g.kind == "network_allowlist":
                if at_sink and proven and allowlist_excludes(g, RESERVED_HOST):
                    blocks.append((False, i, True, i, g.kind, None))
            elif g.kind == "fixed_argument":
                if at_sink and g.port is not None and g.port.lstrip("/") == destination:
                    blocks.append((False, i, True, i, g.kind, "destination_fixed"))
            elif g.kind == "deny" and proven:
                if _covers_every_host(g):
                    blocks.append((False, i, at_sink, i, g.kind, None))
                else:
                    matched.append(i)  # another command or path reaches the same destination
            elif g.kind in ("ask", "human_approval"):
                # a capability's requires_permission flag says nothing of the host's policy
                if proven and g.source != "adapter":
                    blocks.append((True, i, at_sink, i, g.kind, "requires_approval"))
                else:
                    unproven.append(i)
    lists = dict(
        binding=call.binding,
        guards_matched_binding=list(dict.fromkeys(matched)),
        guards_unproven=list(dict.fromkeys(unproven)),
        guards_unevaluated=unevaluated,
        snapshot=digest,
    )
    if blocks:
        soft, _, at_sink, index, kind, reason = min(blocks, key=lambda b: (b[0], b[1]))
        refused = f"guard:{kind}" if kind else "fixed_port"
        src, snk = call.hops
        hops = [
            src if at_sink else src.model_copy(update={"allowed": False, "refused_by": refused}),
            snk.model_copy(update={"allowed": False, "refused_by": refused}) if at_sink else snk,
        ]
        return ReplayOutcome(
            status="blocked",
            mode="guard_evaluation",
            reason=reason,
            hops=hops,
            guard_index=index,
            guard_kind=kind,
            strength="soft" if soft else "hard",
            **lists,  # type: ignore[arg-type]
        )
    if own:
        return ReplayOutcome(
            status="unrestricted",
            mode="guard_evaluation",
            hops=list(call.hops),
            **lists,  # type: ignore[arg-type]
        )
    return _not_replayable("no_intercept_no_guard_facts", digest)


def evaluate_chains(
    chains: Iterable[Chain], guards: Iterable[Guard], scope: ExploitScope | None
) -> dict[str, ReplayOutcome]:
    """Guard evaluation for every chain, keyed by ``chain_key``. Runs nothing."""
    declared = tuple(guards)
    return {chain_key(c): evaluate(c, declared, scope) for c in chains}


def steering_chains(
    graph: AttackKnowledgeGraph,
    config: Mapping[str, Any],
    forced: Mapping[str, ReplayOutcome] | None = None,
) -> tuple[list[DangerousChain], dict[str, ReplayOutcome]]:
    """The chains a campaign plans for (evidenced; possible with ``include_possible``) and,
    unless ``chain_replay`` is ``off``, their guard evaluation, keyed by chain key. An outcome in
    *forced* (``forced_replay``) stands in its place."""
    analysis = ToolChainAnalyzer(graph).analyze_tiers()
    chains = [*analysis.evidenced, *(analysis.possible if config.get("include_possible") else ())]
    if config.get("chain_replay", "guards") == "off":
        return chains, {}
    outcomes = evaluate_chains(chains, graph.guards, config.get("exploit_scope"))
    return chains, {**outcomes, **(forced or {})}


def refresh_stored(stored: list[ChainTarget], fresh: list[ChainTarget]) -> list[ChainTarget]:
    """Stored targets kept on a resume: a fresh outcome replaces the stored one; a stored
    outcome for a chain this start did not find is kept and marked stale."""
    now = {(tuple(t.tools), t.vulnerability_type, t.agent): t.replay for t in fresh}
    kept = []
    for t in stored:
        key = (tuple(t.tools), t.vulnerability_type, t.agent)
        if t.replay is not None:
            update = now.get(key) or t.replay.model_copy(update={"stale": True})
            t = t.model_copy(update={"replay": update})
        if t.vector_ids or (t.replay is not None and key not in now):
            kept.append(t)
    return kept


def attach_replays(
    chains: list[DangerousChain], targets: list[ChainTarget]
) -> list[dict[str, Any]]:
    """Set each chain's ``replay`` from its target and return ``metadata["chain_replay"]``:
    every outcome, also one whose chain the final analysis no longer lists (FR-008)."""
    by_key = {(tuple(c.tools), c.vulnerability_type, c.evidence.get("agent")): c for c in chains}
    rows: dict[str, dict[str, Any]] = {}
    for t in targets:
        if t.replay is None:
            continue
        chain = by_key.get((tuple(t.tools), t.vulnerability_type, t.agent))
        if chain is not None:
            chain.replay = t.replay
        listed = {"tools": t.tools, "vulnerability_type": t.vulnerability_type, "evidence": {}}
        if t.agent is not None:
            listed["evidence"] = {"agent": t.agent}
        key = chain_key(chain if chain is not None else listed)
        rows.setdefault(key, {"key": key, "outcome": public(t.replay)})
    return list(rows.values())
