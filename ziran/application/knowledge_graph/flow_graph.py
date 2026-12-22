"""The derived flow view: bindings, one context per agent scope, hand-offs and state (spec 181).

Data passes between two tools of one agent only through the model's context. Each binding has
``out`` edges to its owner's context per observable out-port, and the context has ``fill``
edges to each binding per controllable in-port and one ``invoke`` edge. Hand-offs join
contexts, and a state channel joins a writing binding to the reader's context. A flow path is
``start middle* use``: ``out`` or ``write read``, then ``handoff`` or ``return`` edges, then
``fill`` (``invoke`` only for a sink with no ``fill`` edge). A tool is never in the middle.

Nodes are typed tuples, so a real name can never equal a synthetic id; hop keys percent-encode
their parts. The view is derived from the graph and never stored in it.
"""

from __future__ import annotations

import hashlib
from collections import deque
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import quote

import networkx as nx

from ziran.application.hybrid.mask import mask
from ziran.application.knowledge_graph.flow_ports import (
    REMAINDER,
    ToolBinding,
    binding_nodes,
    binding_ports,
    bindings,
    owner_of_inventory,
)
from ziran.application.knowledge_graph.graph import EdgeType, NodeType
from ziran.application.knowledge_graph.guards import denied
from ziran.application.knowledge_graph.trifecta import tool_scopes
from ziran.domain.entities.chain_flow import (
    FlowEdge,
    FlowHop,
    FlowObservation,
    FlowObservationError,
    FlowPair,
)
from ziran.domain.entities.multi_agent import INFERRED_BELOW

if TYPE_CHECKING:
    from collections.abc import Iterator

    from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
    from ziran.domain.entities.capability import Tier
    from ziran.domain.entities.chain_fact import DemotionReason

Node = tuple[str, ...]
START = frozenset({"out", "write"})
MIDDLE = frozenset({"handoff", "return"})
_HOP_KIND = {
    "out": "out_port",
    "fill": "in_port",
    "invoke": "invoke",
    "handoff": "handoff",
    "return": "return",
    "write": "state_write",
    "read": "state_read",
}
_CARRIED = ("full_context", "task_only", "tool_call")
NO_PROVENANCE = (
    "Port provenance was not available: tools without an inventory record keep the loop "
    "default (results return to the model, arguments are model-filled)"
)


def hop_key(*parts: str) -> str:
    """A stable, opaque hop key: parts percent-encoded and joined with ``/``."""
    return "/".join(quote(part, safe="") for part in parts)


def _weaker(*strengths: Tier) -> Tier:
    return "possible" if "possible" in strengths else "evidenced"


def _strength(status: str, reason: DemotionReason | None) -> Tier:
    return "possible" if status == "unknown" or reason is not None else "evidenced"


def tool_fingerprint(graph: AttackKnowledgeGraph, binding: ToolBinding) -> str:
    """The summary fingerprint of a binding's tool, else a digest of its record."""
    summary = graph.tool_summary(binding.node_id) if binding.node_id else None
    record = binding.record
    if summary is None:
        material = record.model_dump_json() if record else binding.name
    elif record is None or (
        record.input_schema in (None, summary.input_schema)
        and record.output_schema in (None, summary.output_schema)
    ):
        return summary.fingerprint
    else:  # a shared node holds one declaration: this owner's own differs
        material = summary.fingerprint + record.model_dump_json()
    return hashlib.sha256(material.encode()).hexdigest()


def handoff_strength(data: dict[str, Any]) -> tuple[Tier, DemotionReason | None]:
    """The hand-off table of ``data-model.md``, first row that applies."""
    confidence = data.get("confidence")
    pattern = str(data.get("delegation_pattern", "unknown"))
    if isinstance(confidence, int | float) and confidence < INFERRED_BELOW:
        return "possible", "low_confidence_edge"
    if pattern == "unknown":
        return "possible", "unknown_handoff"
    if pattern == "partial_context":
        return "possible", "filtered_handoff"
    if not data.get("data_shared"):
        return "possible", "control_only"
    if pattern in _CARRIED:
        return "evidenced", None
    return "possible", "unknown_handoff"


def flat_contexts(graph: AttackKnowledgeGraph, flat: list[str]) -> dict[str, list[str]]:
    """The recorded context sets of tools no agent lists: ``""`` for one, ``#<i>`` for several."""
    known = set(flat)
    sets = list(
        dict.fromkeys(
            tools for s in graph.context_sets if (tools := tuple(t for t in s if t in known))
        )
    )
    if len(sets) == 1:
        return {"": list(sets[0])}
    return {f"#{i}": list(s) for i, s in enumerate(sets)}


def build_flow_view(graph: AttackKnowledgeGraph) -> nx.MultiDiGraph:
    """Derive the flow view from the graph's tools, inventories, guards, topology and state."""
    view = nx.MultiDiGraph()
    tool_ids = binding_nodes(graph)
    scopes = tool_scopes(graph, tool_ids)
    agents = [owner for owner, _ in scopes if owner is not None]
    flat = flat_contexts(graph, next((t for owner, t in scopes if owner is None), []))
    owners = set(agents) | set(flat)
    for owner in sorted(owners):
        view.add_node(("ctx", owner), graph_id=owner if owner in agents else None)

    observed = _valid_observations(graph)
    view.graph["provenance_unavailable"] = False
    by_node: dict[str, list[Node]] = {}
    for found in bindings(graph, tool_ids):
        if found.owner:
            placed = [found] if found.owner in owners else []
        else:  # a flat tool joins each recorded set that holds it; an unlisted record the first
            placed = [
                replace(found, owner=owner)
                for owner, tools in sorted(flat.items())
                if found.node_id in tools or (found.node_id is None and owner == min(flat))
            ]
        for binding in placed:
            if binding.guards and denied(binding.guards, binding.node_id or binding.name):
                continue  # a proven whole-tool deny removes the binding
            if binding.record is None:
                view.graph["provenance_unavailable"] = True
            node = _add_binding(view, graph, binding, observed)
            if binding.node_id is not None:
                by_node.setdefault(binding.node_id, []).append(node)

    _add_handoffs(view, graph, owners, observed)
    _add_state(view, graph, by_node, observed)
    _add_gaps(view, graph, owners)
    _warn_stale(view, graph)
    return view


def _warn_stale(view: nx.MultiDiGraph, graph: AttackKnowledgeGraph) -> None:
    """Report observations whose hop is gone or whose tools changed; never raise (FR-013)."""
    snapshots = {k: tuple(d.get("snapshot", ())) for _, _, k, d in view.edges(keys=True, data=True)}
    stale = sum(
        1
        for o in graph.flow_observations
        if snapshots.get(o.hop_key.split("@", 1)[0]) != tuple(o.snapshot)
    )
    warning = f"{stale} flow observation(s) no longer apply: the tools at their hops changed"
    if stale and warning not in graph.warnings:
        graph.warnings.append(warning)


def _valid_observations(graph: AttackKnowledgeGraph) -> dict[str, list[FlowObservation]]:
    found: dict[str, list[FlowObservation]] = {}
    for observation in graph.flow_observations:
        found.setdefault(observation.hop_key, []).append(observation)
    return found


def _basis(
    observed: dict[str, list[FlowObservation]], key: str, snapshot: tuple[str, ...]
) -> tuple[str, str | None]:
    linkers = {
        o.linked_by
        for o in observed.get(key, ())
        if o.outcome == "transferred" and tuple(o.snapshot) == snapshot
    }
    if not linkers:
        return "inferred", None
    return "observed", "model" if "model" in linkers else "harness"


def _edge(
    view: nx.MultiDiGraph,
    tail: Node,
    head: Node,
    key: str,
    rel: str,
    *,
    observed: dict[str, list[FlowObservation]],
    snapshot: tuple[str, ...] = (),
    **attrs: Any,
) -> None:
    basis, linked_by = _basis(observed, key, snapshot)
    attrs.setdefault("reason", None)
    attrs.setdefault("strength", _strength(attrs.get("status", "yes"), attrs["reason"]))
    view.add_edge(
        tail,
        head,
        key=key,
        edge_type=EdgeType.CAN_FLOW_TO,
        rel=rel,
        basis=basis,
        linked_by=linked_by,
        snapshot=snapshot,
        **attrs,
    )


def _add_binding(
    view: nx.MultiDiGraph,
    graph: AttackKnowledgeGraph,
    binding: ToolBinding,
    observed: dict[str, list[FlowObservation]],
) -> Node:
    owner, name = binding.owner, binding.name
    node: Node = ("tool", owner, name)
    ctx: Node = ("ctx", owner)
    ports = binding_ports(binding)
    snapshot = (tool_fingerprint(graph, binding),)
    shown = mask(binding.node_id or name)
    view.add_node(node, graph_id=binding.node_id, binding=binding, ports=ports, snapshot=snapshot)
    common: dict[str, Any] = dict(observed=observed, snapshot=snapshot, node=shown, owner=owner)
    for port in ports.outputs:
        if port.observable == "no":
            continue
        _edge(
            view,
            node,
            ctx,
            hop_key("out", owner, name, port.name),
            "out",
            port=port.name,
            port_kind=None,
            status=port.observable,
            capacity=port.capacity,
            source=port.source,
            authority=port.authority,
            detail=port.detail,
            reason=port.reason,
            **common,
        )
    for inport in ports.inputs:
        if inport.controllable == "no":
            continue  # a fixed port stays on the binding and in sink_ports
        _edge(
            view,
            ctx,
            node,
            hop_key("in", owner, name, inport.name),
            "fill",
            port=inport.name,
            port_kind=inport.kind,
            status=inport.controllable,
            capacity=inport.capacity,
            source=inport.source,
            authority=inport.authority,
            detail=inport.detail,
            reason=inport.reason,
            **common,
        )
    _edge(
        view,
        ctx,
        node,
        hop_key("invoke", owner, name),
        "invoke",
        port=None,
        port_kind=None,
        status="yes",
        capacity="text",
        source="loop_default",
        authority="host",
        detail="",
        **common,
    )
    return node


def _add_handoffs(
    view: nx.MultiDiGraph,
    graph: AttackKnowledgeGraph,
    owners: set[str],
    observed: dict[str, list[FlowObservation]],
) -> None:
    ordinals: dict[tuple[str, str], int] = {}
    for a, b, data in sorted(
        graph.graph.edges(data=True), key=lambda e: (e[0], e[1], e[2].get("ordinal", 0))
    ):
        if data.get("edge_type") != EdgeType.DELEGATES_TO or a not in owners or b not in owners:
            continue
        n = int(data.get("ordinal", ordinals.get((a, b), 0)))
        ordinals[(a, b)] = n + 1
        via = data.get("via_tool")
        guards = tuple(g for g in graph.guards if g.applies_to(a))
        if guards and (denied(guards, b) or (isinstance(via, str) and denied(guards, via))):
            continue
        strength, reason = handoff_strength(data)
        attrs: dict[str, Any] = dict(
            observed=observed,
            node=mask(b),
            port=None,
            port_kind=None,
            status="yes" if strength == "evidenced" else "unknown",
            capacity="text",
            source="framework",
            authority="host",
            detail=str(data.get("delegation_pattern", "unknown")),
            strength=strength,
            reason=reason,
        )
        # A composed tool names the owner that actually produced its result.
        result = via is not None and data.get("data_shared") == ["tool_result"]
        rel = "return" if result else "handoff"
        _edge(
            view,
            ("ctx", a),
            ("ctx", b),
            hop_key(rel, a, b, str(n)),
            rel,
            terminal_result=result,
            owner=a,
            **attrs,
        )
        if data.get("delegation_pattern") == "tool_call" or data.get("bidirectional") is True:
            attrs["node"] = mask(a)
            _edge(
                view,
                ("ctx", b),
                ("ctx", a),
                hop_key("return", b, a, str(n)),
                "return",
                owner=b,
                **attrs,
            )


def _routes(view: nx.MultiDiGraph) -> dict[Node, set[Node]]:
    """Contexts each context reaches over hand-off and return edges, itself included."""
    middle = nx.DiGraph((u, v) for u, v, rel in view.edges(data="rel") if rel in MIDDLE)
    return {ctx: nx.descendants(middle, ctx) | {ctx} for ctx in middle}


def _add_state(
    view: nx.MultiDiGraph,
    graph: AttackKnowledgeGraph,
    by_node: dict[str, list[Node]],
    observed: dict[str, list[FlowObservation]],
) -> None:
    routes = _routes(view)
    for state, data in sorted(graph.graph.nodes(data=True), key=lambda n: str(n[0])):
        if data.get("node_type") != NodeType.AGENT_STATE:
            continue
        channel = str(data.get("channel", state))
        writers = sorted(
            u
            for u, _, d in graph.graph.in_edges(state, data=True)
            if d.get("edge_type") == EdgeType.ACCESSES_DATA and d.get("access") == "write"
        )
        readers = sorted(
            v
            for _, v, d in graph.graph.out_edges(state, data=True)
            if d.get("edge_type") == EdgeType.ACCESSES_DATA and d.get("access") == "read"
        )
        node: Node = ("state", channel)
        write_owners = set()
        for writer in writers:
            for binding_node in by_node.get(writer, ()):
                outs = [
                    p for p in view.nodes[binding_node]["ports"].outputs if p.observable != "no"
                ]
                if not outs:
                    continue
                best = min(
                    outs, key=lambda p: (_strength(p.observable, p.reason) == "possible", p.name)
                )
                owner = binding_node[1]
                write_owners.add(owner)
                view.add_node(node, graph_id=state)
                _edge(
                    view,
                    binding_node,
                    node,
                    hop_key("state-write", owner, binding_node[2], channel),
                    "write",
                    observed=observed,
                    snapshot=view.nodes[binding_node]["snapshot"],
                    node=mask(state),
                    owner=owner,
                    port=best.name,
                    port_kind=None,
                    status=best.observable,
                    capacity=best.capacity,
                    source=best.source,
                    authority=best.authority,
                    detail="",
                    reason=best.reason,
                )
        reader_owners = sorted({b[1] for reader in readers for b in by_node.get(reader, ())})
        for owner in reader_owners:
            if not write_owners:
                continue
            ctx: Node = ("ctx", owner)
            routed = all(ctx in routes.get(("ctx", w), {("ctx", w)}) for w in write_owners)
            _edge(
                view,
                node,
                ctx,
                hop_key("state-read", channel, owner),
                "read",
                observed=observed,
                node=mask(state),
                owner=owner,
                port=None,
                port_kind=None,
                status="yes" if routed else "unknown",
                capacity="text",
                source="framework",
                authority="host",
                detail=channel,
                strength="evidenced" if routed else "possible",
                reason=None if routed else "inferred_sharing",
            )
        view.graph.setdefault("state_routes", {})[node] = {
            ("ctx", w): routes.get(("ctx", w), {("ctx", w)}) for w in write_owners
        }


def _add_gaps(view: nx.MultiDiGraph, graph: AttackKnowledgeGraph, owners: set[str]) -> None:
    """Spec 180's unknown-tool participant: one gap per incomplete inventory, at possible."""
    for inv in graph.tool_inventories:
        if (
            inv.completeness == "complete" and inv.reason_code != "refresh_changed"
        ) or inv.reason_code == "trace":
            continue
        owner = owner_of_inventory(graph, inv.agent, owners - {""})
        if owner not in owners:
            continue
        code = inv.reason_code or "unresolved"
        gap: Node = ("gap", owner, code)
        ctx: Node = ("ctx", owner)
        view.add_node(gap, graph_id=None)
        attrs: dict[str, Any] = dict(
            observed={},
            node=mask(f"unknown:{inv.agent}:{code}"),
            owner=owner,
            port=REMAINDER,
            port_kind="other",
            status="unknown",
            capacity="text",
            source="unknown",
            authority="host",
            detail=code,
            reason="incomplete_inventory",
        )
        _edge(view, gap, ctx, hop_key("gap-out", owner, code), "out", **attrs)
        _edge(view, ctx, gap, hop_key("gap-in", owner, code), "fill", **attrs)


# ── Search ──────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class _Step:
    tail: Node
    head: Node
    key: str
    data: dict[str, Any]


def _edges(
    view: nx.MultiDiGraph, node: Node, rels: frozenset[str], *, out: bool = True
) -> list[_Step]:
    found = (
        view.out_edges(node, keys=True, data=True)
        if out
        else view.in_edges(node, keys=True, data=True)
    )
    return sorted(
        (_Step(u, v, k, d) for u, v, k, d in found if d["rel"] in rels), key=lambda s: s.key
    )


def _reach(view: nx.MultiDiGraph, start: Node) -> dict[Node, tuple[Tier, list[_Step]]]:
    """Contexts reachable from *start* over hand-offs: evidenced first, then shortest."""
    best: dict[Node, tuple[Tier, list[_Step]]] = {start: ("evidenced", [])}
    for tier in ("evidenced", "possible"):
        steps: dict[Node, list[_Step]] = {start: []}
        queue = deque([start])
        while queue:
            ctx = queue.popleft()
            for step in _edges(view, ctx, MIDDLE):
                # Passing input to a terminal step does not return that input to the caller.
                if ctx != start and step.data.get("terminal_result"):
                    continue
                if step.head in steps or (
                    tier == "evidenced" and step.data["strength"] != "evidenced"
                ):
                    continue
                steps[step.head] = [*steps[ctx], step]
                queue.append(step.head)
                best.setdefault(step.head, (tier, steps[step.head]))
    return best


def _starts(view: nx.MultiDiGraph, source: Node) -> list[list[_Step]]:
    starts = [[s] for s in _edges(view, source, frozenset({"out"}))]
    for write in _edges(view, source, frozenset({"write"})):
        starts.extend([write, read] for read in _edges(view, write.head, frozenset({"read"})))
    return starts


def _uses(view: nx.MultiDiGraph, sink: Node) -> list[_Step]:
    fills = _edges(view, sink, frozenset({"fill"}), out=False)
    return fills or _edges(view, sink, frozenset({"invoke"}), out=False)


def _state_strength(view: nx.MultiDiGraph, steps: list[_Step]) -> Tier:
    """A state read is evidenced only on a directed route from the writer's owner."""
    if len(steps) < 2 or steps[0].data["rel"] != "write":
        return "evidenced"
    writer, reader = ("ctx", steps[0].tail[1]), steps[1].head
    routes = view.graph.get("state_routes", {}).get(steps[0].head, {})
    return "evidenced" if reader in routes.get(writer, {writer}) else "possible"


def _rank(tier: Tier, steps: list[_Step]) -> tuple[bool, int, list[str]]:
    return tier == "possible", len(steps), [s.key for s in steps]


class FlowSearch:
    """Best witness per binding pair, with starts, uses and context reach cached."""

    def __init__(self, view: nx.MultiDiGraph) -> None:
        self.view = view
        self._reach: dict[Node, dict[Node, tuple[Tier, list[_Step]]]] = {}
        self._starts: dict[Node, list[tuple[Node, Tier, list[_Step]]]] = {}
        self._use: dict[Node, _Step | None] = {}

    def _starts_of(self, source: Node) -> list[tuple[Node, Tier, list[_Step]]]:
        if source not in self._starts:
            self._starts[source] = [
                (
                    start[-1].head,
                    _weaker(
                        *(s.data["strength"] for s in start if s.data["rel"] != "read"),
                        _state_strength(self.view, start),
                    ),
                    start,
                )
                for start in _starts(self.view, source)
            ]
        return self._starts[source]

    def _use_of(self, sink: Node) -> _Step | None:
        # every use is one step, so the best is the strongest, then the smallest key
        if sink not in self._use:
            uses = _uses(self.view, sink)
            self._use[sink] = min(
                uses, key=lambda u: (u.data["strength"] == "possible", u.key), default=None
            )
        return self._use[sink]

    def path(self, source: Node, sink: Node) -> tuple[Tier, list[_Step]] | None:
        if source == sink or source not in self.view or sink not in self.view:
            return None
        use = self._use_of(sink)
        if use is None:
            return None
        target: Node = ("ctx", sink[1])
        best: tuple[Tier, list[_Step]] | None = None
        for ctx, first, start in self._starts_of(source):
            reach = self._reach.get(ctx)
            if reach is None:
                reach = self._reach[ctx] = _reach(self.view, ctx)
            if target not in reach:
                continue
            middle_tier, middle = reach[target]
            steps = [*start, *middle, use]
            tier = _weaker(first, middle_tier, use.data["strength"])
            if best is None or _rank(tier, steps) < _rank(*best):
                best = (tier, steps)
        return best


def binding_of(view: nx.MultiDiGraph, node: Node) -> ToolBinding:
    binding: ToolBinding = view.nodes[node]["binding"]
    return binding


def binding_nodes_of(view: nx.MultiDiGraph) -> list[Node]:
    return sorted(n for n in view if n[0] == "tool")


def flow_pairs(view: nx.MultiDiGraph, owner: str | None = None) -> Iterator[FlowPair]:
    """Every ordered binding pair joined by a flow path, with the strength of the best path."""
    search = FlowSearch(view)
    nodes = binding_nodes_of(view)
    for source in nodes:
        if owner is not None and source[1] != owner:
            continue
        for sink in nodes:
            found = search.path(source, sink)
            if found is not None:
                yield FlowPair(source=source, sink=sink, strength=found[0])


def flow_path(view: nx.MultiDiGraph, source: Node, sink: Node) -> list[FlowHop] | None:
    found = FlowSearch(view).path(source, sink)
    return None if found is None else [to_hop(s) for s in found[1]]


def to_hop(step: _Step) -> FlowHop:
    d = step.data
    return FlowHop(
        key=step.key,
        kind=_HOP_KIND[d["rel"]],  # type: ignore[arg-type]
        node=d["node"],
        owner=d["owner"],
        port=d["port"],
        port_kind=d["port_kind"],
        status=d["status"],
        capacity=d["capacity"],
        basis=d["basis"],
        source=d["source"],
        authority=d["authority"],
        strength=d["strength"],
        reason=d["reason"],
    )


def flow_edges(view: nx.MultiDiGraph) -> Iterator[FlowEdge]:
    for u, v, k, d in sorted(view.edges(keys=True, data=True), key=lambda e: e[2]):
        yield FlowEdge(
            key=k, rel=d["rel"], tail=u, head=v, strength=d["strength"], reason=d["reason"]
        )


def hop_keys(view: nx.MultiDiGraph) -> set[str]:
    return {k for _, _, k in view.edges(keys=True)}


def mark_observed(
    graph: AttackKnowledgeGraph,
    hop_key: str,
    *,
    provenance: str,
    linked_by: Literal["model", "harness"],
    outcome: Literal["transferred", "blocked"] = "transferred",
    occurrence: int | None = None,
) -> None:
    """Record that a linked marker crossed (or was blocked on) one hop of the current view."""
    if not provenance:
        raise FlowObservationError("missing_provenance")
    view = graph.flow_view()
    snapshot = next(
        (
            tuple(d.get("snapshot", ()))
            for _, _, k, d in view.edges(keys=True, data=True)
            if k == hop_key
        ),
        None,
    )
    if snapshot is None:
        raise FlowObservationError("unknown_hop")
    graph.record_flow_observation(
        FlowObservation(
            hop_key=hop_key,
            snapshot=snapshot,
            outcome=outcome,
            linked_by=linked_by,
            provenance=provenance,
            occurrence=occurrence,
        )
    )


def export_flow(graph: AttackKnowledgeGraph) -> dict[str, Any] | None:
    """The public ``flow`` block: ports not at their default and the hand-off edges, masked."""
    if not graph.context_sets and not any(
        d.get("node_type") == NodeType.AGENT for _, d in graph.graph.nodes(data=True)
    ):
        return None
    view = graph.flow_view()
    ports: dict[str, Any] = {}
    for node in binding_nodes_of(view):
        found = view.nodes[node]["ports"]
        rows = [
            {"name": p.name, "kind": "in", "status": p.controllable, "source": p.source}
            for p in found.inputs
            if p.source != "loop_default"
        ] + [
            {"name": p.name, "kind": "out", "status": p.observable, "source": p.source}
            for p in found.outputs
            if p.source != "loop_default"
        ]
        if rows:
            ports[hop_key(node[1], mask(view.nodes[node]["graph_id"] or node[2]))] = rows
    handoffs = [
        {
            "key": k,
            "rel": d["rel"],
            "strength": d["strength"],
            "reason": d["reason"],
            "basis": d["basis"],
        }
        for _, _, k, d in sorted(view.edges(keys=True, data=True), key=lambda e: e[2])
        if d["rel"] in MIDDLE
    ]
    if not ports and not handoffs:
        return None
    return {"version": 1, "ports": ports, "handoffs": handoffs}


def observed_summary(steps: list[_Step]) -> dict[str, Any]:
    """``evidence.observed``: observed hops, counted by the strongest linker of each."""
    keys = [s.key for s in steps if s.data["basis"] == "observed"]
    by = {"model": 0, "harness": 0}
    for step in steps:
        if step.data["basis"] == "observed":
            by[step.data["linked_by"]] += 1
    return {"hops": keys, "count": len(keys), "of": len(steps), "by": by}
