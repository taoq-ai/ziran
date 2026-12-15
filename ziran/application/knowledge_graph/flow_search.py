"""Policy reachability over the flow view (spec 182, FR-010 to FR-012).

For each policy the search starts at every out-port seed the policy admits, reaches contexts
over hand-off and return edges, and judges every binding a reached context can use. A context's
best route is found in two passes, evidenced edges first and then all edges, breadth-first over
sorted edges, so the witness is the shortest within the strongest tier and ties are ordered by
hop keys. The label is carried unchanged across transport (joined with a tagged state channel's
readers), so a reached context needs no second visit under the same origin: the dominance rule
of ``data-model.md`` reduces to one state per (origin, context).

Denies are applied before the search (the view drops a denied binding or hand-off, and a proven
port deny drops that port here); fixed arguments and allow-lists act at the use; attenuating
guards are only listed. An exception inside the search is not caught: a half-finished search
that returned fewer findings would read as a clean scan.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from ziran.application.knowledge_graph.flow_graph import (
    MIDDLE,
    Node,
    _edges,
    _reach,
    _starts,
    _state_strength,
    _Step,
    _weaker,
    binding_nodes_of,
    binding_of,
)
from ziran.application.knowledge_graph.flow_policies import (
    TAG_READERS,
    Judgment,
    Ledger,
    PolicyName,
    Use,
    disclosure,
    integrity,
)
from ziran.application.knowledge_graph.guards import hop_guard_reading
from ziran.domain.entities.chain_flow import Exposure, FlowLabel, LabelSeed, join, principals

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

    import networkx as nx

    from ziran.domain.entities.capability import DataTag, Tier
    from ziran.domain.entities.chain_fact import DemotionReason
    from ziran.domain.entities.chain_flow import InPort

MAX_STATES = 250_000  # reached (origin, context) states per analysis
MAX_TRANSITIONS = 2_000_000  # edges examined per analysis
POLICIES: tuple[PolicyName, ...] = ("disclosure", "integrity")
SINK_ROLES = frozenset({"exec", "high_impact"})


@dataclass(frozen=True)
class Labelled:
    """What the search needs to know about one binding."""

    seeds: tuple[LabelSeed, ...] = ()
    roles: frozenset[str] = frozenset()
    use: Use | None = None


@dataclass(frozen=True)
class Endpoint:
    """One judged (source, sink, policy) with its best witness."""

    policy: PolicyName
    source: Node
    sink: Node
    seed: LabelSeed
    label: FlowLabel
    tier: Tier
    reason: DemotionReason | None
    steps: tuple[_Step, ...]
    judgment: Judgment
    use: Use | None

    @property
    def rank(self) -> tuple[bool, int, list[str]]:
        return self.tier == "possible", len(self.steps), [s.key for s in self.steps]


@dataclass
class SearchResult:
    endpoints: dict[tuple[PolicyName, Node, Node], Endpoint] = field(default_factory=dict)
    safe: set[tuple[PolicyName, Node, Node]] = field(default_factory=set)
    assumed: dict[tuple[PolicyName, Node, Node], set[str]] = field(default_factory=dict)
    exposures: dict[Node, list[Exposure]] = field(default_factory=dict)
    reasons: list[str] = field(default_factory=list)
    unknown_remainder: bool = False


def _capacity(steps: list[_Step]) -> str:
    return "bounded" if any(s.data.get("capacity") == "bounded" for s in steps) else "text"


def _tagged(view: nx.MultiDiGraph, steps: list[_Step], tags: Mapping[str, DataTag]) -> str | None:
    for step in steps:
        if step.data["rel"] == "write":
            graph_id = view.nodes[step.head].get("graph_id")
            tag = tags.get(graph_id) if graph_id is not None else None
            if tag is not None:
                return tag.data_class
    return None


def _open_ports(binding: Any, ports: tuple[InPort, ...]) -> tuple[InPort, ...]:
    """Ports a proven port deny leaves; a deny on one port never touches another."""
    target = binding.node_id or binding.name
    return tuple(
        p
        for p in ports
        if not any(
            g.kind == "deny"
            and g.port
            and (r := hop_guard_reading(g, target, p.name)) is not None
            and r.effect == "removes"
            for g in binding.guards
        )
    )


def search(
    view: nx.MultiDiGraph,
    labels: Mapping[Node, Labelled],
    *,
    ledger: Ledger | None = None,
    provenance: Callable[[Node, str], tuple[str | None, int | None]] | None = None,
    tags: Mapping[str, DataTag] | None = None,
) -> SearchResult:
    """Every (policy, source, sink) a seed reaches, with its verdict and best witness."""
    result = SearchResult()
    tags = tags or {}
    nodes = binding_nodes_of(view)
    by_ctx: dict[Node, list[Node]] = {}
    for node in nodes:
        by_ctx.setdefault(("ctx", node[1]), []).append(node)
    reach_cache: dict[Node, dict[Node, tuple[Tier, list[_Step]]]] = {}
    fills: dict[Node, dict[str, _Step]] = {}
    invokes: dict[Node, _Step | None] = {}
    open_ports: dict[Node, tuple[InPort, ...]] = {}
    states = transitions = 0

    def reach(ctx: Node) -> dict[Node, tuple[Tier, list[_Step]]]:
        nonlocal transitions
        if ctx not in reach_cache:
            reach_cache[ctx] = _reach(view, ctx)
            transitions += sum(len(_edges(view, c, MIDDLE)) for c in reach_cache[ctx])
        return reach_cache[ctx]

    def fill_of(sink: Node, port: str | None) -> _Step | None:
        if sink not in fills:
            fills[sink] = {
                s.data["port"]: s for s in _edges(view, sink, frozenset({"fill"}), out=False)
            }
            found = _edges(view, sink, frozenset({"invoke"}), out=False)
            invokes[sink] = found[0] if found else None
        return fills[sink].get(port) if port is not None else invokes[sink]

    def ports_of(sink: Node) -> tuple[InPort, ...]:
        if sink not in open_ports:
            open_ports[sink] = _open_ports(binding_of(view, sink), view.nodes[sink]["ports"].inputs)
        return open_ports[sink]

    # trigger: untrusted text out-ports and the contexts they reach
    for source in nodes:
        info = labels.get(source)
        if info is None:
            continue
        untrusted = [s for s in info.seeds if s.label.integrity == "untrusted"]
        if not untrusted:
            continue
        strength = _weaker(*(s.label.integrity_strength for s in untrusted[:1]))
        for start in _starts(view, source):
            if _capacity(start) != "text":
                continue
            first = _weaker(
                *(s.data["strength"] for s in start if s.data["rel"] != "read"),
                _state_strength(view, start),
            )
            for ctx, (tier, _) in reach(start[-1].head).items():
                result.exposures.setdefault(ctx, []).append(
                    Exposure(
                        source=start[0].key,
                        node=start[0].data["node"],
                        owner=source[1],
                        strength=_weaker(strength, first, tier),
                    )
                )

    for source in nodes:
        info = labels.get(source)
        if info is None or not info.seeds:
            continue
        for start in _starts(view, source):
            first = _weaker(
                *(s.data["strength"] for s in start if s.data["rel"] != "read"),
                _state_strength(view, start),
            )
            capacity = _capacity(start)
            tag = _tagged(view, start, tags)
            for seed in info.seeds:
                label = seed.label
                if tag is not None:
                    label = join(
                        label, FlowLabel(integrity="trusted", readers=principals(*TAG_READERS[tag]))
                    )
                for ctx, (middle_tier, middle) in reach(start[-1].head).items():
                    states += 1
                    if states > MAX_STATES or transitions > MAX_TRANSITIONS:
                        result.reasons.append(
                            "state_cap" if states > MAX_STATES else "transition_cap"
                        )
                        result.unknown_remainder = True
                        return result
                    path_tier = _weaker(first, middle_tier)
                    for sink in by_ctx.get(ctx, ()):
                        if sink == source:
                            continue  # a call's response cannot affect its own request
                        _judge(
                            result,
                            view,
                            labels[sink] if sink in labels else Labelled(),
                            source,
                            sink,
                            seed,
                            label,
                            capacity,
                            path_tier,
                            [*start, *middle],
                            fill_of,
                            ports_of(sink),
                            ledger,
                            provenance,
                        )
    return result


def _judge(
    result: SearchResult,
    view: nx.MultiDiGraph,
    sink_info: Labelled,
    source: Node,
    sink: Node,
    seed: LabelSeed,
    label: FlowLabel,
    capacity: str,
    path_tier: Tier,
    steps: list[_Step],
    fill_of: Callable[[Node, str | None], _Step | None],
    ports: tuple[InPort, ...],
    ledger: Ledger | None,
    provenance: Callable[[Node, str], tuple[str | None, int | None]] | None,
) -> None:
    for policy in POLICIES:
        if policy == "disclosure":
            if sink_info.use is None or label.readers.scope == "anyone":
                continue
            judged = disclosure(label, ports, sink_info.use, capacity)
            strengths = [label.readers_strength, sink_info.use.destination.strength]
        else:
            if (
                not sink_info.roles & SINK_ROLES
                or label.integrity != "untrusted"
                or capacity != "text"
            ):
                continue
            judged = integrity(label, ports, sink_info.roles)
            strengths = [label.integrity_strength]
        key = (policy, source, sink)
        if judged.verdict == "not_applicable":
            continue
        use = fill_of(sink, judged.port)
        if judged.verdict == "safe":
            result.safe.add(key)
            if judged.fact and ledger is not None:
                binding = binding_of(view, sink)
                file, line = provenance(sink, judged.fact) if provenance else (None, None)
                assumption = ledger.add(
                    judged.fact,
                    binding,
                    judged.port,
                    sink_info.use.destination.source
                    if sink_info.use and judged.fact != "fixed_command"
                    else "scope",
                    (steps[0].key, use.key if use else sink[2]),
                    file=file,
                    line=line,
                )
                result.assumed.setdefault(key, set()).add(assumption)
            continue
        if use is None:
            continue  # the use's own edge is gone (a proven deny)
        tier = _weaker(
            path_tier,
            use.data["strength"],
            *strengths,
            "possible" if judged.verdict == "possible" else "evidenced",
        )
        reason = judged.reason or seed.reason if tier == "possible" else None
        found = Endpoint(
            policy, source, sink, seed, label, tier, reason, (*steps, use), judged, sink_info.use
        )
        old = result.endpoints.get(key)
        if old is None or found.rank < old.rank:
            result.endpoints[key] = found
