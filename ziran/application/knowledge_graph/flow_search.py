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

from ziran.application.hybrid.mask import mask
from ziran.application.knowledge_graph.flow_graph import (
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
    from ziran.domain.entities.chain_fact import DemotionReason, FactSource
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


@dataclass(slots=True)
class Endpoint:
    """One judged (source, sink, policy) with its best witness."""

    policy: PolicyName
    source: Node
    sink: Node
    seed: LabelSeed
    label: FlowLabel
    tier: Tier
    reason: DemotionReason | None
    start: list[_Step]  # start, middle and use step: joined on demand
    middle: list[_Step]
    use_step: _Step
    judgment: Judgment
    use: Use | None

    @property
    def steps(self) -> tuple[_Step, ...]:
        return (*self.start, *self.middle, self.use_step)

    @property
    def rank(self) -> tuple[bool, int, list[str]]:
        steps = self.steps
        return self.tier == "possible", len(steps), [s.key for s in steps]


_NONE = Labelled()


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


class PolicySearch:
    """The search, evaluated on demand per (policy, source, sink) and memoised.

    The analyzer asks only for the pairs it can report (pattern pairs; every pair in typed
    mode), so a large flat target costs one cheap judgment per asked pair. Contexts reached
    from a start, the starts of a source and the verdict per (label, sink) are cached.
    """

    def __init__(
        self,
        view: nx.MultiDiGraph,
        labels: Mapping[Node, Labelled],
        *,
        ledger: Ledger | None = None,
        provenance: Callable[[Node, str], tuple[str | None, int | None]] | None = None,
        tags: Mapping[str, DataTag] | None = None,
    ) -> None:
        self.view = view
        self.labels = labels
        self.ledger = ledger
        self.provenance = provenance
        self.tags = tags or {}
        self.result = SearchResult()
        self.nodes = binding_nodes_of(view)
        self.by_ctx: dict[Node, list[Node]] = {}
        for node in self.nodes:
            self.by_ctx.setdefault(("ctx", node[1]), []).append(node)
        self._reach: dict[Node, dict[Node, tuple[Tier, list[_Step]]]] = {}
        self._origins: dict[Node, list[tuple[LabelSeed, FlowLabel, str, Tier, list[_Step]]]] = {}
        self._fills: dict[Node, dict[str, _Step]] = {}
        self._invokes: dict[Node, _Step | None] = {}
        self._ports: dict[Node, tuple[InPort, ...]] = {}
        self._judged: dict[tuple[Any, ...], Judgment] = {}
        self._done: set[tuple[PolicyName, Node, Node]] = set()
        self._states = 0  # reached (origin, context) states
        self._transitions = 0
        self.stopped = False
        self._exposures()

    def reach(self, ctx: Node) -> dict[Node, tuple[Tier, list[_Step]]]:
        if ctx not in self._reach:
            self._reach[ctx] = _reach(self.view, ctx)
            self._transitions += len(self._reach[ctx])
        return self._reach[ctx]

    def origins(self, source: Node) -> list[tuple[LabelSeed, FlowLabel, str, Tier, list[_Step]]]:
        """Each (seed, start) of a source: the seed, its label at the start, capacity, tier."""
        if source not in self._origins:
            info = self.labels.get(source)
            rows = []
            for start in _starts(self.view, source) if info and info.seeds else ():
                first = _weaker(
                    *(s.data["strength"] for s in start if s.data["rel"] != "read"),
                    _state_strength(self.view, start),
                )
                tag = _tagged(self.view, start, self.tags)
                for seed in info.seeds if info else ():
                    label = seed.label
                    if tag is not None:
                        tagged = FlowLabel(
                            integrity="trusted", readers=principals(*TAG_READERS[tag])
                        )
                        label = join(label, tagged)
                    rows.append((seed, label, _capacity(start), first, start))
                    self._states += len(self.reach(start[-1].head))
            self._origins[source] = rows
        return self._origins[source]

    def _exposures(self) -> None:
        """Untrusted text out-ports and the contexts they reach (the trigger)."""
        for source in self.nodes:
            info = self.labels.get(source)
            untrusted = [s for s in info.seeds if s.label.integrity == "untrusted"] if info else []
            if not untrusted:
                continue
            strength = untrusted[0].label.integrity_strength
            binding = binding_of(self.view, source)
            tool = mask(binding.node_id or binding.name)  # a state write's own node is the state
            for start in _starts(self.view, source):
                if _capacity(start) != "text":
                    continue
                first = _weaker(
                    *(s.data["strength"] for s in start if s.data["rel"] != "read"),
                    _state_strength(self.view, start),
                )
                for ctx, (tier, _) in self.reach(start[-1].head).items():
                    self.result.exposures.setdefault(ctx, []).append(
                        Exposure(
                            source=start[0].key,
                            node=tool,
                            owner=source[1],
                            strength=_weaker(strength, first, tier),
                        )
                    )

    def _fill(self, sink: Node, port: str | None) -> _Step | None:
        if sink not in self._fills:
            self._fills[sink] = {
                s.data["port"]: s for s in _edges(self.view, sink, frozenset({"fill"}), out=False)
            }
            found = _edges(self.view, sink, frozenset({"invoke"}), out=False)
            self._invokes[sink] = found[0] if found else None
        return self._fills[sink].get(port) if port is not None else self._invokes[sink]

    def _open(self, sink: Node) -> tuple[InPort, ...]:
        if sink not in self._ports:
            binding = binding_of(self.view, sink)
            self._ports[sink] = _open_ports(binding, self.view.nodes[sink]["ports"].inputs)
        return self._ports[sink]

    def endpoint(self, policy: PolicyName, source: Node, sink: Node) -> Endpoint | None:
        """The best witness of *policy* from *source* to *sink*, or None (safe, or no path)."""
        key = (policy, source, sink)
        if key in self._done or self.stopped:
            return self.result.endpoints.get(key)
        self._done.add(key)
        if source == sink:
            return None  # a call's response cannot affect its own request
        target = ("ctx", sink[1])
        sink_info = self.labels.get(sink, _NONE)
        for seed, label, capacity, first, start in self.origins(source):
            found = self.reach(start[-1].head).get(target)
            if found is None:
                continue
            if self._states > MAX_STATES or self._transitions > MAX_TRANSITIONS:
                self.result.reasons.append(
                    "state_cap" if self._states > MAX_STATES else "transition_cap"
                )
                self.result.unknown_remainder = True
                self.stopped = True
                break
            middle_tier, middle = found
            self._judge(
                key,
                sink,
                sink_info,
                seed,
                label,
                capacity,
                first,
                middle_tier,
                start,
                middle,
            )
        return self.result.endpoints.get(key)

    def run_all(self) -> SearchResult:
        """Judge every pair a seed reaches, both policies (typed mode, the benchmark)."""
        for source in self.nodes:
            ctxs = sorted(
                {c for *_, start in self.origins(source) for c in self.reach(start[-1].head)}
            )
            for ctx in ctxs:
                for sink in self.by_ctx.get(ctx, ()):
                    for policy in POLICIES:
                        self.endpoint(policy, source, sink)
        return self.result

    def _judge(
        self,
        key: tuple[PolicyName, Node, Node],
        sink: Node,
        sink_info: Labelled,
        seed: LabelSeed,
        label: FlowLabel,
        capacity: str,
        first: Tier,
        middle_tier: Tier,
        start: list[_Step],
        middle: list[_Step],
    ) -> None:
        policy, source, _ = key
        memo: tuple[Any, ...]
        if policy == "disclosure":
            if sink_info.use is None or label.readers.scope == "anyone":
                return
            memo = (policy, label.readers.scope, label.readers.principals, capacity, sink)
            if memo not in self._judged:
                self._judged[memo] = disclosure(label, self._open(sink), sink_info.use, capacity)
            weak = "possible" in (label.readers_strength, sink_info.use.destination.strength)
        else:
            if (
                not sink_info.roles & SINK_ROLES
                or label.integrity != "untrusted"
                or capacity != "text"
            ):
                return
            memo = (policy, label.integrity, sink)
            if memo not in self._judged:
                self._judged[memo] = integrity(label, self._open(sink), sink_info.roles)
            weak = label.integrity_strength == "possible"
        judged = self._judged[memo]
        if judged.verdict == "not_applicable":
            return
        use = self._fill(sink, judged.port)
        if judged.verdict == "safe":
            self.result.safe.add(key)
            if judged.fact and self.ledger is not None:
                binding = binding_of(self.view, sink)
                file, line = self.provenance(sink, judged.fact) if self.provenance else (None, None)
                fact_source: FactSource = (
                    sink_info.use.destination.source
                    if sink_info.use and judged.fact != "fixed_command"
                    else "scope"
                )
                assumption = self.ledger.add(
                    judged.fact,
                    binding,
                    judged.port,
                    fact_source,
                    (start[0].key, use.key if use else sink[2]),
                    file=file,
                    line=line,
                )
                self.result.assumed.setdefault(key, set()).add(assumption)
            return
        if use is None:
            return  # the use's own edge is gone (a proven deny)
        weak = (
            weak
            or judged.verdict == "possible"
            or "possible" in (first, middle_tier, use.data["strength"])
        )
        tier: Tier = "possible" if weak else "evidenced"
        reason = (judged.reason or seed.reason) if weak else None
        found = Endpoint(
            policy,
            source,
            sink,
            seed,
            label,
            tier,
            reason,
            start,
            middle,
            use,
            judged,
            sink_info.use,
        )
        old = self.result.endpoints.get(key)
        if old is None or found.rank < old.rank:
            self.result.endpoints[key] = found


def search(
    view: nx.MultiDiGraph,
    labels: Mapping[Node, Labelled],
    *,
    ledger: Ledger | None = None,
    provenance: Callable[[Node, str], tuple[str | None, int | None]] | None = None,
    tags: Mapping[str, DataTag] | None = None,
) -> SearchResult:
    """Every (policy, source, sink) a seed reaches, with its verdict and best witness."""
    return PolicySearch(view, labels, ledger=ledger, provenance=provenance, tags=tags).run_all()
