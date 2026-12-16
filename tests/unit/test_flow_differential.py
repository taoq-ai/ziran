"""The policy search against an independent enumeration, and metamorphic checks (spec 182,
T006 and T007, SC-002)."""

from __future__ import annotations

import itertools
import random

import networkx as nx
import pytest

from tests.unit.chain_search_oracle import VOCABULARY
from tests.unit.test_flow_equivalence import _agents, _build
from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer
from ziran.application.knowledge_graph.flow_policies import disclosure, integrity
from ziran.application.knowledge_graph.flow_search import SINK_ROLES, PolicySearch
from ziran.domain.entities.capability import BlastRadiusConfig, DataTag
from ziran.domain.entities.guard import Guard

pytestmark = pytest.mark.unit


def _labelled(graph):  # type: ignore[no-untyped-def]
    analyzer = ToolChainAnalyzer(graph, typed=True)
    analyzer.analyze_tiers(include_cycles=False)
    return analyzer._view, analyzer._labels


def _weak(*tiers: str) -> str:
    return "possible" if "possible" in tiers else "evidenced"


def brute(view, labels):  # type: ignore[no-untyped-def]
    """Every simple route over hand-offs, judged with the same verdicts; best tier per key."""
    middle = nx.MultiDiGraph()
    for u, v, k, d in view.edges(keys=True, data=True):
        if d["rel"] in ("handoff", "return"):
            middle.add_edge(u, v, key=k, strength=d["strength"])
    tools = sorted(n for n in view if n[0] == "tool")
    best: dict[tuple[str, tuple, tuple], str] = {}
    for source in tools:
        info = labels.get(source)
        if not info or not info.seeds:
            continue
        for _, ctx, d in view.out_edges(source, data=True):
            if d["rel"] != "out":
                continue
            routes = [("evidenced", ctx)]
            if ctx in middle:
                for target in middle:
                    if target == ctx:
                        continue
                    for path in nx.all_simple_edge_paths(middle, ctx, target):
                        tier = _weak(*(middle.edges[e]["strength"] for e in path))
                        routes.append((tier, target))
            for route_tier, end in routes:
                for sink in (t for t in tools if t[1] == end[1] and t != source):
                    sink_info = labels.get(sink)
                    if sink_info is None:
                        continue
                    ports = view.nodes[sink]["ports"].inputs
                    fills = {
                        e[2]["port"]: e[2]["strength"]
                        for e in view.in_edges(sink, data=True)
                        if e[2]["rel"] == "fill"
                    }
                    invoke = [
                        e[2]["strength"]
                        for e in view.in_edges(sink, data=True)
                        if e[2]["rel"] == "invoke"
                    ]
                    for seed in info.seeds:
                        label = seed.label
                        for policy in ("disclosure", "integrity"):
                            if policy == "disclosure":
                                if sink_info.use is None or label.readers.scope == "anyone":
                                    continue
                                judged = disclosure(label, ports, sink_info.use, d["capacity"])
                                extra = [label.readers_strength, sink_info.use.destination.strength]
                            else:
                                if (
                                    not sink_info.roles & SINK_ROLES
                                    or label.integrity != "untrusted"
                                    or d["capacity"] != "text"
                                ):
                                    continue
                                judged = integrity(label, ports, sink_info.roles)
                                extra = [label.integrity_strength]
                            if judged.verdict not in ("violates", "possible"):
                                continue
                            use = (
                                fills.get(judged.port)
                                if judged.port
                                else (invoke[0] if invoke else None)
                            )
                            if use is None:
                                continue
                            tier = _weak(
                                d["strength"],
                                route_tier,
                                use,
                                *extra,
                                "possible" if judged.verdict == "possible" else "evidenced",
                            )
                            key = (policy, source, sink)
                            if best.get(key) != "evidenced":
                                best[key] = tier
    return best


def _replays(view, endpoint) -> bool:  # type: ignore[no-untyped-def]
    steps = endpoint.steps
    if steps[0].tail != endpoint.source or steps[-1].head != endpoint.sink:
        return False
    if any(a.head != b.tail for a, b in itertools.pairwise(steps)):
        return False
    return all(view.has_edge(s.tail, s.head, key=s.key) for s in steps)


def test_search_equals_an_exhaustive_enumeration_on_tiny_graphs() -> None:
    rng = random.Random(182)
    checked = 0
    for _ in range(60):
        owned, edges = _agents(rng, n=rng.randint(2, 4))
        view, labels = _labelled(_build(owned, edges))
        found = PolicySearch(view, labels).run_all()
        got = {k: e.tier for k, e in found.endpoints.items()}
        assert got == brute(view, labels)
        for endpoint in found.endpoints.values():
            assert _replays(view, endpoint)
            checked += 1
    assert checked > 100


def _policy_keys(graph) -> set[tuple]:  # type: ignore[no-untyped-def,type-arg]
    view, labels = _labelled(graph)
    return {(p, s, k) for (p, s, k) in PolicySearch(view, labels).run_all().endpoints}


def test_a_proven_deny_never_adds_a_finding() -> None:
    rng = random.Random(1821)
    for _ in range(40):
        owned, edges = _agents(rng)
        before = _policy_keys(_build(owned, edges))
        victim = rng.choice([t for ts in owned.values() for t in ts])
        after = _policy_keys(
            _build(owned, edges, [Guard(kind="deny", tool=victim, source="operator")])
        )
        assert after <= before


def test_narrowing_a_sources_readers_never_removes_a_disclosure_finding() -> None:
    rng = random.Random(1822)
    for _ in range(40):
        owned, edges = _agents(rng)
        tool = rng.choice([t for ts in owned.values() for t in ts])
        found = {}
        for data_class in ("source_code", "pii", "secret"):  # each narrower than the last
            graph = _build(owned, edges)
            graph.blast_radius_config = BlastRadiusConfig(
                tags={tool: DataTag(data_class=data_class)}
            )
            found[data_class] = {k for k in _policy_keys(graph) if k[0] == "disclosure"}
        assert found["source_code"] <= found["pii"] <= found["secret"]


def test_adding_a_tool_never_removes_a_finding_between_other_endpoints() -> None:
    rng = random.Random(1823)
    for _ in range(40):
        owned, edges = _agents(rng)
        before = _policy_keys(_build(owned, edges))
        target = rng.choice(list(owned))
        extra = rng.choice(VOCABULARY)
        if extra in owned[target]:
            continue
        more = {a: [*t, extra] if a == target else t for a, t in owned.items()}
        after = _policy_keys(_build(more, edges))
        assert before <= after


def test_tightening_tenant_readers_adds_the_crm_disclosure() -> None:
    """Not monotone, by design: {user, tenant} to {user} adds the CRM flow (a counter-example)."""
    from tests.unit.test_flow_search import flat

    records = {"read_customer": None, "crm_update": None}
    pii = BlastRadiusConfig(
        external={"crm_update": False}, tags={"read_customer": DataTag(data_class="pii")}
    )
    secret = BlastRadiusConfig(
        external={"crm_update": False}, tags={"read_customer": DataTag(data_class="secret")}
    )
    _, loose = flat(records, typed=True, blast_radius_config=pii)
    _, tight = flat(records, typed=True, blast_radius_config=secret)
    assert not [
        c for c in loose.evidenced + loose.possible if c.evidence.get("policy") == "disclosure"
    ]
    assert [c for c in tight.evidenced + tight.possible if c.evidence.get("policy") == "disclosure"]


def test_binding_a_destination_port_turns_a_free_destination_into_an_unknown_audience() -> None:
    """Not monotone either: a fixed_argument guard on the url port moves the destination from
    free (anyone, evidenced) to fixed (unknown audience, possible) (a counter-example)."""
    from tests.unit.test_flow_search import ToolRecord, flat
    from ziran.domain.entities.chain_flow import ANYONE, UNKNOWN_AUDIENCE

    sink = ToolRecord(
        source="adapter",
        authority="host",
        input_schema={
            "type": "object",
            "properties": {"url": {"type": "string"}, "body": {"type": "string"}},
        },
    )
    pii = BlastRadiusConfig(tags={"read_customer": DataTag(data_class="pii")})

    def disclosures(*guards: Guard) -> list[tuple[str, str, object]]:
        _, r = flat(
            {"read_customer": None, "send_webhook": sink},
            guards=guards,
            typed=True,
            blast_radius_config=pii,
        )
        return [
            (tier, c.evidence["destination"]["kind"], c.evidence["destination"]["audience"])
            for tier, found in (("evidenced", r.evidenced), ("possible", r.possible))
            for c in found
            if c.evidence.get("policy") == "disclosure"
        ]

    def as_json(audience) -> dict[str, object]:  # type: ignore[no-untyped-def]
        return {"scope": audience.scope, "principals": sorted(audience.principals)}

    bound = Guard(kind="fixed_argument", tool="send_webhook", port="url", source="operator")
    assert disclosures() == [("evidenced", "free", as_json(ANYONE))]
    assert disclosures(bound) == [("possible", "fixed", as_json(UNKNOWN_AUDIENCE))]


def test_evidenced_only_findings_are_a_subset_of_all_findings() -> None:
    """Dropping every possible-strength edge leaves only findings the full search has, and
    each of them at evidenced tier there or here (the evidenced pass is the full one, less
    its doubts)."""
    rng = random.Random(1824)
    checked = 0
    for _ in range(40):
        owned, edges = _agents(rng)
        view, labels = _labelled(_build(owned, edges))
        full = PolicySearch(view, labels).run_all().endpoints
        sure = view.copy()
        sure.remove_edges_from(
            [
                (u, v, k)
                for u, v, k, d in view.edges(keys=True, data=True)
                if d.get("strength") == "possible"
            ]
        )
        evidenced = PolicySearch(sure, labels).run_all().endpoints
        assert set(evidenced) <= set(full)
        assert {k for k, e in full.items() if e.tier == "evidenced"} <= set(evidenced)
        checked += len(evidenced)
    assert checked


def test_shrinking_a_destination_audience_never_adds_a_disclosure_finding() -> None:
    """With the readers and the feasible uses fixed: anyone, then {user, tenant, repo}, then
    {user}, then nobody."""
    from dataclasses import replace

    from ziran.domain.entities.chain_flow import ANYONE, principals

    audiences = [ANYONE, principals("user", "tenant", "repo"), principals("user"), principals()]
    rng = random.Random(1825)
    shrunk = 0
    for _ in range(40):
        owned, edges = _agents(rng)
        view, labels = _labelled(_build(owned, edges))
        sinks = sorted(n for n, info in labels.items() if info.use is not None)
        if not sinks:
            continue
        sink = rng.choice(sinks)
        found = []
        for audience in audiences:
            use = labels[sink].use
            dest = use.destination.model_copy(update={"audience": audience})
            moved = {**labels, sink: replace(labels[sink], use=replace(use, destination=dest))}
            keys = PolicySearch(view, moved).run_all().endpoints
            found.append({k for k in keys if k[0] == "disclosure" and k[2] == sink})
        assert all(b <= a for a, b in itertools.pairwise(found))
        shrunk += len(found[0]) - len(found[-1])
    assert shrunk  # the relation was exercised, not vacuous
