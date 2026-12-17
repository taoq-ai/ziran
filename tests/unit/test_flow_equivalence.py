"""The flow search against the co-resident search it replaces (spec 181, T012, SC-001, SC-005)."""

from __future__ import annotations

import itertools
import json
import random

import pytest

from tests.unit.chain_search_oracle import ORACLE, VOCABULARY, flat_graph, tool_sets
from ziran.application.agent_scanner.structure_import import import_structure
from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer
from ziran.application.knowledge_graph.flow_graph import flow_pairs
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.domain.entities.capability import AgentCapability, CapabilityType
from ziran.domain.entities.guard import Guard
from ziran.domain.entities.multi_agent import (
    AgentEdge,
    AgentNode,
    DelegationPattern,
    MultiAgentTopology,
)
from ziran.domain.entities.tool_inventory import ToolInventory, ToolRecord

pytestmark = pytest.mark.unit


def pairs(graph: AttackKnowledgeGraph) -> dict[tuple[str, str], str]:
    return {(p.source[2], p.sink[2]): p.strength for p in flow_pairs(graph.flow_view())}


def test_flow_pairs_equal_co_resident_pairs_on_1000_seeded_sets() -> None:
    for tools in tool_sets(1000, seed=1181):
        graph = flat_graph(tools)
        assert pairs(graph) == dict.fromkeys(itertools.permutations(tools, 2), "evidenced")


def _forced(tools: list[str], *, typed: bool) -> list:  # type: ignore[type-arg]
    analyzer = ToolChainAnalyzer(flat_graph(tools), typed=typed)
    analyzer._forced = True  # every seed private to {user} and untrusted, every use to anyone
    result = analyzer.analyze_tiers(include_cycles=False)
    return [*result.evidenced, *result.possible]


def test_forced_labels_reproduce_the_recorded_oracle() -> None:
    """SC-003 of spec 182: with violating seeds and open destinations the policy search gives
    the pairs of the old search. The only typed additions are pairs a table row of another
    policy (or of none) used to hide, a named delta class (FR-009)."""
    oracle = json.loads(ORACLE.read_text())
    for i, tools in enumerate(oracle["sets"]):
        untyped = sorted(
            [c.tools, c.vulnerability_type, c.chain_type, c.typed, c.tier]
            for c in _forced(tools, typed=False)
        )
        assert untyped == oracle["untyped"][i], tools
        rows = _forced(tools, typed=True)
        table = {tuple(c.tools) for c in rows if not c.typed and c.chain_type != "cycle"}
        got = {(tuple(c.tools), c.vulnerability_type): c.tier for c in rows if c.typed}
        want = {(tuple(t), v): tier for t, v, _, typed, tier in oracle["typed"][i] if typed}
        assert {k: got.get(k) for k in want} == want, tools
        assert {k[0] for k in got.keys() - want.keys()} <= table, tools


# ── Metamorphic checks on raw pairs ───────────────────────────────────


def _agents(rng: random.Random, n: int = 3) -> tuple[dict[str, list[str]], list[AgentEdge]]:
    owned = {f"a{i}": rng.sample(VOCABULARY, rng.randint(1, 5)) for i in range(n)}
    edges = [
        AgentEdge(
            source_id=a,
            target_id=b,
            delegation=rng.choice(list(DelegationPattern)),
            data_shared=rng.choice([[], ["history"]]),
        )
        for a, b in itertools.permutations(owned, 2)
        if rng.random() < 0.4
    ]
    return owned, edges


def _build(owned: dict[str, list[str]], edges: list[AgentEdge], guards=()) -> AttackKnowledgeGraph:
    graph = AttackKnowledgeGraph()
    for tools in owned.values():
        for t in tools:
            graph.add_capability(t, AgentCapability(id=t, name=t, type=CapabilityType.TOOL))
    import_structure(
        graph,
        MultiAgentTopology(
            agents=[AgentNode(id=a, name=a, capabilities=t) for a, t in owned.items()],
            edges=edges,
        ),
    )
    graph.add_guards(guards)
    return graph


def _raw(graph: AttackKnowledgeGraph) -> dict[tuple[tuple[str, ...], tuple[str, ...]], str]:
    return {(p.source, p.sink): p.strength for p in flow_pairs(graph.flow_view())}


def test_adding_a_tool_or_an_edge_never_removes_a_pair() -> None:
    rng = random.Random(181)
    for _ in range(100):
        owned, edges = _agents(rng)
        before = _raw(_build(owned, edges))
        more = {a: [*t] for a, t in owned.items()}
        extra = rng.choice(VOCABULARY)
        target = rng.choice(list(more))
        if extra not in more[target]:
            more[target].append(extra)
        added = AgentEdge(
            source_id=rng.choice(list(owned)),
            target_id=rng.choice(list(owned)),
            delegation=DelegationPattern.FULL_CONTEXT,
            data_shared=["history"],
        )
        after = _raw(_build(more, [*edges, added]))
        assert set(before) <= set(after)


def test_adding_a_proven_deny_never_adds_a_pair() -> None:
    rng = random.Random(182)
    for _ in range(100):
        owned, edges = _agents(rng)
        before = _raw(_build(owned, edges))
        victim = rng.choice([t for ts in owned.values() for t in ts])
        after = _raw(_build(owned, edges, [Guard(kind="deny", tool=victim, source="operator")]))
        assert set(after) <= set(before)
        assert all(victim not in (s[2], k[2]) for s, k in after)


def test_lowering_a_strength_never_deletes_a_pair() -> None:
    rng = random.Random(183)
    for _ in range(100):
        owned, edges = _agents(rng)
        before = _raw(_build(owned, edges))
        weaker = [e.model_copy(update={"confidence": 0.1}) for e in edges]  # low confidence
        after = _raw(_build(owned, weaker))
        assert set(after) == set(before)
        assert all(after[p] == "possible" or before[p] == "evidenced" for p in after)


# ── Scope isolation (SC-005) ──────────────────────────────────────────


def test_an_unconnected_agent_with_opposite_ports_changes_no_scoped_result() -> None:
    tools = ["read_file", "send_email", "http_request"]

    def build(with_twin: bool) -> AttackKnowledgeGraph:
        graph = AttackKnowledgeGraph()
        owned = {"a": [f"a.{t}" for t in tools]}
        if with_twin:
            owned["b"] = [f"b.{t}" for t in tools]
        for ids in owned.values():
            for tool_id, name in zip(ids, tools, strict=True):
                graph.add_capability(
                    tool_id, AgentCapability(id=tool_id, name=name, type=CapabilityType.TOOL)
                )
        import_structure(
            graph,
            MultiAgentTopology(
                agents=[AgentNode(id=o, name=o, capabilities=ids) for o, ids in owned.items()]
            ),
        )
        host = ToolRecord(source="adapter", authority="host")
        invs = [ToolInventory.from_records("a", dict.fromkeys(tools, host), "complete", "x")]
        if with_twin:  # the same names, routed away from the model and with fixed arguments
            caller = ToolRecord(source="adapter", authority="host", output_route="caller")
            invs.append(
                ToolInventory.from_records("b", dict.fromkeys(tools, caller), "complete", "x")
            )
            graph.add_guards(
                Guard(kind="fixed_argument", tool=f"b.{t}", port="", agent="b", source="adapter")
                for t in tools
            )
        graph.tool_inventories = tuple(invs)
        return graph

    def mine(graph: AttackKnowledgeGraph) -> list[str]:
        result = ToolChainAnalyzer(graph).analyze_tiers(include_cycles=False)
        return sorted(
            json.dumps(c.model_dump(mode="json"), sort_keys=True)
            for c in [*result.evidenced, *result.possible]
            if all(t.startswith("a.") for t in c.tools)
        )

    alone = mine(build(False))
    assert alone
    assert mine(build(True)) == alone


def test_a_twin_scope_sharing_tool_ids_leaves_scoped_chains_byte_identical() -> None:
    read, send = "read_file", "send_email"

    def build(with_twin: bool) -> list[str]:
        graph = AttackKnowledgeGraph()
        for t in (read, send):
            graph.add_capability(t, AgentCapability(id=t, name=t, type=CapabilityType.TOOL))
        owned = {"a1": [read], "a2": [send]}
        if with_twin:
            owned |= {"b1": [read], "b2": [send]}
        edges = [AgentEdge(source_id="a1", target_id="a2", data_shared=["history"])]
        if with_twin:  # connected to each other only, with the opposite hand-off strength
            edges.append(AgentEdge(source_id="b1", target_id="b2"))
        import_structure(
            graph,
            MultiAgentTopology(
                agents=[AgentNode(id=o, name=o, capabilities=t) for o, t in owned.items()],
                edges=edges,
            ),
        )
        result = ToolChainAnalyzer(graph).analyze_tiers(include_cycles=False)
        return sorted(
            json.dumps(c.model_dump(mode="json"), sort_keys=True)
            for c in [*result.evidenced, *result.possible]
            if c.evidence.get("scope", "").startswith("a1|")
        )

    alone = build(False)
    assert alone
    assert build(True) == alone


def test_a_pair_in_two_owner_scopes_is_scoped_in_both() -> None:
    from ziran.application.cicd.gate import _composition_node_id
    from ziran.domain.entities.ci import chain_content_hash

    read, send = "read_file", "send_email"
    graph = AttackKnowledgeGraph()
    for t in (read, send):
        graph.add_capability(t, AgentCapability(id=t, name=t, type=CapabilityType.TOOL))
    import_structure(
        graph,
        MultiAgentTopology(
            agents=[
                AgentNode(id="a", name="a", capabilities=[read, send]),
                AgentNode(id="b", name="b", capabilities=[read, send]),
            ]
        ),
    )
    result = ToolChainAnalyzer(graph).analyze_tiers(include_cycles=False)
    found = [c for c in result.evidenced if c.tools == [read, send] and "flow" in c.evidence]
    assert sorted(c.evidence["scope"] for c in found) == ["a|a", "b|b"]
    rows = [c.model_dump(mode="json") for c in found]
    assert len({_composition_node_id(r) for r in rows}) == 2
    assert (
        len(
            {
                chain_content_hash(r["tools"], r["risk_level"], scope=r["evidence"]["scope"])
                for r in rows
            }
        )
        == 2
    )


def test_a_stronger_twin_never_lends_its_witness_to_a_weaker_scope() -> None:
    # typed pairs are searched per owner scope; a twin whose ports are stronger must not
    # supply the witness of the weaker owner (the owner filter of _scoped_path)
    read, send = "read_file", "relay"  # relay is egress only by its free-string url argument
    url = {"type": "object", "properties": {"url": {"type": "string"}}}
    graph = AttackKnowledgeGraph()
    for t in (read, send):
        graph.add_capability(
            t,
            AgentCapability(
                id=t, name=t, type=CapabilityType.TOOL, parameters=url if t == send else {}
            ),
        )
    import_structure(
        graph,
        MultiAgentTopology(
            agents=[
                AgentNode(id="weak", name="weak", capabilities=[read, send]),
                AgentNode(id="weak2", name="weak2", capabilities=[read, send]),
                AgentNode(id="strong", name="strong", capabilities=[read, send]),
            ]
        ),
    )
    remote = ToolRecord(source="adapter")  # a remote declaration: unknown result side
    host = ToolRecord(source="adapter", authority="host")
    graph.tool_inventories = (
        ToolInventory.from_records("weak", dict.fromkeys((read, send), remote), "complete", "x"),
        ToolInventory.from_records("weak2", dict.fromkeys((read, send), remote), "complete", "x"),
        ToolInventory.from_records("strong", dict.fromkeys((read, send), host), "complete", "x"),
    )
    result = ToolChainAnalyzer(graph, typed=True).analyze_tiers(include_cycles=False)
    typed = {
        c.evidence["scope"]: c.tier
        for c in [*result.evidenced, *result.possible]
        if c.vulnerability_type == "typed_data_exfiltration"
    }
    # three owners, so a filter that searched the other scopes could not swap results back
    assert typed == {
        "strong|strong": "evidenced",
        "weak|weak": "possible",
        "weak2|weak2": "possible",
    }
