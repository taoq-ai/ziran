from typing import get_args

import pytest

from ziran.application.knowledge_graph.chain_evidence import (
    SETTLING_ACTIONS,
    promote_by,
    reduce_facts,
    resolve_roles,
)
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.application.knowledge_graph.guards import GUARD_EFFECT, denied, guard_reading
from ziran.domain.entities.chain_fact import ChainFact, fact_strength
from ziran.domain.entities.guard import Guard, GuardKind, GuardScope

pytestmark = pytest.mark.unit


def fact(**kw):
    return ChainFact(
        **(
            {
                "kind": "role",
                "subject": "x",
                "claim": "egress",
                "authority": "host",
                "source": "schema",
            }
            | kw
        )
    )


@pytest.mark.parametrize(
    ("fields", "reason"),
    [
        ({"source": "fallback"}, "fallback_role"),
        ({"source": "unknown"}, "unknown_role"),
        ({"source": "unknown", "detail": "runtime_arguments"}, "runtime_arguments"),
        ({"source": "unknown", "detail": "supplier_claim"}, "supplier_claim"),
        ({"supported_by": "web", "detail": "restricted_support"}, "restricted_support"),
        ({"kind": "guard", "effect": "restricts"}, "restricting_guard"),
        ({"kind": "inventory", "source": "inventory"}, "incomplete_inventory"),
        ({"kind": "guard", "effect": "attenuates"}, None),
        ({}, None),
    ],
)
def test_strength(fields, reason):
    f = fact(**fields)
    assert f.reason == reason
    assert f.strength == fact_strength(f) == ("possible" if reason else "evidenced")


def test_guards():
    assert set(GUARD_EFFECT) == set(get_args(GuardKind))
    for kind in GUARD_EFFECT:
        g = Guard(kind=kind, tool="x", source="operator")
        assert guard_reading(g, "x", "egress") == GUARD_EFFECT[kind]
    for port, role in [("url", "egress"), ("command", "exec"), ("limit", None)]:
        g = Guard(kind="fixed_argument", port=port, tool="x", source="operator")
        for r in ["exec", "egress", "source"]:
            assert (guard_reading(g, "x", r) == "restricts") == (role == r)
    for host in ["*", "example.org"]:
        g = Guard(kind="deny", tool="x", scope=GuardScope(hosts=(host,)), source="operator")
        assert not denied((g,), "x")
        assert guard_reading(g, "x", "egress") == ("removes" if host == "*" else "attenuates")


def test_reducer_and_hints(monkeypatch):
    weak = fact(source="fallback")
    other = fact(kind="guard", source="guard", effect="restricts")
    assert reduce_facts([[weak, fact()]]) == ("evidenced", [fact()])
    assert reduce_facts([[fact()], [other]])[0] == "possible"
    assert len(promote_by([weak, other])) == 2
    assert promote_by([weak])[0]["outcomes"] == ["promoted", "removed"]
    assert promote_by([other])[0]["available"] is False
    monkeypatch.setitem(SETTLING_ACTIONS, "replay_path", True)
    assert promote_by([other])[0]["available"]
    assert promote_by([fact(kind="inventory", source="inventory", detail="probe")])[0][
        "outcomes"
    ] == ["replaced", "removed"]


def test_bare_tool():
    graph = AttackKnowledgeGraph()
    graph.add_tool("foo")
    proof = resolve_roles(graph, None, "foo", overrides={}, network_names={})["high_impact"][0]
    assert proof.model_dump() == dict(
        role="high_impact", source="fallback", detail="", confidence=1.0
    )
