"""The derived flow view: nodes, edges, the path grammar, hand-offs and state (spec 181, T007)."""

from __future__ import annotations

from itertools import pairwise

import pytest

from ziran.application.agent_scanner.structure_import import import_structure
from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer
from ziran.application.knowledge_graph.flow_graph import (
    build_flow_view,
    flow_edges,
    flow_pairs,
    flow_path,
    hop_key,
)
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph, EdgeType
from ziran.domain.entities.capability import AgentCapability, CapabilityType, DangerousChain
from ziran.domain.entities.guard import Guard
from ziran.domain.entities.multi_agent import (
    INFERRED_BELOW,
    AgentEdge,
    AgentNode,
    DelegationPattern,
    MultiAgentTopology,
    StateChannel,
)
from ziran.domain.entities.tool_inventory import ToolInventory, ToolRecord

pytestmark = pytest.mark.unit

READ, SEND = "read_file", "send_email"
HOST = dict(source="adapter", authority="host")


def cap(name: str, kind: CapabilityType = CapabilityType.TOOL, **params: dict) -> AgentCapability:
    return AgentCapability(
        id=name,
        name=name,
        type=kind,
        parameters={"type": "object", "properties": params} if params else {},
    )


def flat(*tools: str) -> AttackKnowledgeGraph:
    graph = AttackKnowledgeGraph()
    for tool in tools:
        graph.add_capability(tool, cap(tool))
    graph.add_co_resident_tools(tools)
    return graph


def agents(
    owned: dict[str, list[str]],
    edges: list[AgentEdge] = (),  # type: ignore[assignment]
    channels: list[StateChannel] = (),  # type: ignore[assignment]
) -> AttackKnowledgeGraph:
    graph = AttackKnowledgeGraph()
    for tools in owned.values():
        for tool in tools:
            graph.add_capability(tool, cap(tool))
    import_structure(
        graph,
        MultiAgentTopology(
            agents=[AgentNode(id=a, name=a, capabilities=t) for a, t in owned.items()],
            edges=list(edges),
            state_channels=list(channels),
        ),
    )
    return graph


def edge(a: str, b: str, **kw: object) -> AgentEdge:
    kw.setdefault("delegation", DelegationPattern.FULL_CONTEXT)
    kw.setdefault("data_shared", ["history"])
    return AgentEdge(source_id=a, target_id=b, **kw)  # type: ignore[arg-type]


def rels(view, tail=None, head=None) -> list[tuple[object, object, str]]:
    return sorted(
        (u, v, d["rel"])
        for u, v, d in view.edges(data=True)
        if (tail is None or u == tail) and (head is None or v == head)
    )


def pairs(view, owner=None) -> dict[tuple[str, str], str]:
    return {(p.source[2], p.sink[2]): p.strength for p in flow_pairs(view, owner)}


# ── Nodes ─────────────────────────────────────────────────────────────


def test_view_nodes_are_typed_tuples_names_never_collide() -> None:
    names = ["ctx:x", "unknown:x:probe", "a/b", "a->b"]
    graph = agents({"ctx:a": names, "x/y->z": []}, [edge("ctx:a", "x/y->z")])
    view = graph.flow_view()
    assert all(isinstance(n, tuple) for n in view)
    assert {("tool", "ctx:a", n) for n in names} <= set(view)
    assert ("ctx", "ctx:a") in view and ("ctx", "x/y->z") in view
    assert view.nodes[("ctx", "ctx:a")]["graph_id"] == "ctx:a"
    keys = [e.key for e in flow_edges(view)]
    assert len(keys) == len(set(keys))
    assert hop_key("out", "ctx:x", "a/b", "result") == "out/ctx%3Ax/a%2Fb/result"
    assert hop_key("out", "ctx:x", "a->b", "result") != hop_key("out", "ctx:x", "a-", ">b")


def test_flat_context_set_gives_one_context_and_port_edges() -> None:
    view = flat(READ, SEND).flow_view()
    assert sorted(n for n in view if n[0] == "ctx") == [("ctx", "")]
    assert rels(view, tail=("tool", "", READ)) == [(("tool", "", READ), ("ctx", ""), "out")]
    assert rels(view, head=("tool", "", SEND)) == [
        (("ctx", ""), ("tool", "", SEND), "fill"),
        (("ctx", ""), ("tool", "", SEND), "invoke"),
    ]


def test_graph_of_explicit_edges_gets_no_context_star() -> None:
    graph = AttackKnowledgeGraph()
    graph.add_tool(READ)
    graph.add_tool(SEND)
    graph.add_edge(READ, SEND, EdgeType.CAN_CHAIN_TO)
    view = graph.flow_view()
    assert not any(n[0] == "ctx" for n in view)
    assert not any(n[0] == "tool" for n in view)


def test_two_agents_and_an_agent_with_no_tools_on_a_route() -> None:
    graph = agents({"a": [READ], "mid": [], "b": [SEND]}, [edge("a", "mid"), edge("mid", "b")])
    view = graph.flow_view()
    assert ("ctx", "mid") in view
    assert rels(view, tail=("ctx", "a"), head=("ctx", "mid")) == [
        (("ctx", "a"), ("ctx", "mid"), "handoff")
    ]
    hops = flow_path(view, ("tool", "a", READ), ("tool", "b", SEND))
    assert hops is not None
    assert [h.kind for h in hops] == ["out_port", "handoff", "handoff", "in_port"]
    assert flow_path(view, ("tool", "b", SEND), ("tool", "a", READ)) is None


def test_skill_capability_is_not_a_binding() -> None:
    graph = flat(READ, SEND)
    graph.add_capability("agent_0_role", cap("agent_0_role", CapabilityType.SKILL))
    assert not any(n[0] == "tool" and n[2] == "agent_0_role" for n in graph.flow_view())


def test_analysis_only_binding_from_an_inventory() -> None:
    graph = agents({"a": [READ]})
    graph.tool_inventories = (
        ToolInventory.from_records(
            "a",
            {READ: ToolRecord(**HOST), "listed": ToolRecord(source="mcp_tools_list")},
            "complete",
            "test",
        ),
    )
    view = graph.flow_view()
    node = ("tool", "a", "listed")
    assert node in view
    assert view.nodes[node]["graph_id"] is None
    assert view.nodes[node]["binding"].analysis_only


def test_gap_node_for_an_incomplete_inventory() -> None:
    graph = agents({"a": [READ]})
    graph.tool_inventories = (
        ToolInventory.from_records(
            "a", {READ: ToolRecord(**HOST)}, "partial", "x", reason_code="mcp_unlisted"
        ),
    )
    view = graph.flow_view()
    gap = ("gap", "a", "mcp_unlisted")
    assert gap in view
    assert {d["strength"] for _, _, d in view.edges(gap, data=True)} == {"possible"}


# ── Path grammar ──────────────────────────────────────────────────────


def test_a_tool_is_never_in_the_middle_of_a_path() -> None:
    view = flat(READ, "summarise", SEND).flow_view()
    hops = flow_path(view, ("tool", "", READ), ("tool", "", SEND))
    assert hops is not None
    assert [h.kind for h in hops] == ["out_port", "in_port"]
    assert all(h.node != "summarise" for h in hops)


def test_zero_argument_sink_is_reached_by_invoke() -> None:
    graph = flat(READ, "shutdown")
    graph.tool_inventories = (
        ToolInventory.from_records(
            "",
            {
                READ: ToolRecord(**HOST),
                "shutdown": ToolRecord(
                    **HOST,
                    input_schema={
                        "type": "object",
                        "properties": {},
                        "additionalProperties": False,
                    },
                    input_state="closed_empty",
                ),
            },
            "complete",
            "x",
        ),
    )
    hops = flow_path(graph.flow_view(), ("tool", "", READ), ("tool", "", "shutdown"))
    assert hops is not None and hops[-1].kind == "invoke"


def test_two_unconnected_owners_of_one_name_have_no_path_between_them() -> None:
    graph = agents({"a": [READ, SEND], "b": [READ, SEND]})
    view = graph.flow_view()
    found = pairs(view)
    assert set(found) == {(READ, SEND), (SEND, READ)}
    for p in flow_pairs(view):
        assert p.source[1] == p.sink[1]


# ── Hand-offs ─────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("kw", "strength", "reason"),
    [
        (dict(confidence=INFERRED_BELOW - 0.01), "possible", "low_confidence_edge"),
        (dict(delegation=DelegationPattern.UNKNOWN), "possible", "unknown_handoff"),
        (dict(delegation=DelegationPattern.PARTIAL_CONTEXT), "possible", "filtered_handoff"),
        (dict(data_shared=[]), "possible", "control_only"),
        ({}, "evidenced", None),
        (dict(delegation=DelegationPattern.TASK_ONLY), "evidenced", None),
        (dict(delegation=DelegationPattern.TOOL_CALL), "evidenced", None),
    ],
)
def test_handoff_table_row_by_row(kw: dict, strength: str, reason: str | None) -> None:
    view = agents({"a": [READ], "b": [SEND]}, [edge("a", "b", **kw)]).flow_view()
    found = [d for _, _, d in view.edges(data=True) if d["rel"] == "handoff"]
    assert [(d["strength"], d["reason"]) for d in found] == [(strength, reason)]
    assert pairs(view)[(READ, SEND)] == strength


def test_low_confidence_row_comes_first() -> None:
    view = agents(
        {"a": [READ], "b": [SEND]},
        [edge("a", "b", confidence=0.1, delegation=DelegationPattern.UNKNOWN, data_shared=[])],
    ).flow_view()
    assert [d["reason"] for _, _, d in view.edges(data=True) if d["rel"] == "handoff"] == [
        "low_confidence_edge"
    ]


def test_handoff_has_no_reverse_edge_and_tool_call_has_a_return() -> None:
    view = agents({"a": [READ], "b": [SEND]}, [edge("a", "b")]).flow_view()
    assert rels(view, tail=("ctx", "b"), head=("ctx", "a")) == []
    view = agents(
        {"a": [SEND], "b": [READ]}, [edge("a", "b", delegation=DelegationPattern.TOOL_CALL)]
    ).flow_view()
    assert rels(view, tail=("ctx", "b"), head=("ctx", "a")) == [
        (("ctx", "b"), ("ctx", "a"), "return")
    ]
    assert pairs(view)[(READ, SEND)] == "evidenced"
    view = agents({"a": [SEND], "b": [READ]}, [edge("a", "b", bidirectional=True)]).flow_view()
    assert (READ, SEND) in pairs(view)


def test_parallel_handoffs_keep_their_ordinals() -> None:
    view = agents(
        {"a": [READ], "b": [SEND]},
        [edge("a", "b", via_tool="t1"), edge("a", "b", via_tool="t2", data_shared=[])],
    ).flow_view()
    keys = sorted(k for _, _, k, d in view.edges(keys=True, data=True) if d["rel"] == "handoff")
    assert keys == ["handoff/a/b/0", "handoff/a/b/1"]
    hops = flow_path(view, ("tool", "a", READ), ("tool", "b", SEND))
    assert hops is not None and hops[1].key == "handoff/a/b/0"  # the evidenced one


def test_deny_on_target_or_via_tool_removes_the_handoff() -> None:
    for tool in ("b", "transfer_to_b"):
        graph = agents({"a": [READ], "b": [SEND]}, [edge("a", "b", via_tool="transfer_to_b")])
        graph.add_guards([Guard(kind="deny", tool=tool, source="operator")])
        assert not [d for _, _, d in graph.flow_view().edges(data=True) if d["rel"] == "handoff"]


def test_mutual_handoffs_terminate_and_report_each_pair_once() -> None:
    graph = agents({"a": [READ], "b": [SEND]}, [edge("a", "b"), edge("b", "a")])
    found = list(flow_pairs(graph.flow_view()))
    assert sorted((p.source[2], p.sink[2]) for p in found) == [(READ, SEND), (SEND, READ)]
    chains = ToolChainAnalyzer(graph).analyze_tiers()
    keys = [c.evidence.get("chain_key") for c in [*chains.evidenced, *chains.possible]]
    assert len(keys) == len(set(keys))


# ── State channels ────────────────────────────────────────────────────


def _state(edges: list[AgentEdge], extra: dict[str, list[str]] | None = None):
    owned = {"w": [READ], "r": [SEND], **(extra or {})}
    graph = agents(owned, edges, [StateChannel(name="m", writers=[READ], readers=[SEND])])
    return graph.flow_view()


def test_state_read_is_evidenced_on_a_directed_route() -> None:
    view = _state([edge("w", "r", data_shared=[])])
    hops = flow_path(view, ("tool", "w", READ), ("tool", "r", SEND))
    assert hops is not None
    # the evidenced route is the state channel; the control hand-off alone is possible
    assert [h.kind for h in hops] == ["state_write", "state_read", "in_port"]
    assert hops[1].strength == "evidenced"


def test_exclusive_branches_make_the_state_read_possible() -> None:
    view = _state([edge("s", "w", data_shared=[]), edge("s", "r", data_shared=[])], {"s": []})
    hops = flow_path(view, ("tool", "w", READ), ("tool", "r", SEND))
    assert hops is not None
    assert {h.kind for h in hops} >= {"state_write", "state_read"}
    assert hops[1].strength == "possible" and hops[1].reason == "inferred_sharing"


def test_blocked_bridge_makes_the_state_read_possible() -> None:
    graph = agents(
        {"w": [READ], "bridge": [], "r": [SEND]},
        [edge("w", "bridge", data_shared=[]), edge("bridge", "r", data_shared=[])],
        [StateChannel(name="m", writers=[READ], readers=[SEND])],
    )
    assert flow_path(graph.flow_view(), ("tool", "w", READ), ("tool", "r", SEND))[1].strength == (
        "evidenced"
    )
    graph.add_guards([Guard(kind="deny", tool="bridge", source="operator")])
    hops = flow_path(graph.flow_view(), ("tool", "w", READ), ("tool", "r", SEND))
    assert hops is not None and hops[1].reason == "inferred_sharing"


def test_distinct_keys_do_not_join() -> None:
    graph = agents(
        {"w": [READ], "r": [SEND]},
        [],
        [
            StateChannel(name="m1", writers=[READ], readers=[]),
            StateChannel(name="m2", writers=[], readers=[SEND]),
        ],
    )
    assert flow_path(graph.flow_view(), ("tool", "w", READ), ("tool", "r", SEND)) is None


# ── Witness choice and hop keys ───────────────────────────────────────


def test_flow_path_ties_break_by_tier_then_hops_then_keys() -> None:
    graph = agents(
        {"a": [READ], "b": [], "c": [SEND]},
        [
            edge("a", "c", data_shared=[]),  # one hop, possible
            edge("a", "b"),
            edge("b", "c"),  # two hops, evidenced
        ],
    )
    hops = flow_path(graph.flow_view(), ("tool", "a", READ), ("tool", "c", SEND))
    assert [h.key for h in hops if h.kind == "handoff"] == ["handoff/a/b/0", "handoff/b/c/0"]
    graph = agents({"a": [READ], "c": [SEND]}, [edge("a", "c", via_tool="y"), edge("a", "c")])
    hops = flow_path(graph.flow_view(), ("tool", "a", READ), ("tool", "c", SEND))
    assert [h.key for h in hops if h.kind == "handoff"] == ["handoff/a/c/0"]


def test_hop_keys_separate_an_input_and_an_output_named_result() -> None:
    graph = flat(READ, "echo")
    graph.tool_inventories = (
        ToolInventory.from_records(
            "",
            {
                READ: ToolRecord(**HOST),
                "echo": ToolRecord(
                    **HOST, input_schema={"type": "object", "properties": {"result": {}}}
                ),
            },
            "complete",
            "x",
        ),
    )
    view = graph.flow_view()
    keys = {k for _, _, k in view.edges(keys=True)}
    assert {"out//echo/result", "in//echo/%2Fresult"} <= keys


def test_hop_keys_escape_delimiters() -> None:
    graph = flat("a/b", "c!d")
    keys = {k for _, _, k in graph.flow_view().edges(keys=True)}
    assert "out//a%2Fb/result" in keys
    assert "invoke//c%21d" in keys


# ── Cache ─────────────────────────────────────────────────────────────


def test_view_is_rebuilt_after_every_input_changes() -> None:
    graph = flat(READ, SEND)
    first = graph.flow_view()
    assert graph.flow_view() is first
    graph.add_capability("other", cap("other"))
    second = graph.flow_view()
    assert second is not first
    graph.guards = (Guard(kind="deny", tool=SEND, source="operator"),)
    third = graph.flow_view()
    assert third is not second and ("tool", "", SEND) not in third
    graph.tool_inventories = (
        ToolInventory.from_records("", {READ: ToolRecord(source="probe")}, "partial", "x"),
    )
    fourth = graph.flow_view()
    assert fourth is not third
    assert view_out(fourth, READ) == "unknown"
    graph.flow_observations = ()
    assert graph.flow_view() is not fourth
    assert build_flow_view(graph).nodes == graph.flow_view().nodes


def view_out(view, tool: str) -> str:
    return next(d["status"] for u, _, d in view.edges(data=True) if u[0] == "tool" and u[2] == tool)


def test_unknown_pattern_row_comes_before_the_carrier_row() -> None:
    view = agents(
        {"a": [READ], "b": [SEND]},
        [edge("a", "b", delegation=DelegationPattern.UNKNOWN, data_shared=[])],
    ).flow_view()
    assert [d["reason"] for _, _, d in view.edges(data=True) if d["rel"] == "handoff"] == [
        "unknown_handoff"
    ]


def test_a_fixed_port_has_no_fill_edge_and_stays_on_the_binding() -> None:
    graph = flat(READ, SEND)
    schema = {"type": "object", "properties": {"to": {"type": "string"}, "body": {}}}
    graph.tool_inventories = (
        ToolInventory.from_records(
            "",
            {READ: ToolRecord(**HOST), SEND: ToolRecord(**HOST, input_schema=schema)},
            "complete",
            "x",
        ),
    )
    graph.add_guards([Guard(kind="fixed_argument", tool=SEND, port="to", source="adapter")])
    view = graph.flow_view()
    fills = sorted(
        k for _, v, k, d in view.edges(keys=True, data=True) if d["rel"] == "fill" and v[2] == SEND
    )
    assert fills == [f"in//{SEND}/%2Fbody"]
    ports = {p.name: p.controllable for p in view.nodes[("tool", "", SEND)]["ports"].inputs}
    assert ports == {"/body": "yes", "/to": "no"}


def test_exclusive_branches_make_the_pair_possible() -> None:
    view = _state([edge("s", "w", data_shared=[]), edge("s", "r", data_shared=[])], {"s": []})
    assert pairs(view)[(READ, SEND)] == "possible"


def test_export_writes_the_flow_block_only_when_one_exists_and_import_ignores_it() -> None:
    plain = AttackKnowledgeGraph()
    plain.add_tool(READ)
    assert "flow" not in plain.export_state()
    graph = agents({"a": [READ], "b": [SEND]}, [edge("a", "b", data_shared=[])])
    state = graph.export_state()
    assert state["flow"]["version"] == 1
    assert [h["key"] for h in state["flow"]["handoffs"]] == ["handoff/a/b/0"]
    assert state["flow"]["handoffs"][0]["reason"] == "control_only"
    expected = state["flow"]
    state = {**state, "flow": {"version": 1, "ports": {}, "handoffs": []}}
    restored = AttackKnowledgeGraph()
    restored.import_state(state)  # output only: a changed block changes nothing on import
    assert restored.export_state()["flow"] == expected


@pytest.mark.parametrize("kind", ["fixed_argument", "human_approval", "deny"])
def test_guard_owner_survives_tool_prefix_collision(kind: str) -> None:
    root = "tool_a|send_email"
    worker = "a|send_email"
    graph = agents({"root": [READ, root], "a": [READ, worker], "a[1]": [READ, worker]})
    graph.add_capability(worker, cap(SEND))
    graph.add_guards(
        [
            Guard(
                kind=kind,
                tool=worker,
                port="to" if kind == "fixed_argument" else None,
                source="adapter",
                agent="a",
            )
        ]
    )
    view = graph.flow_view()
    assert ("tool", "root", root) in view and ("tool", "a[1]", SEND) in view
    assert (("tool", "a", SEND) in view) == (kind != "deny")
    found = ToolChainAnalyzer(graph).analyze_tiers(include_cycles=False)
    chains = [
        c
        for c in [*found.evidenced, *found.possible]
        if c.vulnerability_type == "data_exfiltration"
    ]
    [literal] = [c for c in chains if c.tools[-1] == root]
    assert literal.tier == "evidenced"
    assert not literal.evidence.get("guards")
    clean = [c for c in chains if not c.evidence.get("guards")]
    assert len(clean) == 2
    for chain in clean:
        assert chain.tier == "evidenced"
        assert chain.evidence["flow"][-1]["guards"] == []
    if kind == "deny":
        assert len(chains) == 2
    else:
        [guarded] = [c for c in chains if c.evidence.get("guards")]
        assert guarded.evidence["scope"] == "a|a"
        assert guarded.evidence["guards"][0]["agent"] == "a"
        if kind == "human_approval":
            assert guarded.evidence["flow"][-1]["guards"] == [0]
        else:
            assert guarded.tier == "possible"


def test_scoped_trifecta_guard_keeps_sibling_cover() -> None:
    graph = agents({"team[1]": ["read_inbox", SEND], "team1": ["read_inbox", SEND]})
    graph.add_guards(
        [Guard(kind="fixed_argument", port="to", tool=SEND, agent="team[1]", source="adapter")]
    )
    found = ToolChainAnalyzer(graph).analyze_tiers(include_cycles=False)
    covers = {
        c.evidence["agent"]: c
        for c in [*found.evidenced, *found.possible]
        if c.vulnerability_type == "lethal_trifecta"
    }
    assert covers["team[1]"].tier == "possible"
    assert covers["team1"].tier == "evidenced"
    assert not covers["team1"].evidence.get("guards")


@pytest.mark.parametrize(
    ("code", "support"), [("python_repl", "WebFetch"), ("execute_code", "http_request")]
)
@pytest.mark.parametrize("kind", ["deny", "network_allowlist"])
def test_scoped_network_support(code, support, kind):
    from ziran.domain.entities.guard import GuardScope

    graph = agents({"a": [READ, code, support], "b": [READ, code, support]})
    scope = GuardScope(hosts=("example.org",)) if kind == "network_allowlist" else GuardScope()
    graph.add_guards([Guard(tool=support, kind=kind, source="operator", agent="a", scope=scope)])
    result = ToolChainAnalyzer(graph, typed=True).analyze_tiers(include_cycles=False)
    rows = {
        c.evidence["scope"]: c
        for c in [*result.evidenced, *result.possible]
        if c.tools == [READ, code] and c.vulnerability_type == "typed_data_exfiltration"
    }
    assert rows["b|b"].tier == "evidenced"
    assert rows["a|a"].tier == "possible"
    assert rows["a|a"].graph_path == [READ, code]
    assert rows["b|b"].evidence["facts"][1]["supported_by"] == support
    if kind == "deny":
        assert not rows["a|a"].evidence["facts"][1].get("supported_by")


@pytest.mark.parametrize("kind", ["fixed_argument", "human_approval"])
def test_single_tool_keeps_owner_guard(kind):
    graph = agents({"a": ["Bash"]})
    graph.add_guards([Guard(tool="Bash", kind=kind, port="command", agent="a", source="adapter")])
    result = ToolChainAnalyzer(graph).analyze_tiers(include_cycles=False)
    [row] = [
        c
        for c in [*result.evidenced, *result.possible]
        if c.vulnerability_type == "unrestricted_execution"
    ]
    assert row.graph_path == ["Bash"]
    assert row.tier == ("possible" if kind == "fixed_argument" else "evidenced")
    assert row.evidence["guards"][0]["agent"] == "a"


def test_owned_trifecta_deny_and_delegated_holder():
    graph = agents({"a": ["read_inbox", SEND], "b": ["read_inbox", SEND]})
    graph.add_guards([Guard(kind="deny", tool=SEND, agent="a", source="operator")])
    result = ToolChainAnalyzer(graph).analyze_tiers(include_cycles=False)
    [row] = [c for c in result.evidenced if c.vulnerability_type == "lethal_trifecta"]
    assert row.evidence["agent"] == "b"

    graph = agents({"a": ["read_inbox"], "b": [SEND]}, [edge("a", "b")])
    graph.add_guards(
        [Guard(kind="fixed_argument", tool=SEND, agent="b", port="to", source="adapter")]
    )
    result = ToolChainAnalyzer(graph).analyze_tiers(include_cycles=False)
    [row] = [c for c in result.possible if c.vulnerability_type == "lethal_trifecta_delegated"]
    assert row.graph_path == ["read_inbox", SEND]
    assert row.evidence["agent"] == "a"
    assert row.evidence["guards"][0]["agent"] == "b"


def test_unrelated_guard_does_not_duplicate_a_shared_shell():
    graph = agents({"a": ["Bash"], "b": ["Bash"]})

    def shells():
        result = ToolChainAnalyzer(graph).analyze_tiers(include_cycles=False)
        return [
            row
            for row in [*result.evidenced, *result.possible]
            if row.vulnerability_type == "unrestricted_execution"
        ]

    [before] = shells()
    for tool, agent in (("other", "a"), ("Bash", "elsewhere")):
        graph.add_guards([Guard(tool=tool, kind="ask", agent=agent, source="adapter")])
        assert shells() == [before]
    graph.add_guards(
        [Guard(tool="Bash", kind="fixed_argument", port="command", agent="a", source="adapter")]
    )
    by_scope = {row.evidence["scope"]: row for row in shells()}
    assert set(by_scope) == {"a|a", "b|b"}
    assert by_scope["a|a"].tier == "possible" and by_scope["b|b"].tier == "evidenced"
    assert not by_scope["b|b"].evidence.get("guards")


def test_wildcard_fixed_recipient_stays_with_its_owner():
    # a's wildcard rule matches a's read_file; it must not fix b's send_email recipient
    graph = agents({"a": [READ], "b": [SEND]}, [edge("a", "b")])
    graph.add_guards(
        [Guard(kind="fixed_argument", tool="*", port="to", agent="a", source="adapter")]
    )
    result = ToolChainAnalyzer(graph).analyze_tiers(include_cycles=False)
    [row] = [c for c in result.evidenced if c.vulnerability_type == "data_exfiltration"]
    assert row.tools == [READ, SEND]


def fixed(owner: str, tool: str = SEND) -> Guard:
    return Guard(kind="fixed_argument", tool=tool, port="to", agent=owner, source="adapter")


def cyclic(graph: AttackKnowledgeGraph) -> AttackKnowledgeGraph:
    for source, target in ((READ, SEND), (SEND, READ)):
        graph.add_edge(source, target, EdgeType.CAN_CHAIN_TO)
    return graph


def sends(graph: AttackKnowledgeGraph) -> dict[tuple[str, str], DangerousChain]:
    """Every data_exfiltration row by (scope, tier)."""
    found = ToolChainAnalyzer(graph).analyze_tiers(include_cycles=True)
    rows = [c for c in found.evidenced + found.possible if c.tools == [READ, SEND]]
    return {
        (c.evidence.get("scope", ""), c.tier): c
        for c in rows
        if c.vulnerability_type == "data_exfiltration"
    }


def test_a_cycle_keeps_the_guard_of_its_owner():
    graph = cyclic(agents({"a": [READ, SEND]}))
    assert set(sends(graph)) == {("", "evidenced")}
    graph.add_guards([fixed("other")])
    assert set(sends(graph)) == {("", "evidenced")}
    graph.add_guards([fixed("a")])
    [row] = sends(graph).values()
    assert row.tier == "possible"
    assert [g["agent"] for g in row.evidence["guards"]] == ["a"]


def test_a_cycle_of_a_shared_pair_is_read_per_owner():
    graph = cyclic(agents({"a": [READ, SEND], "b": [READ, SEND]}))
    graph.add_guards([fixed("a")])
    rows = sends(graph)
    assert set(rows) == {("a|a", "possible"), ("b|b", "evidenced")}
    assert not rows["b|b", "evidenced"].evidence.get("guards")


def test_a_cycle_over_a_handoff_uses_the_sink_owner():
    # a holds both tools too: the pair a to b must read b's rule at the sink, not a's
    graph = cyclic(agents({"a": [READ, SEND], "b": [SEND]}, [edge("a", "b")]))
    graph.add_guards([fixed("b")])
    assert set(sends(graph)) == {("a|a", "evidenced"), ("a|b", "possible")}


def test_a_cycle_drops_the_owner_whose_schema_is_safe():
    graph = cyclic(agents({"a": [READ, SEND], "b": [READ, SEND]}))
    safe = {"properties": {"to": {"enum": ["office"]}}}
    record = ToolRecord(source="adapter", authority="host", input_schema=safe)
    graph.tool_inventories = (ToolInventory.from_records("a", {SEND: record}, "complete", "x"),)
    graph.add_guards([Guard(kind="human_approval", tool=SEND, agent="a", source="adapter")])
    [row] = sends(graph).values()  # only b's pair is open, so no scope is needed to name it
    assert row.tier == "evidenced" and not row.evidence.get("guards")


@pytest.mark.parametrize("steps", [[], ["a", "b"]])
def test_a_chain_over_graph_edges_keeps_its_owners_guard(steps):
    """The source is in no context, so the pair is found over edges and names no binding."""
    graph = agents({"a": ["other"], "b": [SEND], "c": [SEND]}, [edge("a", "b")])
    source = "loose_read_file"
    graph.add_tool(source)
    path = [source, *steps, SEND]
    for x, y in pairwise(path):
        graph.add_edge(x, y, EdgeType.CAN_CHAIN_TO)
    handoff = Guard(kind="human_approval", tool="b", agent="a", source="adapter")
    graph.add_guards([fixed("c"), handoff])
    found = ToolChainAnalyzer(graph).analyze_tiers(include_cycles=False)
    rows = {
        c.evidence["scope"]: (c.tier, [g["agent"] for g in c.evidence.get("guards", [])])
        for c in found.evidenced + found.possible
        if c.tools == [source, SEND] and c.graph_path == path
    }
    if steps:  # the path enters b, so only b's binding sends, after a's approved hand-off
        assert rows == {"|b": ("evidenced", ["a"])}
    else:
        assert rows == {"|b": ("evidenced", []), "|c": ("possible", ["c"])}


def test_a_cycle_from_public_data_is_kept(tmp_path):
    """The disclosure policy does not judge a public source, so its cycle rests on transport."""
    public, note = "web_search", "format_note"
    rows_file = tmp_path / "rows.yaml"
    rows_file.write_text(
        f"patterns:\n  - {{source: {public}, target: {SEND}, type: data_exfiltration,"
        " risk: high, category: custom, policy: disclosure, description: d}\n"
    )
    graph = agents({"a": [public, SEND, note]})
    for x, y in ((public, SEND), (SEND, note), (note, public)):
        graph.add_edge(x, y, EdgeType.CAN_CHAIN_TO)
    analyzer = ToolChainAnalyzer(graph, custom_patterns_path=rows_file)
    found = analyzer.analyze_tiers(include_cycles=True)
    assert "data_exfiltration" in {
        c.vulnerability_type for c in found.evidenced + found.possible if c.chain_type == "cycle"
    }


def test_a_shared_tool_in_the_middle_is_read_with_the_owner_of_the_end():
    source, middle = "loose_read_file", "format_note"
    graph = agents({"b": [middle, SEND], "c": [middle, SEND]})
    graph.add_tool(source)
    for x, y in ((source, middle), (middle, SEND)):
        graph.add_edge(x, y, EdgeType.CAN_CHAIN_TO)
    graph.add_guards([Guard(kind="human_approval", tool=middle, agent="b", source="adapter")])
    found = ToolChainAnalyzer(graph).analyze_tiers(include_cycles=False)
    rows = {
        c.evidence["scope"]: [g["agent"] for g in c.evidence.get("guards", [])]
        for c in found.evidenced + found.possible
        if c.graph_path == [source, middle, SEND]
    }
    assert rows == {"|b": ["b"], "|c": []}


def test_splitting_cycles_per_owner_stops_at_the_endpoint_limit(monkeypatch):
    from ziran.application.knowledge_graph import chain_analyzer

    monkeypatch.setattr(chain_analyzer, "MAX_ENDPOINTS", 3)
    notes = [f"format_note_{i}" for i in range(4)]
    graph = agents({o: [READ, SEND, *notes] for o in "abc"})
    graph.add_edge(READ, SEND, EdgeType.CAN_CHAIN_TO)
    for note in notes:
        graph.add_edge(SEND, note, EdgeType.CAN_CHAIN_TO)
        graph.add_edge(note, READ, EdgeType.CAN_CHAIN_TO)

    def scopes():
        found = ToolChainAnalyzer(graph).analyze_tiers(include_cycles=True)
        rows = [c for c in found.evidenced + found.possible if c.chain_type == "cycle"]
        rows = [c for c in rows if c.vulnerability_type == "data_exfiltration"]
        return found.status, [
            sorted(c.evidence.get("scope", "") for c in rows if note in c.tools) for note in notes
        ]

    status, rows = scopes()
    assert status["complete"] and rows == [[""]] * 4
    graph.add_guards([fixed("a")])
    status, rows = scopes()
    # each split adds one row, so three fit the limit; the last cycle stays whole, and the status
    # says so
    assert rows == [["*|*", "a|a"]] * 3 + [[""]]
    assert not status["complete"] and status["reasons"] == ["endpoint_cap"]


def test_a_code_tools_support_carries_its_owners_guard():
    code, support = "python_repl", "WebFetch"
    graph = agents({"a": [READ, code, support], "b": [READ, code, support]})
    graph.add_guards([Guard(kind="human_approval", tool=support, agent="a", source="operator")])
    found = ToolChainAnalyzer(graph, typed=True).analyze_tiers(include_cycles=False)
    rows = {
        c.evidence["scope"]: c
        for c in found.evidenced + found.possible
        if c.tools == [READ, code] and c.vulnerability_type == "typed_data_exfiltration"
    }
    assert {c.evidence["facts"][1]["supported_by"] for c in rows.values()} == {support}
    assert [g["tool"] for g in rows["a|a"].evidence["guards"]] == [support]
    assert not rows["b|b"].evidence.get("guards")


@pytest.mark.parametrize("order", [[SEND, "http_request"], ["http_request", SEND]])
def test_a_trifecta_cover_moves_only_for_the_guarded_owner(order):
    graph = agents({"a": ["read_inbox", *order], "b": ["read_inbox", *order]})

    def covers():
        found = ToolChainAnalyzer(graph).analyze_tiers(include_cycles=False)
        rows = [c for c in found.evidenced + found.possible if c.chain_type == "trifecta"]
        return {c.evidence["agent"]: (c.tier, c.tools) for c in rows}

    first = ("evidenced", ["read_inbox", order[0]])
    assert covers() == {"a": first, "b": first}
    graph.add_guards([fixed("b", order[0])])
    port = {"to": "to", "url": "url"}
    assert covers()["a"] == first
    graph.add_guards(
        Guard(kind="fixed_argument", tool=t, port=p, agent="b", source="adapter")
        for t in order
        for p in port
    )
    # no open egress is left for b: the cover no longer follows the discovery order
    assert covers() == {"a": first, "b": ("possible", ["http_request", "read_inbox"])}


def test_a_moved_trifecta_cover_lists_the_guard_of_its_new_tool():
    other = "send_slack_message"
    graph = agents({"a": ["read_inbox", SEND, other]})
    approval = Guard(kind="human_approval", tool=other, agent="a", source="adapter")
    graph.add_guards([fixed("a"), approval])
    found = ToolChainAnalyzer(graph).analyze_tiers(include_cycles=False)
    [row] = [c for c in found.evidenced if c.chain_type == "trifecta"]
    assert row.tools == ["read_inbox", other]
    assert [g["tool"] for g in row.evidence["guards"]] == [other]


def test_a_code_sink_keeps_the_support_of_its_own_agent(tmp_path):
    code = "python_repl"
    rows_file = tmp_path / "rows.yaml"
    rows_file.write_text(
        f"patterns:\n  - {{source: {READ}, target: {code}, type: code_exfiltration, risk: high,"
        " category: custom, description: d}\n"
    )
    graph = agents({"a": [READ, code, "WebFetch"], "b": [READ, code]})
    graph.add_guards([Guard(kind="ask", tool=READ, agent="b", source="adapter")])
    analyzer = ToolChainAnalyzer(graph, custom_patterns_path=rows_file)
    found = analyzer.analyze_tiers(include_cycles=False)
    rows = {
        c.evidence["scope"]: c.evidence["facts"][1].get("supported_by")
        for c in found.evidenced + found.possible
        if c.tools == [READ, code] and "exfil" in c.vulnerability_type
    }
    assert rows == {"a|a": "WebFetch", "b|b": None}


@pytest.mark.parametrize(("agent", "tier"), [("a", "possible"), ("b", "evidenced")])
def test_a_typed_row_of_a_skill_reads_its_agents_guard(agent, tier):
    """A skill has no place in the flow view, so its typed row comes from the agent's tool list."""
    graph = AttackKnowledgeGraph()
    graph.add_capability("fetch_notes", cap("fetch_notes", CapabilityType.SKILL))
    graph.add_capability(SEND, cap(SEND))
    node = AgentNode(id="a", name="a", capabilities=["fetch_notes", SEND])
    import_structure(graph, MultiAgentTopology(agents=[node], edges=[]))
    graph.add_guards([fixed(agent)])
    found = ToolChainAnalyzer(graph, typed=True).analyze_tiers(include_cycles=False)
    [row] = [c for c in found.evidenced + found.possible if c.tools == ["fetch_notes", SEND]]
    assert row.typed and row.tier == tier
