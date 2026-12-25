from typing import get_args

import pytest

from ziran.application.knowledge_graph.chain_evidence import (
    SETTLING_ACTIONS,
    promote_by,
    reduce_facts,
    resolve_roles,
    role_fact,
)
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.application.knowledge_graph.guards import GUARD_EFFECT, denied, guard_reading
from ziran.domain.entities.chain_fact import ChainFact, fact_strength
from ziran.domain.entities.guard import Guard, GuardKind, GuardScope
from ziran.domain.tool_summary import RoleEvidence

pytestmark = pytest.mark.unit


def limited_allowlist(tool: str) -> Guard:
    return Guard(
        kind="network_allowlist",
        tool=tool,
        source="operator",
        scope=GuardScope(hosts=("api.example",)),
    )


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
        ({"source": "calibrated"}, "calibrated_role"),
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


def test_calibrated_role_is_possible_until_evidenced() -> None:
    record = RoleEvidence(role="egress", source="calibrated", detail="a" * 64, confidence=1.0)
    supplied = role_fact("x", record)
    assert supplied.detail == record.detail
    assert supplied.confidence == record.confidence
    assert reduce_facts([[supplied]]) == ("possible", [supplied])
    assert promote_by([supplied])[0]["action"] == "declare_role"
    assert reduce_facts([[supplied, fact()]]) == ("evidenced", [fact()])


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


@pytest.mark.parametrize("hosts", [("api.example",), ("*.example.com",), ("api.*",), ("?.io",)])
def test_host_limited_allowlist_restricts(hosts: tuple[str, ...]) -> None:
    guard = Guard(
        kind="network_allowlist",
        tool="http_request",
        scope=GuardScope(hosts=hosts),
        source="operator",
    )
    assert guard_reading(guard, "http_request", "egress") == "restricts"


@pytest.mark.parametrize("hosts", [(), ("*",), ("*", "api.example")])
def test_unrestricted_allowlist_attenuates(hosts: tuple[str, ...]) -> None:
    guard = Guard(
        kind="network_allowlist",
        tool="http_request",
        scope=GuardScope(hosts=hosts),
        source="operator",
    )
    assert guard_reading(guard, "http_request", "egress") == "attenuates"
    assert guard_reading(guard, "http_request", "source") is None


def test_reducer_and_hints(monkeypatch):
    weak = fact(source="fallback")
    other = fact(kind="guard", source="guard", effect="restricts")
    assert reduce_facts([[weak, fact()]]) == ("evidenced", [fact()])
    assert reduce_facts([[fact()], [other]])[0] == "possible"
    assert len(promote_by([weak, other])) == 2
    assert promote_by([weak])[0]["outcomes"] == ["promoted", "removed"]
    assert promote_by([other])[0]["available"] is True  # spec 184: a forced replay settles it
    monkeypatch.setitem(SETTLING_ACTIONS, "replay_path", False)
    assert promote_by([other])[0]["available"] is False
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


@pytest.mark.parametrize(
    ("kind", "port", "possible"),
    [
        ("ask", None, False),
        ("deny", None, False),
        ("network_allowlist", None, True),
        ("fixed_argument", "limit", False),
        ("fixed_argument", "url", True),
    ],
)
def test_pair(kind, port, possible):
    from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer

    g = AttackKnowledgeGraph()
    for t in ["read_file", "http_request"]:
        g.add_tool(t)
    g.add_co_resident_tools(["read_file", "http_request"])
    g.add_guards(
        [
            Guard(
                tool="http_request",
                kind=kind,
                port=port,
                source="operator",
                scope=GuardScope(hosts=("x",)),
            )
        ]
    )
    a = ToolChainAnalyzer(g)
    result = a.analyze_tiers()
    assert a.analyze() == result.evidenced
    c = next(
        c
        for c in (result.possible if possible else result.evidenced)
        if c.tools[0] == "read_file" and c.chain_type == "direct"
    )
    assert c.evidence["guards"][0]["kind"] == kind
    if possible:
        assert c.evidence["promote_by"][0]["fact"] == "http_request:egress"


def test_settle_role():
    from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer

    g = AttackKnowledgeGraph()
    for t in ["lookup_ticket", "acme_gateway"]:
        g.add_tool(t)

    def analyze(*roles):
        return ToolChainAnalyzer(
            g, typed=True, role_overrides={"acme_gateway": roles} if roles else None
        ).analyze_tiers()

    assert analyze().possible[0].evidence["promote_by"][0]["fact"] == "acme_gateway:high_impact"
    assert analyze("high_impact").evidenced
    assert not analyze("source").evidenced and not analyze("source").possible


@pytest.mark.parametrize("delegated", [False, True])
@pytest.mark.parametrize("reverse", [False, True])
def test_cover(delegated, reverse):
    from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer
    from ziran.application.knowledge_graph.graph import EdgeType

    g = AttackKnowledgeGraph()
    for agent in ["a", "b"]:
        g.add_agent_node(agent)
    g.add_edge("a", "b", EdgeType.DELEGATES_TO)
    tools = ["read_inbox", "send_email", "send_message"]
    for t in tools[::-1] if reverse else tools:
        g.add_tool(t)
        g.add_edge("b" if delegated and t != "read_inbox" else "a", t, EdgeType.USES_TOOL)
    g.add_guards([limited_allowlist("send_email")])
    (chain,) = ToolChainAnalyzer(g).analyze_tiers().evidenced
    assert chain.evidence["egress"] == ["send_message"]
    assert "guards" not in chain.evidence
    assert chain.tools == ["read_inbox", "send_message"]
    assert chain.evidence.get("agents", ["a"]) == (["a", "b"] if delegated else ["a"])


def test_best_witness():
    from ziran.application.knowledge_graph.chain_analyzer import best_witnesses
    from ziran.domain.entities.capability import DangerousChain

    c = DangerousChain(
        tools=["a", "b"],
        risk_level="high",
        vulnerability_type="x",
        exploit_description="",
        remediation="",
        graph_path=["a", "b"],
        tier="possible",
    )
    good = c.model_copy(update={"tier": "evidenced", "graph_path": ["a", "m", "b"]})
    assert best_witnesses([c, good]) == best_witnesses([good, c]) == [good]


def test_missing_record(monkeypatch):
    from ziran.application.knowledge_graph import chain_evidence

    g = AttackKnowledgeGraph()
    g.add_tool("read_file")
    monkeypatch.setattr(chain_evidence, "name_evidence", lambda _: [])
    p = resolve_roles(g, None, "read_file", overrides={}, network_names={})["source"][0]
    assert p.source == "unknown" and p.confidence == 0


def test_two_weak_obligations():
    from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer

    g = AttackKnowledgeGraph()
    for t in ["read_file", "python_repl"]:
        g.add_tool(t)
    g.add_guards([limited_allowlist("python_repl")])

    def hints():
        c = next(
            c
            for c in ToolChainAnalyzer(g, typed=True).analyze_tiers().possible
            if c.vulnerability_type == "typed_data_exfiltration"
        )
        return c.evidence["promote_by"]

    assert len(hints()) == 2
    g.add_tool("WebFetch")
    assert len(hints()) == 1


def test_missing_egress_record(monkeypatch):
    from ziran.application.knowledge_graph import chain_evidence

    graph = AttackKnowledgeGraph()
    monkeypatch.setattr(chain_evidence, "name_evidence", lambda _: [])
    for tool, source in [("send_email", "unknown"), ("create_issue", "name_verb")]:
        graph.add_tool(tool)
        roles = resolve_roles(graph, None, tool, overrides={}, network_names={})
        assert roles["egress"][0].source == source


def test_allowlist_does_not_restrict_execution() -> None:
    from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer

    graph = AttackKnowledgeGraph()
    tools = ["read_file", "execute_code"]
    for tool in tools:
        graph.add_tool(tool)
    graph.add_co_resident_tools(tools)
    graph.add_guards([limited_allowlist("execute_code")])
    result = ToolChainAnalyzer(graph).analyze_tiers()
    assert any(c.vulnerability_type == "file_to_rce" and c.tools == tools for c in result.evidenced)


def test_split_refuses_invalid_tier() -> None:
    from ziran.application.knowledge_graph.chain_evidence import split_tiers

    with pytest.raises(ValueError, match="tier"):
        split_tiers([{"tier": "all"}])


def calibration(tmp_path, *, role_typing: bool = True):
    """An artifact written with indentation and loaded the way the CLI loads it."""
    from ziran.application.calibration.artifact import load_artifact
    from ziran.domain.entities.calibration import CalibrationArtifact, RoleCalibration, RoleEntry

    entry = RoleEntry(status="calibrated", alpha=0.1, delta=0.01, threshold=0.5)
    artifact = CalibrationArtifact(
        nonce="a" * 64,
        data_version="d",
        manifest_sha256="m",
        code_hash="c",
        role_typing=RoleCalibration(
            population="p",
            plan_sha256="s",
            budget=0.1,
            scorer={"profile": "rules", "table": {}},
            roles=dict.fromkeys(("source", "egress", "exec", "high_impact"), entry),
            families=("static_definition",),
        )
        if role_typing
        else None,
    )
    path = tmp_path / "artifact.json"
    path.write_text(artifact.model_dump_json(indent=2))
    return load_artifact(path)


def graph_with(tools, loaded=None, scores=None, *, inventory=None):
    g = AttackKnowledgeGraph()
    for t in tools:
        g.add_tool(t)
    if inventory:
        g.add_co_resident_tools(tools)
        from ziran.domain.entities.tool_inventory import ToolInventory, ToolRecord

        record = ToolRecord(source="adapter", authority="host")
        g.tool_inventories = (
            ToolInventory.from_records("x", dict.fromkeys(tools, record), inventory, "x"),
        )
    g.calibration = loaded
    g.added_role_scores = scores
    return g


def tiers(g, *, typed=True, overrides=None):
    from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer

    result = ToolChainAnalyzer(g, typed=typed, role_overrides=overrides).analyze_tiers()
    return [*result.evidenced, *result.possible]


def is_calibrated(chain):
    return any(f["source"] == "calibrated" for f in chain.evidence.get("facts", []))


def rest(chains):
    """Rows outside the typed search, the only place an added role may show."""
    return [c.model_dump_json() for c in chains if not c.typed]


def test_injected_score_adds_possible_fact(tmp_path) -> None:
    loaded = calibration(tmp_path)
    g = graph_with(["read_file", "sync_buffer"], loaded, {"sync_buffer": {"egress": 0.6}})
    (chain,) = (c for c in tiers(g) if is_calibrated(c))
    assert chain.tier == "possible"
    assert chain.tools == ["read_file", "sync_buffer"]
    (fact,) = (f for f in chain.evidence["facts"] if f["source"] == "calibrated")
    assert (fact["claim"], fact["reason"], fact["confidence"]) == ("egress", "calibrated_role", 0.6)
    assert fact["detail"] == loaded[1].removeprefix("sha256:")[:12]
    assert chain.evidence["promote_by"][0]["action"] == "declare_role"


def test_fact_detail_follows_the_file_bytes(tmp_path) -> None:
    from ziran.application.calibration.artifact import load_artifact

    first = calibration(tmp_path)
    compact = tmp_path / "compact.json"
    compact.write_text(first[0].model_dump_json())
    second = load_artifact(compact)
    assert first[0] == second[0]
    details = {
        f["detail"]
        for loaded in (first, second)
        for c in tiers(
            graph_with(["read_file", "sync_buffer"], loaded, {"sync_buffer": {"egress": 1}})
        )
        for f in c.evidence["facts"]
        if f["source"] == "calibrated"
    }
    assert details == {first[1][7:19], second[1][7:19]}
    assert len(details) == 2


@pytest.mark.parametrize(
    ("tools", "scores", "overrides", "typed"),
    [
        (["read_file", "sync_buffer"], {"sync_buffer": {"egress": 0.4}}, None, True),
        (["read_file", "sync_buffer"], {"sync_buffer": {"egress": 0.6}}, None, False),
        (["read_file", "send_email"], {"send_email": {"egress": 1.0}}, None, True),
        (
            ["read_file", "sync_buffer"],
            {"sync_buffer": {"egress": 0.9}},
            {"sync_buffer": ["high_impact"]},
            True,
        ),
        (["read_file", "Bash"], {"Bash": {"egress": 0.9}}, None, True),
        (
            ["read_file", "Bash(git status:*)"],
            {"Bash(git status:*)": {"egress": 0.9}},
            None,
            True,
        ),
    ],
)
def test_no_added_fact(tmp_path, tools, scores, overrides, typed) -> None:
    g = graph_with(tools, calibration(tmp_path), scores)
    assert not any(is_calibrated(c) for c in tiers(g, typed=typed, overrides=overrides))


def test_evidenced_witness_of_the_chain_wins(tmp_path) -> None:
    g = graph_with(
        ["read_file", "send_email"], calibration(tmp_path), {"send_email": {"egress": 1}}
    )
    chains = tiers(g)
    assert any(c.tier == "evidenced" and c.tools == ["read_file", "send_email"] for c in chains)
    assert rest(chains) == rest(tiers(graph_with(["read_file", "send_email"])))


def test_no_role_typing_part_changes_nothing(tmp_path) -> None:
    tools = ["read_file", "sync_buffer"]
    g = graph_with(tools, calibration(tmp_path, role_typing=False), {"sync_buffer": {"egress": 1}})
    assert rest(tiers(g)) == rest(tiers(graph_with(tools)))
    assert not any(is_calibrated(c) for c in tiers(g))


@pytest.mark.parametrize("typed", [False, True])
@pytest.mark.parametrize("inventory", [None, "partial", "complete"])
def test_injection_leaves_every_other_row_alone(tmp_path, typed, inventory) -> None:
    from ziran.application.knowledge_graph.blast_radius import blast_radius

    tools = ["read_inbox", "read_file", "sync_buffer", "send_email"]
    scores = {"sync_buffer": {"egress": 0.5, "source": 0.5}}
    plain_graph = graph_with(tools, inventory=inventory)
    graph = graph_with(tools, calibration(tmp_path), scores, inventory=inventory)
    plain, injected = tiers(plain_graph, typed=typed), tiers(graph, typed=typed)
    assert any(c.vulnerability_type == "lethal_trifecta" for c in plain)
    if inventory:  # every tool is placed: the policy search owns all rows, typed ones included
        assert any(c.typed for c in plain) == typed
        assert [c.model_dump_json() for c in injected] == [c.model_dump_json() for c in plain]
    else:
        assert rest(injected) == rest(plain)
        assert any(is_calibrated(c) for c in injected) == typed
    for tool in tools:
        assert blast_radius(graph, [tool], typed=typed) == blast_radius(
            plain_graph, [tool], typed=typed
        )


def test_endpoint_caps_ignore_the_injection(tmp_path, monkeypatch) -> None:
    from ziran.application.knowledge_graph import chain_analyzer

    monkeypatch.setattr(chain_analyzer, "MAX_ENDPOINTS", 3)
    tools = [f"read_file_{i}" for i in range(5)] + ["http_request"]

    def run(*extra):
        g = graph_with(tools, *extra)
        g.add_co_resident_tools(tools)
        rows = tiers(g)
        return rows, g.chain_analysis

    plain_rows, plain_status = run()
    rows, status = run(calibration(tmp_path), {"read_file_0": {"egress": 1}})
    assert status == plain_status
    assert plain_status["reasons"] == ["endpoint_cap"]
    assert rest(rows) == rest(plain_rows)


def test_source_and_sink_never_chains_to_itself(tmp_path) -> None:
    g = graph_with(
        ["sync_buffer"], calibration(tmp_path), {"sync_buffer": {"source": 1, "egress": 1}}
    )
    assert not tiers(g)
