from urllib.parse import quote

import pytest

from tests.unit.test_cicd_suppressions import _campaign, _chain, _entry
from ziran.application.cicd.gate import QualityGate
from ziran.domain.entities.ci import SuppressionFile, chain_content_hash

pytestmark = pytest.mark.unit


def test_selection():
    result = _campaign(chains=[_chain(risk_level="low")])
    result.possible_tool_chains = [
        _chain(vulnerability_type="p", risk_level="critical")
        | {"tier": "possible", "graph_path": ["p"]}
    ]
    gate = QualityGate()
    assert gate.evaluate(result).finding_counts.critical == 0
    both = gate.evaluate(result, tier="all")
    assert both.finding_counts.critical == 1
    entries = SuppressionFile(version=1, entries=[_entry(both.findings[1])])
    assert gate.evaluate(result, tier="all", suppressions=entries).suppressed_chains() == {
        1: "accepted risk"
    }
    assert not gate.evaluate(result, suppressions=entries).suppressed_chains()
    result.critical_paths = [["p"]]
    entries.entries.append(_entry(both.findings[0]))
    assert any(
        v.rule == "policy_violation" for v in gate.evaluate(result, entries, tier="all").violations
    )


def test_hash():
    assert (
        len(
            {
                chain_content_hash(["x"], "medium", tier, digest)
                for tier, digest in [("possible", "one"), ("possible", "two"), ("evidenced", None)]
            }
        )
        == 3
    )


@pytest.mark.parametrize("tier", ["evidenced", "all"])
@pytest.mark.parametrize("suppress", [False, True])
def test_weak_policy(tier, suppress):
    from tests.unit.test_cicd_suppressions import _attack
    from ziran.domain.entities.ci import QualityGateConfig

    attack = _attack() | {"corroboration": "text_only"}
    result = _campaign(attacks=[attack], success=True, phase_vulns=[attack["vector_id"]])
    result.possible_tool_chains = [_chain() | {"tier": "possible"}]
    gate = QualityGate(QualityGateConfig(min_corroboration="tool_call"))
    outcome = gate.evaluate(
        result, SuppressionFile(version=1, entries=[]) if suppress else None, tier=tier
    )
    assert not any(v.rule == "policy_violation" for v in outcome.violations)
    assert outcome.finding_counts.critical == int(tier == "all")


def test_invalid_gate_tier() -> None:
    with pytest.raises(ValueError, match="tier"):
        QualityGate().evaluate(_campaign(), tier="All")


def test_inventory_suppression_requires_same_members_and_tier() -> None:
    tools = ["unknown:a:probe"]
    chain = _chain(tools, "medium", "incomplete_inventory")
    possible = chain | {"tier": "possible", "evidence": {"member_digest": "one"}}
    result = _campaign()
    result.possible_tool_chains = [possible]
    gate = QualityGate()
    (finding,) = gate.evaluate(result, tier="all").findings
    expected = chain_content_hash(tools, "medium", "possible", "one")
    entries = SuppressionFile(version=1, entries=[_entry(finding, content_hash=expected)])
    assert gate.evaluate(result, entries, tier="all").suppressed_chains() == {0: "accepted risk"}

    result.possible_tool_chains = [possible | {"evidence": {"member_digest": "two"}}]
    promoted = _campaign(chains=[possible | {"tier": "evidenced"}])
    for changed in (result, promoted):
        outcome = gate.evaluate(changed, entries, tier="all")
        assert not outcome.suppressed_chains()
        assert outcome.findings[0].state == "regressed"
        assert any(v.rule == "suppression_regressed" for v in outcome.violations)


# ── Spec 181: the incomplete status and scope identity (T013) ─────────

INCOMPLETE = {"complete": False, "reasons": ["endpoint_cap"], "dropped": 3}


def test_incomplete_analysis_with_no_findings_fails_ci_and_survives_sarif() -> None:
    from ziran.application.cicd.sarif import campaign_from_sarif, generate_sarif

    result = _campaign()
    assert QualityGate().evaluate(result).status == "passed"
    result.metadata["chain_analysis"] = INCOMPLETE
    outcome = QualityGate().evaluate(result)
    assert [v.rule for v in outcome.violations] == ["chain_analysis_incomplete"]
    assert "3" in outcome.violations[0].message
    sarif = generate_sarif(result)
    assert sarif["runs"][0]["properties"]["ziran"]["metadata"]["chain_analysis"] == INCOMPLETE
    again = campaign_from_sarif(sarif)
    assert [v.rule for v in QualityGate().evaluate(again).violations] == [
        "chain_analysis_incomplete"
    ]


def test_scan_result_records_an_incomplete_analysis(monkeypatch) -> None:
    from tests.unit.application.test_structure_import import _build
    from ziran.application.knowledge_graph import chain_analyzer
    from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph

    def graph() -> AttackKnowledgeGraph:
        g = AttackKnowledgeGraph()
        tools = [f"tool_read_file_{i}" for i in range(3)] + ["tool_http_request"]
        for t in tools:
            g.add_tool(t)
        g.add_co_resident_tools(tools)
        return g

    assert "chain_analysis" not in _build(graph())[0].metadata
    monkeypatch.setattr(chain_analyzer, "MAX_ENDPOINTS", 1)
    result = _build(graph())[0]
    assert result.metadata["chain_analysis"] == {
        "complete": False,
        "reasons": ["endpoint_cap"],
        "dropped": 2,
        "unknown_remainder": False,
    }
    assert any("Chain analysis incomplete" in w for w in result.warnings)


def _scoped(scope: str = "") -> dict:
    chain = _chain()
    if scope:
        chain["evidence"] = {"scope": scope}
    return chain


def test_scope_changes_composition_id_hash_and_sarif_fingerprint_only_when_set() -> None:
    from ziran.application.cicd.gate import _composition_node_id
    from ziran.application.cicd.sarif import _chain_result

    plain, scoped = _scoped(), _scoped("a|b")
    assert _composition_node_id(plain) == "composition::data_exfiltration::read_file->http_request"
    assert _composition_node_id(scoped) == f"{_composition_node_id(plain)}::@a|b"
    [p, s] = QualityGate._findings(_campaign(chains=[plain, scoped]))
    assert p.content_hash == chain_content_hash(plain["tools"], "critical")  # today's value
    assert s.content_hash != p.content_hash
    assert s.fingerprint == p.fingerprint  # chain_fingerprint keys on agent and type
    fp = [_chain_result(c, {})["partialFingerprints"]["ziranChain/v1"] for c in (plain, scoped)]
    assert fp[0] != fp[1]
    import hashlib
    import json

    old = json.dumps(["data_exfiltration", None, plain["tools"]], default=str)
    assert fp[0] == hashlib.sha256(old.encode()).hexdigest()


def test_a_suppression_written_before_spec_181_still_matches() -> None:
    result = _campaign(chains=[_chain()])
    entry = SuppressionFile(
        version=1,
        entries=[
            _entry(QualityGate._findings(result)[0]).model_copy(
                update={
                    "content_hash": chain_content_hash(["read_file", "http_request"], "critical")
                }
            )
        ],
    )
    outcome = QualityGate().evaluate(result, entry)
    assert outcome.suppressed_chains() == {0: "accepted risk"}


def test_chain_key_order_and_identity() -> None:
    import random
    from itertools import pairwise

    from ziran.domain.entities.capability import DangerousChain, chain_key

    rng = random.Random(181)
    alphabet = "ab!/|-."

    def name() -> str:
        return "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 4)))

    rows = []
    for _ in range(500):
        parts = (name(), name(), name(), name(), name())
        chain = {
            "vulnerability_type": parts[0],
            "tools": [parts[3], parts[4]],
            "evidence": {"scope": f"{quote(parts[1], safe='')}|{quote(parts[2], safe='')}"},
        }
        rows.append((tuple(quote(p, safe="") for p in parts), chain_key(chain)))
    rows.sort(key=lambda r: r[0])  # the order of the encoded part tuples
    assert [k for _, k in rows] == sorted(k for _, k in rows)
    for (a, ka), (b, kb) in pairwise(rows):
        assert (a == b) == (ka == kb)

    bare = {"vulnerability_type": "x", "tools": ["r", "s"]}  # a pre-181 result
    named = {**bare, "evidence": {"agent": "a"}}
    assert chain_key(bare) == "x!!!r!s" and chain_key(bare) < chain_key(named)
    model = DangerousChain(
        tools=["r", "s"], risk_level="high", vulnerability_type="x", exploit_description="d"
    )
    assert chain_key(model) == chain_key(bare)
    literal = {**bare, "evidence": {"agent": "a|b"}}
    scoped = {**bare, "evidence": {"scope": "a|b"}}
    assert chain_key(literal) != chain_key(scoped)


def test_sink_ports_argument_is_the_top_level_name_verbatim() -> None:
    from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer
    from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
    from ziran.domain.entities.capability import AgentCapability, CapabilityType
    from ziran.domain.entities.tool_inventory import ToolInventory, ToolRecord

    schema = {
        "type": "object",
        "properties": {
            "to": {"type": "string"},
            "mail/box": {"type": "object", "properties": {"body": {"type": "string"}}},
        },
    }
    graph = AttackKnowledgeGraph()
    for t in ("read_file", "send_email", "http_request"):
        graph.add_capability(t, AgentCapability(id=t, name=t, type=CapabilityType.TOOL))
    graph.add_co_resident_tools(["read_file", "send_email", "http_request"])
    host = dict(source="adapter", authority="host")
    graph.tool_inventories = (
        ToolInventory.from_records(
            "",
            {
                "read_file": ToolRecord(**host),
                "send_email": ToolRecord(**host, input_schema=schema),
                "http_request": ToolRecord(source="adapter"),  # a remote declaration: remainder
            },
            "complete",
            "x",
        ),
    )
    analysis = ToolChainAnalyzer(graph).analyze_tiers(include_cycles=False)
    chains = {
        c.tools[-1]: c for c in [*analysis.evidenced, *analysis.possible] if "flow" in c.evidence
    }
    ports = {p["name"]: p["argument"] for p in chains["send_email"].evidence["sink_ports"]}
    assert ports == {"/mail~1box/body": "mail/box", "/to": "to"}
    assert [p["argument"] for p in chains["http_request"].evidence["sink_ports"]] == [None]
