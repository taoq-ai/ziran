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
