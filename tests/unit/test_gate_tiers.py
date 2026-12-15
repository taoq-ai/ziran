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
