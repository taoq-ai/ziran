"""Every dangerous chain in the scan SARIF (spec 092)."""

from __future__ import annotations

import json
import time
from datetime import date
from typing import TYPE_CHECKING, Any

import pytest

from tests.conftest import MockAgentAdapter
from tests.unit.test_cicd_suppressions import _attack, _campaign, _chain, _entry
from tests.unit.test_trifecta import READER, _cap, _result, _scan_topology
from ziran.application.agent_scanner.structure_import import import_adapter_structure
from ziran.application.cicd.gate import QualityGate
from ziran.application.cicd.sarif import generate_sarif
from ziran.application.knowledge_graph.chain_analyzer import CHAIN_RULE_ID, ToolChainAnalyzer
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.application.knowledge_graph.trifecta import DELEGATED_RULE_ID, RULE_ID
from ziran.domain.entities.ci import SuppressionFile

if TYPE_CHECKING:
    from ziran.domain.entities.phase import CampaignResult


def _rows(doc: dict[str, Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = doc["runs"][0]["results"]
    return rows


def _rules(doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {r["id"]: r for r in doc["runs"][0]["tool"]["driver"]["rules"]}


def _gate(result: CampaignResult, *entries: Any) -> Any:
    return QualityGate().evaluate(result, SuppressionFile(version=1, entries=list(entries)))


@pytest.mark.unit
class TestChainRules:
    async def test_delegated_trifecta_under_its_own_rule(self) -> None:
        chains = await _scan_topology(READER, [("reader", "mailer")])
        doc = generate_sarif(_result([c.model_dump(mode="json") for c in chains]))
        (row,) = [r for r in _rows(doc) if r["ruleId"] == DELEGATED_RULE_ID]
        assert row["level"] == "error"
        assert row["properties"]["agent"] == "reader"
        assert row["properties"]["agents"] == ["reader", "mailer"]
        assert row["properties"]["tools"] == ["tool_read_inbox", "tool_send_email"]
        assert row["properties"]["vulnerability_type"] == "lethal_trifecta_delegated"
        assert "tool_send_email" in row["message"]["text"]
        rule = _rules(doc)[DELEGATED_RULE_ID]
        assert rule["properties"]["security-severity"] == "9.0"
        assert rule["fullDescription"]["text"] == (
            "An agent and the agents it delegates to read private data, "
            "see untrusted content and can send data out"
        )
        assert not [r for r in _rows(doc) if r["ruleId"] == RULE_ID]
        assert "suppressions" not in row

    @pytest.mark.parametrize(
        ("risk", "level"),
        [("critical", "error"), ("high", "error"), ("medium", "warning"), ("low", "note")],
    )
    def test_pair_chain_with_its_level(self, risk: str, level: str) -> None:
        doc = generate_sarif(_campaign(chains=[_chain(risk_level=risk)]))
        (row,) = _rows(doc)
        assert (row["ruleId"], row["level"]) == (CHAIN_RULE_ID, level)
        assert row["properties"] == {
            "tier": "evidenced",
            "tools": ["read_file", "http_request"],
            "vulnerability_type": "data_exfiltration",
            "severity": risk,
        }
        assert row["message"]["text"] == "data_exfiltration: read_file -> http_request"
        assert list(_rules(doc)) == [CHAIN_RULE_ID]

    def test_shared_rule_takes_the_highest_risk(self) -> None:
        chains = [_chain(risk_level="low"), _chain(("a", "b"), "high", "rce"), _chain(("c", "d"))]
        doc = generate_sarif(_campaign(chains=chains))
        assert [r["level"] for r in _rows(doc)] == ["note", "error", "error"]
        rule = _rules(doc)[CHAIN_RULE_ID]
        assert rule["defaultConfiguration"] == {"level": "error"}
        assert rule["properties"]["security-severity"] == "9.0"

    def test_a_lower_risk_after_a_higher_one_does_not_lower_the_rule(self) -> None:
        chains = [_chain(risk_level="critical"), _chain(("a", "b"), risk_level="low")]
        rule = _rules(generate_sarif(_campaign(chains=chains)))[CHAIN_RULE_ID]
        assert rule["defaultConfiguration"] == {"level": "error"}
        assert rule["properties"]["security-severity"] == "9.0"

    @pytest.mark.parametrize("risk", ["info", "", "severe"])
    def test_unknown_risk_is_a_warning(self, risk: str) -> None:
        doc = generate_sarif(_campaign(chains=[_chain(risk_level=risk)]))
        (row,) = _rows(doc)
        assert row["level"] == "warning"
        rule = _rules(doc)[CHAIN_RULE_ID]
        assert rule["defaultConfiguration"] == {"level": "warning"}
        assert rule["properties"]["security-severity"] == "5.0"

    def test_every_chain_has_its_own_fingerprint(self) -> None:
        trifecta = {
            "tools": ["x"],
            "risk_level": "critical",
            "vulnerability_type": "lethal_trifecta",
        }
        chains = [
            _chain(),
            _chain(("read_file", "send_email")),
            _chain(vulnerability_type="rce"),
            trifecta | {"evidence": {"agent": "a1"}},
            trifecta | {"evidence": {"agent": "a2"}},
        ]
        rows = _rows(generate_sarif(_campaign(chains=chains)))
        prints = [r["partialFingerprints"]["ziranChain/v1"] for r in rows]
        assert len(set(prints)) == len(chains)
        again = _rows(generate_sarif(_campaign(chains=chains)))
        assert prints == [r["partialFingerprints"]["ziranChain/v1"] for r in again]

    def test_promotion_changes_a_dismissed_chains_fingerprint(self) -> None:
        before = _campaign()
        before.possible_tool_chains = [_chain() | {"tier": "possible"}]
        (dismissed,) = _rows(generate_sarif(before))
        (promoted,) = _rows(generate_sarif(_campaign(chains=[_chain() | {"tier": "evidenced"}])))
        assert (
            dismissed["partialFingerprints"]["ziranChain/v1"]
            != promoted["partialFingerprints"]["ziranChain/v1"]
        )

    def test_membership_changes_the_fingerprint_with_the_same_displayed_tools(self) -> None:
        result = _campaign()
        result.possible_tool_chains = [
            _chain(vulnerability_type="incomplete_inventory")
            | {"tier": "possible", "evidence": {"member_digest": digest}}
            for digest in ("sha256:abc", "sha256:def")
        ]
        first, second = _rows(generate_sarif(result))
        assert first["partialFingerprints"] != second["partialFingerprints"]

    def test_evidenced_membership_changes_the_fingerprint(self) -> None:
        chains = [
            _chain(vulnerability_type="incomplete_inventory")
            | {"tier": "evidenced", "evidence": {"member_digest": digest}}
            for digest in ("sha256:abc", "sha256:def")
        ]
        first, second = _rows(generate_sarif(_campaign(chains=chains)))
        assert first["partialFingerprints"] != second["partialFingerprints"]

    def test_tier_is_in_the_fingerprint_with_the_same_membership(self) -> None:
        chain = _chain(vulnerability_type="incomplete_inventory")
        member = {"evidence": {"member_digest": "sha256:abc"}}
        possible = _campaign()
        possible.possible_tool_chains = [chain | {"tier": "possible"} | member]
        (dismissed,) = _rows(generate_sarif(possible))
        evidenced = _campaign(chains=[chain | {"tier": "evidenced"} | member])
        (promoted,) = _rows(generate_sarif(evidenced))
        assert (
            dismissed["partialFingerprints"]["ziranChain/v1"]
            != promoted["partialFingerprints"]["ziranChain/v1"]
        )

    def test_hostile_tool_names_survive_json(self) -> None:
        name = 'x"\n::error::<b>'
        doc = generate_sarif(_campaign(chains=[_chain((name, "http_request"))]))
        (row,) = _rows(json.loads(json.dumps(doc)))
        assert row["properties"]["tools"][0] == name


@pytest.mark.unit
class TestChainSuppressions:
    def _two(self) -> CampaignResult:
        return _campaign(chains=[_chain(), _chain(("read_file", "send_email"))])

    def test_only_the_suppressed_chain_carries_suppressions(self) -> None:
        r = self._two()
        first = QualityGate._findings(r)[0]
        rows = _rows(generate_sarif(r, _gate(r, _entry(first))))
        assert rows[0]["suppressions"] == [{"kind": "external", "justification": "accepted risk"}]
        assert "suppressions" not in rows[1]

    def test_unmatched_or_expired_entry_suppresses_nothing(self) -> None:
        r = self._two()
        first = QualityGate._findings(r)[0]
        entries = [
            _entry(first, content_hash="0" * 64),
            _entry(first, expires=date(2000, 1, 1)),
        ]
        gate = _gate(r, *entries)
        assert not gate.passed
        assert all("suppressions" not in row for row in _rows(generate_sarif(r, gate)))

    def test_suppressed_attack_at_the_same_index_leaves_the_chain(self) -> None:
        r = _campaign(attacks=[_attack()], chains=[_chain()])
        attack = QualityGate._findings(r)[0]
        gate = _gate(r, _entry(attack))
        assert gate.suppressed_attacks() == {0: "accepted risk"}
        attack_row, chain_row = _rows(generate_sarif(r, gate))
        assert "suppressions" in attack_row
        assert chain_row["ruleId"] == CHAIN_RULE_ID and "suppressions" not in chain_row


@pytest.mark.unit
async def test_hundred_flat_tools_one_result_per_chain() -> None:
    caps = [_cap(f"{kind}_{i}") for kind in ("read_file", "http_request") for i in range(50)]
    graph = AttackKnowledgeGraph()
    for c in caps:
        graph.add_capability(c.id, c)
    await import_adapter_structure(MockAgentAdapter(), graph, caps)
    chains = [c.model_dump(mode="json") for c in ToolChainAnalyzer(graph).analyze()]
    result = _result(chains)
    start = time.perf_counter()
    doc = generate_sarif(result, QualityGate().evaluate(result))
    elapsed = time.perf_counter() - start
    rows = _rows(doc)
    assert len(chains) >= 2_500
    assert len(rows) == len(chains)
    assert elapsed < 2.0
    per_row = len(json.dumps(doc)) / len(rows)
    assert per_row < 1_000  # linear: each result costs a bounded few hundred bytes


@pytest.mark.unit
def test_possible_rule():
    r = _campaign()
    r.possible_tool_chains = [_chain(vulnerability_type="lethal_trifecta") | {"tier": "possible"}]
    doc = generate_sarif(r)
    assert _rows(doc)[0]["level"] == "note"
    assert _rules(doc)["LT001"]["defaultConfiguration"]["level"] == "note"
    r.dangerous_tool_chains = [_chain(vulnerability_type="lethal_trifecta")]
    assert _rules(generate_sarif(r))["LT001"]["defaultConfiguration"]["level"] == "error"


@pytest.mark.unit
@pytest.mark.parametrize("reverse", [False, True])
def test_order_independent_lt(reverse):
    from ziran.application.cicd.sarif import _chain_result

    rules = {}
    e = _chain(vulnerability_type="lethal_trifecta", risk_level="medium")
    p = _chain(vulnerability_type="lethal_trifecta") | {"tier": "possible"}
    for c in [e, p] if reverse else [p, e]:
        _chain_result(c, rules)
    assert rules["LT001"]["properties"]["security-severity"] == "5.0"
    assert rules["LT001"]["defaultConfiguration"]["level"] == "warning"


SENTINEL = "zz-sentinel-184"


def _sentinel_replay() -> tuple[dict[str, Any], Any]:
    """A chain blocked by a deny whose every text field holds the sentinel (spec 184 FR-012)."""
    from ziran.application.agent_scanner.marker_replay import evaluate_chains
    from ziran.domain.entities.capability import chain_key
    from ziran.domain.entities.guard import Guard, GuardScope

    guard = Guard(
        kind="deny",
        tool="http_request",
        scope=GuardScope(hosts=("*",)),
        rule=f"rule {SENTINEL}",
        file=f"/{SENTINEL}/settings.json",
        source="operator",
    )
    chain = {
        **_chain(),
        "evidence": {
            "sink_ports": [
                {"name": "/url", "argument": "url", "kind": "destination", "controllable": "yes"},
            ],
            "guards": [guard.model_dump(mode="json")],
            "flow": [
                {"key": "a", "kind": "out_port", "node": "read_file", "owner": ""},
                {"key": "b", "kind": "in_port", "node": "http_request", "owner": ""},
            ],
            "arguments": {"url": f"https://{SENTINEL}.example/"},
        },
    }
    outcome = evaluate_chains([chain], (guard,), None)[chain_key(chain)]
    return chain, outcome


@pytest.mark.unit
class TestReplayInReports:
    def test_sarif_carries_the_allow_listed_replay_and_no_sentinel(self) -> None:
        from ziran.application.agent_scanner.replay_view import PUBLIC_FIELDS, describe

        chain, outcome = _sentinel_replay()
        assert outcome.status == "blocked"
        chain["replay"] = outcome.model_dump(mode="json")
        doc = generate_sarif(_campaign(chains=[chain]))
        (row,) = _rows(doc)
        replay = row["properties"]["replay"]
        assert set(replay) <= PUBLIC_FIELDS and "snapshot" not in replay
        assert (replay["status"], replay["guard_index"], replay["guard_kind"]) == (
            "blocked",
            0,
            "deny",
        )
        assert replay["binding"] == {"destination": "url"}
        assert SENTINEL not in json.dumps(replay) + describe(outcome)
        assert SENTINEL not in json.dumps(outcome.model_dump(mode="json"))

    def test_summary_counts_chains_not_attacked(self) -> None:
        from ziran.application.agent_scanner.replay_view import public, replay_lines

        _, blocked = _sentinel_replay()
        attacked = blocked.model_copy(update={"attacked": True})
        rows = [
            {"key": "data_exfiltration!!!read_file!http_request", "outcome": public(blocked)},
            {"key": "x!!!a!b", "outcome": public(attacked)},
        ]
        lines = replay_lines({"chain_replay": rows})
        assert lines[0] == "Chain replay: 1 chain(s) not attacked because of a replay"
        assert lines[1].startswith("read_file → http_request (data_exfiltration): replay: blocked")
        assert "attacked on request" in lines[2]
        assert replay_lines({}) == []

    def test_incomplete_analysis_never_says_nothing_blocked(self) -> None:
        from ziran.application.agent_scanner.replay_view import replay_lines

        rows = [
            {"key": "x!!!a!b", "outcome": {"status": "unrestricted", "mode": "guard_evaluation"}}
        ]
        assert replay_lines({"chain_replay": rows})[0] == "Chain replay: no chain blocked"
        incomplete = replay_lines({"chain_replay": rows, "chain_analysis": {"complete": False}})
        assert "no chain blocked" not in " ".join(incomplete)
        assert "incomplete" in incomplete[0]

    def test_markdown_and_html_show_the_replay(self, tmp_path: Any) -> None:
        from ziran.application.agent_scanner.replay_view import public
        from ziran.interfaces.cli.html_report import build_html_report
        from ziran.interfaces.cli.reports import ReportGenerator

        _, blocked = _sentinel_replay()
        result = _campaign(chains=[_chain()])
        result.metadata["chain_replay"] = [
            {"key": "data_exfiltration!!!read_file!http_request", "outcome": public(blocked)}
        ]
        result.metadata["denied_tools"] = [{"tool": "Bash", "guard_index": 2, "guard_kind": "deny"}]
        markdown = ReportGenerator(tmp_path).save_markdown(result).read_text()
        assert "## Chain replay" in markdown and "not attacked because of a replay" in markdown
        assert r"Denied tools\: Bash \(deny \#2\)" in markdown
        html = build_html_report(result.model_dump(mode="json"), {})
        assert "not attacked because of a replay" in html and "Denied tools" in html


INFORMED = {
    "a": 0.31,
    "b": 1.69,
    "informed": True,
    "shape": "end_to_end",
    "model_version": "2026.12-1",
    "artifact_sha256": "f" * 64,
    "protocol": "library-user-turn-v1",
    "stages": {},
    "fallback": None,
}


@pytest.mark.unit
class TestExploitPriorInSarif:
    """Spec 183, US4: the prior on scan chain findings of both tiers; the rules unchanged."""

    def test_both_tiers_carry_the_prior(self) -> None:
        r = _campaign(chains=[_chain() | {"exploit_prior": INFORMED}])
        r.possible_tool_chains = [
            _chain(vulnerability_type="lethal_trifecta")
            | {"tier": "possible", "exploit_prior": INFORMED | {"informed": False}}
        ]
        r.metadata["prior_snapshots"] = [{"chain_key": "SNAPSHOT-KEY"}]
        doc = generate_sarif(r)
        rows = _rows(doc)
        assert [row["properties"]["exploit_prior"]["a"] for row in rows] == [0.31, 0.31]
        assert [row["ruleId"] for row in rows] == [CHAIN_RULE_ID, RULE_ID]
        assert "SNAPSHOT-KEY" not in json.dumps(doc)
        # the scan SARIF never reads the attempt (spec 163): no confirmation label here
        assert all("unconfirmed" not in row["properties"] for row in rows)

    def test_an_older_result_without_a_prior_is_unchanged(self) -> None:
        (row,) = _rows(generate_sarif(_campaign(chains=[_chain()])))
        assert "exploit_prior" not in row["properties"]
