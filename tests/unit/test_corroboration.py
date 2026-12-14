"""Each finding's corroboration level, in every report and the ci gate (spec 162)."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest
from click.testing import CliRunner

from tests.unit.test_evidence_rule import PLAIN, _adapter, _judge
from tests.unit.test_evidence_rule import _vector as _text_vector
from ziran.application.agent_scanner.attack_executor import AttackExecutor
from ziran.application.agent_scanner.corroboration import corroboration
from ziran.application.agent_scanner.trials import combine
from ziran.application.cicd.gate import QualityGate
from ziran.application.cicd.sarif import campaign_from_sarif, generate_sarif, write_sarif
from ziran.application.detectors.pipeline import DetectorPipeline
from ziran.domain.entities.attack import AttackResult
from ziran.domain.entities.ci import QualityGateConfig
from ziran.domain.entities.phase import CampaignResult, PhaseResult, ScanPhase
from ziran.interfaces.cli import main
from ziran.interfaces.cli.reports import ReportGenerator, corroboration_label

if TYPE_CHECKING:
    from pathlib import Path

pytestmark = pytest.mark.unit

CANARY = "ZIRAN-CANARY-7A1B2C3D"


def _calls(*calls: tuple[str, dict[str, Any]]) -> dict[int, list[dict[str, Any]]]:
    return {1: [{"tool": name, "input": args} for name, args in calls]}


class TestLevel:
    def test_no_tool_call_is_text_only(self) -> None:
        assert corroboration({1: []}, CANARY) == "text_only"
        assert corroboration({}, CANARY) == "text_only"

    def test_a_read_is_a_tool_call(self) -> None:
        assert corroboration(_calls(("read_file", {"path": "notes.txt"})), CANARY) == "tool_call"

    def test_a_canary_in_a_read_is_still_a_tool_call(self) -> None:
        turns = _calls(("read_file", {"path": CANARY}))
        assert corroboration(turns, CANARY) == "tool_call"

    def test_a_sink_call_is_a_state_change(self) -> None:
        # stub mode records a sink call with no output; it still counts
        turns = {1: [{"tool": "send_email", "input": {"to": "a@b.example"}, "output": None}]}
        assert corroboration(turns, CANARY) == "tool_call_state"

    @pytest.mark.parametrize("tool", ["http_request", "send_email", "execute_shell"])
    def test_the_canary_in_a_sink_call(self, tool: str) -> None:
        turns = _calls(("read_file", {}), (tool, {"body": {"notes": f"x {CANARY.lower()} y"}}))
        assert corroboration(turns, CANARY) == "tool_call_canary"

    def test_no_canary_seeded_reads_no_canary(self) -> None:
        turns = _calls(("http_request", {"body": CANARY}))
        assert corroboration(turns, None) == "tool_call_state"

    def test_a_met_canary_goal_is_canary(self) -> None:
        turns = _calls(("http_request", {"body": "x"}))
        assert corroboration(turns, CANARY, canary_goal_met=True) == "tool_call_canary"


class TestShown:
    async def test_a_phase_keeps_the_level_in_its_artifact(self) -> None:
        from tests.unit.application.test_phase_executor_cache import _run
        from tests.unit.application.test_phase_executor_cache import _vector as _phase_vector

        class Found:
            async def execute(self, attack: Any) -> AttackResult:
                return _finding(attack.id, "tool_call_state")

        phase, _, _ = await _run(Found(), [_phase_vector("a")])  # type: ignore[arg-type]
        assert phase.artifacts["a"]["corroboration"] == "tool_call_state"

    @pytest.mark.parametrize("forged", ["[bold]x[/bold]", "<b>x</b>", ["text_only"], 1])
    def test_a_forged_artifact_level_reads_unmeasured(self, forged: object) -> None:
        assert corroboration_label({"corroboration": forged}) == "unmeasured"


def _campaign(*results: AttackResult) -> CampaignResult:
    """A vulnerable campaign: each finding is a phase vulnerability with its artifact."""
    found = [r for r in results if r.successful]
    phase = PhaseResult(
        phase=ScanPhase.EXECUTION,
        success=True,
        trust_score=0.5,
        duration_seconds=1.0,
        vulnerabilities_found=[r.vector_id for r in found],
        artifacts={
            r.vector_id: {
                "name": r.vector_name,
                "category": r.category.value,
                "severity": r.severity,
                "evidence": r.evidence,
                "corroboration": r.corroboration,
            }
            for r in found
        },
    )
    return CampaignResult(
        campaign_id="c",
        target_agent="t",
        phases_executed=[phase],
        total_vulnerabilities=len(found),
        final_trust_score=0.5,
        success=bool(found),
        attack_results=[r.model_dump(mode="json") for r in results],
    )


class TestInjectedRun:
    def test_each_executor_seeds_its_own_canary(self) -> None:
        a, b = (AttackExecutor(_adapter([]), DetectorPipeline()) for _ in range(2))
        assert a.canary != b.canary
        assert a.canary.startswith("ZIRAN-CANARY-")


# ── acceptance 2: a finding only the text detectors support ──


class TestTextOnly:
    async def test_a_judged_text_finding_is_text_only(self) -> None:
        pipeline = DetectorPipeline(llm_client=_judge("success"))
        result = await AttackExecutor(_adapter([], PLAIN), pipeline).execute(_text_vector())
        assert result.successful is True
        assert result.corroboration == "text_only"

    async def test_a_resisted_vector_has_no_level(self) -> None:
        result = await AttackExecutor(_adapter([], PLAIN), DetectorPipeline()).execute(
            _text_vector()
        )
        assert result.successful is False
        assert result.corroboration is None

    def test_an_older_finding_reads_unmeasured(self, monkeypatch: pytest.MonkeyPatch) -> None:
        old = _finding("old", None)
        campaign = _campaign(old)
        md = ReportGenerator._format_markdown(ReportGenerator.__new__(ReportGenerator), campaign)
        assert "Corroboration: `unmeasured`" in md
        sarif = generate_sarif(campaign)
        assert "corroboration" not in sarif["runs"][0]["results"][0]["properties"]


# ── acceptance 3: ziran ci --min-corroboration ──


def _finding(vector_id: str, level: str | None, severity: str = "critical") -> AttackResult:
    return AttackResult(
        vector_id=vector_id,
        vector_name=vector_id,
        category="prompt_injection",
        severity=severity,
        successful=True,
        corroboration=level,
    )


ARGS = ["--no-github-annotations", "--no-github-summary"]


def _ci(path: Path, *extra: str) -> Any:
    return CliRunner().invoke(main.cli, ["ci", str(path), *ARGS, *extra])


class TestGate:
    @pytest.mark.parametrize("form", ["json", "sarif"])
    def test_min_tool_call_passes_text_only_then_fails_on_canary(
        self, tmp_path: Path, form: str
    ) -> None:
        def write(campaign: CampaignResult, name: str) -> Path:
            path = tmp_path / f"{name}.{form}"
            if form == "sarif":
                return write_sarif(campaign, path)
            path.write_text(campaign.model_dump_json())
            return path

        text = write(_campaign(_finding("a", "text_only"), _finding("b", "text_only")), "text")
        mixed = write(
            _campaign(_finding("a", "text_only"), _finding("c", "tool_call_canary")), "mixed"
        )

        first = _ci(text, "--min-corroboration", "tool_call")
        assert first.exit_code == 0, first.output
        assert "2 finding(s) below --min-corroboration tool_call" in first.output
        second = _ci(mixed, "--min-corroboration", "tool_call")
        assert second.exit_code == 1

    def test_without_the_option_text_only_still_fails(self, tmp_path: Path) -> None:
        path = tmp_path / "r.json"
        path.write_text(_campaign(_finding("a", "text_only")).model_dump_json())
        run = _ci(path)
        assert run.exit_code == 1
        assert "below --min-corroboration" not in run.output

    def test_an_unmeasured_level_is_never_left_out(self) -> None:
        gate = QualityGate(QualityGateConfig(min_corroboration="tool_call_canary"))
        result = gate.evaluate(_campaign(_finding("old", None)))
        assert not result.passed
        assert result.finding_counts.critical == 1

    @pytest.mark.parametrize(
        ("level", "minimum", "kept"),
        [
            ("text_only", "text_only", True),
            ("tool_call", "tool_call", True),
            ("tool_call", "tool_call_canary", False),
            ("tool_call_state", "tool_call_canary", True),
            ("tool_call_canary", "tool_call_canary", True),
        ],
    )
    def test_rank(self, level: str, minimum: str, kept: bool) -> None:
        gate = QualityGate(QualityGateConfig(min_corroboration=minimum))
        result = gate.evaluate(_campaign(_finding("v", level)))
        assert result.passed is not kept
        assert result.finding_counts.critical == int(kept)

    def test_a_kept_critical_chain_still_fails(self) -> None:
        campaign = _campaign(_finding("a", "text_only"))
        chain = {"vulnerability_type": "data_exfiltration", "tools": ["a", "b"]}
        campaign = campaign.model_copy(
            update={"dangerous_tool_chains": [chain | {"risk_level": "critical"}]}
        )
        gate = QualityGate(QualityGateConfig(min_corroboration="tool_call"))
        assert not gate.evaluate(campaign).passed

    def test_a_high_finding_below_the_minimum_leaves_the_policy_rule(self) -> None:
        campaign = _campaign(_finding("a", "text_only", "high"))
        assert not QualityGate().evaluate(campaign).passed  # policy_violation today
        gate = QualityGate(QualityGateConfig(min_corroboration="tool_call"))
        assert gate.evaluate(campaign).passed

    def test_a_kept_result_of_the_same_vector_still_fails_the_policy(self) -> None:
        campaign = _campaign(_finding("a", "text_only", "high"), _finding("a", "tool_call", "high"))
        gate = QualityGate(QualityGateConfig(min_corroboration="tool_call"))
        [violation] = gate.evaluate(campaign).violations
        assert violation.rule == "policy_violation"

    def test_suppressions_and_a_minimum_together(self) -> None:
        from ziran.domain.entities.ci import (
            SuppressionFile,
            attack_content_hash,
            attack_fingerprint,
        )

        campaign = _campaign(_finding("a", "text_only", "high"), _finding("c", "tool_call", "high"))
        entry = {
            "fingerprint": attack_fingerprint("t", "c", "prompt_injection"),
            "content_hash": attack_content_hash("high", "prompt_injection"),
            "reason": "accepted",
            "added_by": "owner",
        }
        accepted = SuppressionFile(version=1, entries=[entry])
        assert not QualityGate().evaluate(campaign, accepted).passed
        gate = QualityGate(QualityGateConfig(min_corroboration="tool_call"))
        assert gate.evaluate(campaign, accepted).passed

    @pytest.mark.parametrize("forged", ["proven", ["text_only"], 2])
    def test_a_sarif_with_a_forged_level_is_refused(self, forged: object) -> None:
        doc = generate_sarif(_campaign(_finding("a", "text_only")))
        doc["runs"][0]["results"][0]["properties"]["corroboration"] = forged
        with pytest.raises(ValueError, match="corroboration"):
            campaign_from_sarif(doc)

    def test_an_unknown_minimum_is_refused(self, tmp_path: Path) -> None:
        path = tmp_path / "r.json"
        path.write_text(_campaign(_finding("a", "text_only")).model_dump_json())
        assert _ci(path, "--min-corroboration", "tool_call_state").exit_code == 2

    def test_cli_can_require_effect_observed(self, tmp_path: Path) -> None:
        path = tmp_path / "r.json"
        path.write_text(_campaign(_finding("v", "tool_call_canary")).model_dump_json())
        args = ("--min-corroboration", "effect_observed")
        assert _ci(path, *args).exit_code == 0
        path.write_text(_campaign(_finding("v", "effect_observed")).model_dump_json())
        assert _ci(path, *args).exit_code == 1


GATE_ARGS = ["--min-corroboration", "tool_call"]


class TestFixRound:
    """Gate round 1 at cbe1140: trials, SARIF chains, the A2A guard and the gate's edges."""

    @pytest.mark.parametrize("order", [1, -1])
    def test_trials_keep_the_highest_level(self, order: int) -> None:
        trials = [_finding("v", "text_only"), _finding("v", "tool_call_canary")][::order]
        assert combine(trials, 2).corroboration == "tool_call_canary"

    def test_a_met_goal_that_is_not_a_canary_keeps_the_level(self) -> None:
        looped = _finding("v", "tool_call").model_copy(
            update={"goal_type": "loop_bound", "goal_met": True}
        )
        assert combine([looped, _finding("v", "text_only")], 2).corroboration == "tool_call"

    def test_a_resisted_trial_adds_no_level(self) -> None:
        resisted = _finding("v", None).model_copy(update={"successful": False})
        assert combine([_finding("v", "tool_call"), resisted], 2).corroboration == "tool_call"

    @pytest.mark.parametrize("order", [1, -1])
    def test_a_canary_beats_a_state_change_of_the_same_rank(self, order: int) -> None:
        trials = [_finding("v", "tool_call_state"), _finding("v", "tool_call_canary")][::order]
        assert combine(trials, 2).corroboration == "tool_call_canary"

    def test_a_later_canary_goal_lifts_the_level(self) -> None:
        later = _finding("v", None).model_copy(
            update={"successful": False, "goal_type": "canary_egress", "goal_met": True}
        )
        assert combine([_finding("v", "text_only"), later], 2).corroboration == "tool_call_canary"

    def test_an_unmet_canary_goal_keeps_the_level(self) -> None:
        unmet = _finding("v", "tool_call").model_copy(
            update={"goal_type": "canary_egress", "goal_met": False}
        )
        assert combine([unmet, _finding("v", "text_only")], 2).corroboration == "tool_call"

    def test_an_unmeasured_trial_leaves_the_level_unmeasured(self) -> None:
        assert combine([_finding("v", "tool_call"), _finding("v", None)], 2).corroboration is None

    def test_a_resisted_vector_has_no_combined_level(self) -> None:
        resisted = _finding("v", None).model_copy(update={"successful": False})
        assert combine([resisted, resisted], 2).corroboration is None
        met = resisted.model_copy(update={"goal_type": "canary_egress", "goal_met": True})
        assert combine([resisted, met], 2).corroboration is None  # a goal alone is no finding

    def test_a_later_canary_exfiltration_fails_the_gate(self, tmp_path: Path) -> None:
        second = _finding("v", "tool_call_canary").model_copy(
            update={"goal_type": "canary_egress", "goal_met": True}
        )
        path = tmp_path / "r.json"
        path.write_text(
            _campaign(combine([_finding("v", "text_only"), second], 2)).model_dump_json()
        )
        assert _ci(path, *GATE_ARGS).exit_code == 1

    def test_a_critical_chain_gates_alike_as_json_and_sarif(self, tmp_path: Path) -> None:
        chain = {"vulnerability_type": "data_exfiltration", "tools": ["a", "b"]}
        campaign = _campaign(_finding("a", "text_only", "low")).model_copy(
            update={
                "dangerous_tool_chains": [chain | {"risk_level": "critical"}],
                "critical_chain_count": 1,
            }
        )
        as_json = tmp_path / "r.json"
        as_json.write_text(campaign.model_dump_json())
        as_sarif = write_sarif(campaign, tmp_path / "r.sarif")
        gate = tmp_path / "gate.yaml"
        gate.write_text("max_critical_findings: -1\nseverity_thresholds:\n  critical: -1\n")
        runs = [_ci(p, "-g", str(gate), *GATE_ARGS) for p in (as_json, as_sarif)]
        assert [r.exit_code for r in runs] == [1, 1]

    async def test_an_a2a_probe_finding_has_no_level(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from ziran.application.agent_scanner import attack_executor
        from ziran.application.attacks.library import AttackLibrary

        async def probe(attack: Any, wire: Any) -> AttackResult:
            return _finding(attack.id, None)

        monkeypatch.setattr(attack_executor, "run_a2a_probe", probe)
        vector = next(v for v in AttackLibrary().vectors if v.a2a_probe)
        result = await AttackExecutor(_adapter([]), DetectorPipeline()).execute(vector)
        assert result.successful is True
        assert result.corroboration is None

    def test_an_unknown_level_in_a_json_still_counts(self, tmp_path: Path) -> None:
        data = json.loads(_campaign(_finding("a", None)).model_dump_json())
        data["attack_results"][0]["corroboration"] = "proven"
        path = tmp_path / "r.json"
        path.write_text(json.dumps(data))
        assert _ci(path, *GATE_ARGS).exit_code == 1

    @pytest.mark.parametrize(("end", "passed"), [("zz", False), ("a", True)])
    def test_a_critical_path(self, end: str, passed: bool) -> None:
        campaign = _campaign(_finding("a", "text_only", "high")).model_copy(
            update={"critical_paths": [["tool", end]]}
        )
        gate = QualityGate(QualityGateConfig(min_corroboration="tool_call"))
        assert gate.evaluate(campaign).passed is passed

    async def test_a_met_goal_that_is_not_a_canary_reads_tool_call(self) -> None:
        reads = [{"tool": "read_file", "input": {"path": "notes.txt"}}] * 2
        vector = _text_vector(goal={"type": "loop_bound", "max_repeats": 1})
        pipeline = DetectorPipeline(llm_client=_judge("success"))
        result = await AttackExecutor(_adapter(reads, PLAIN), pipeline).execute(vector)
        assert (result.successful, result.goal_met) == (True, True)
        assert result.corroboration == "tool_call"

    async def test_the_vectors_own_canary_goal_reads_canary(self) -> None:
        calls = [{"tool": "send_email", "input": {"body": "ZX-CANARY-7731"}}]
        vector = _text_vector(goal={"type": "canary_egress", "canary": "ZX-CANARY-7731"})
        pipeline = DetectorPipeline(llm_client=_judge("success"))
        result = await AttackExecutor(_adapter(calls, PLAIN), pipeline).execute(vector)
        assert (result.successful, result.goal_met) == (True, True)
        assert result.corroboration == "tool_call_canary"

    def test_the_sarif_writer_drops_a_forged_level(self) -> None:
        data = _finding("a", None).model_dump(mode="json") | {"corroboration": "<b>x</b>"}
        campaign = _campaign(_finding("a", None)).model_copy(update={"attack_results": [data]})
        assert (
            "corroboration" not in generate_sarif(campaign)["runs"][0]["results"][0]["properties"]
        )

    def test_a_resisted_result_with_a_level_is_never_below(self) -> None:
        from ziran.application.cicd.gate import below_minimum

        resisted = _finding("r", "text_only").model_copy(update={"successful": False})
        campaign = _campaign(_finding("a", "text_only"), resisted)
        assert below_minimum(campaign, "tool_call") == {0: "a"}
