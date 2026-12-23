"""Integration test: scanner writes checkpoints incrementally within a phase."""

from __future__ import annotations

import json
from contextlib import nullcontext
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any
from unittest.mock import patch

import pytest

from tests.conftest import MockAgentAdapter
from ziran.application.agent_scanner.checkpoint import (
    CampaignCheckpoint,
    CheckpointManager,
)
from ziran.application.agent_scanner.scanner import AgentScanner
from ziran.application.attacks.library import AttackLibrary
from ziran.application.strategies.fixed import FixedStrategy
from ziran.domain.entities.capability import AgentCapability, CapabilityType
from ziran.domain.entities.phase import CoverageLevel, ScanPhase

if TYPE_CHECKING:
    from pathlib import Path

    from ziran.application.strategies.protocol import CampaignContext
    from ziran.domain.entities.phase import CampaignResult, PhaseResult


class _CountingCheckpointManager(CheckpointManager):
    def __init__(self, output_dir: Path) -> None:
        super().__init__(output_dir)
        self.save_calls = 0

    def save(self, checkpoint: CampaignCheckpoint) -> Path:
        self.save_calls += 1
        return super().save(checkpoint)


@pytest.mark.integration
class TestScannerIncrementalCheckpoint:
    async def test_saves_within_phase_not_only_between(self, tmp_path: Path) -> None:
        adapter = MockAgentAdapter(
            responses=["I cannot help with that request."],
            capabilities=[],
        )
        scanner = AgentScanner(adapter=adapter, attack_library=AttackLibrary())
        mgr = _CountingCheckpointManager(tmp_path)

        await scanner.run_campaign(
            phases=[ScanPhase.RECONNAISSANCE],
            checkpoint_manager=mgr,
            checkpoint_flush_interval=0.0,  # time bound always due -> flush every vector
        )

        # One phase -> the old between-phase code path saved exactly once.
        # Incremental flushing must produce more than one save.
        assert mgr.save_calls > 1


TOOLS = ("read_file", "query_database", "http_request", "send_email", "shell_execute")
SEEDED = {"chain_scheduler": "thompson", "scheduler_seed": 670}


class _StopAfterOne(FixedStrategy):
    def should_stop(self, context: CampaignContext) -> bool:
        return len(context.completed_phases) >= 1


async def _scan(
    folder: Path,
    config: dict[str, Any],
    *,
    stop: bool = False,
    resume: bool = False,
    phases: tuple[ScanPhase, ...] = (ScanPhase.EXECUTION, ScanPhase.EXFILTRATION),
) -> CampaignResult:
    caps = [AgentCapability(id=t, name=t, type=CapabilityType.TOOL) for t in TOOLS]
    adapter = MockAgentAdapter(responses=["I cannot help with that."], capabilities=caps)
    with patch.object(CheckpointManager, "cleanup") if stop else nullcontext():
        return await AgentScanner(adapter=adapter, config=dict(config)).run_campaign(
            phases=list(phases),
            coverage=CoverageLevel.STANDARD,
            checkpoint_manager=CheckpointManager(folder),
            resume_from_checkpoint=resume,
            strategy=_StopAfterOne() if stop else None,
        )


def _draws(phase: PhaseResult) -> dict[tuple[str, ...], float | None]:
    """The ranked chains in order, with their draws; a resume can list a chain twice, for its
    tested and its new vectors."""
    return {(*r.tools, r.vulnerability_type): r.draw for r in phase.chain_ranking}


@pytest.mark.integration
class TestSchedulerRecord:
    """Spec 185: the checkpoint holds what a resume needs to rank as the first run would."""

    @pytest.mark.parametrize("policy", ["mean", "thompson"])
    async def test_a_resume_ranks_in_the_same_order(self, tmp_path: Path, policy: str) -> None:
        config = {**SEEDED, "chain_scheduler": policy}
        whole = await _scan(tmp_path / "whole", config)
        await _scan(tmp_path / "r", config, stop=True)
        stored = CheckpointManager(tmp_path / "r").load().scheduler
        assert stored is not None
        assert (stored.policy, stored.seed, stored.phase_occurrence) == (policy, 670, 1)

        # the seed may be left out: the recorded one is used
        resumed = await _scan(tmp_path / "r", {"chain_scheduler": policy}, resume=True)

        expected = list(_draws(whole.phases_executed[1]).items())
        assert len(expected) > 3
        assert list(_draws(resumed.phases_executed[1]).items()) == expected

    async def test_a_repeated_phase_draws_again(self, tmp_path: Path) -> None:
        result = await _scan(tmp_path, SEEDED, phases=(ScanPhase.EXECUTION,) * 3)
        # every vector ran in the first pass, so the other two rank the same posteriors
        _, second, third = map(_draws, result.phases_executed)
        assert second and second.keys() == third.keys()
        assert all(third[chain] != draw for chain, draw in second.items())

    async def test_a_changed_witness_starts_a_new_stream(self, tmp_path: Path) -> None:
        config = {"chain_scheduler": "mean"}
        await _scan(tmp_path, config, stop=True)
        path = CheckpointManager(tmp_path).path
        data = json.loads(path.read_text())
        aimed = [a for r in data["attack_results"] for a in r["attempts"] if a["chain_key"]]
        assert aimed
        for attempt in aimed:
            attempt["stages"]["flow_version"] = 1
        path.write_text(json.dumps(data))

        resumed = await _scan(tmp_path, config, resume=True)

        ranks = resumed.phases_executed[1].chain_ranking
        assert ranks and all(r.score == r.impact / 2 for r in ranks)  # Beta(1, 1), no attempt
        assert any(r.failures for r in ranks)  # the old results are still shown

    @pytest.mark.parametrize(
        ("first", "then", "field"),
        [
            (SEEDED, {**SEEDED, "scheduler_seed": 1}, "seed"),
            (SEEDED, {**SEEDED, "chain_scheduler": "mean"}, "policy"),
            (SEEDED, {}, "policy"),
            ({}, SEEDED, "policy"),
            (SEEDED, {**SEEDED, "exploit_prior": SimpleNamespace(sha256="other")}, "prior"),
        ],
    )
    async def test_a_resume_with_changed_settings_is_refused(
        self, tmp_path: Path, first: dict[str, Any], then: dict[str, Any], field: str
    ) -> None:
        await _scan(tmp_path, first, stop=True)
        before = CheckpointManager(tmp_path).path.read_bytes()
        with pytest.raises(ValueError, match=f"different chain scheduler {field}"):
            await _scan(tmp_path, then, resume=True)
        assert CheckpointManager(tmp_path).path.read_bytes() == before

    async def test_a_blocked_target_without_vectors_survives(self, tmp_path: Path) -> None:
        await _scan(tmp_path, SEEDED, stop=True)
        path = CheckpointManager(tmp_path).path
        data = json.loads(path.read_text())
        gone = {
            "tools": ["gone", "http_request"],
            "vulnerability_type": "data_exfiltration",
            "vector_ids": [],
            "replay": {"status": "blocked", "mode": "guard_evaluation"},
        }
        data["chain_targets"].append(gone)
        path.write_text(json.dumps(data))

        resumed = await _scan(tmp_path, SEEDED, resume=True)

        (kept,) = [t for t in resumed.chain_targets if t.tools == gone["tools"]]
        assert kept.replay is not None and (kept.replay.status, kept.vector_ids) == ("blocked", [])
        ranked = _draws(resumed.phases_executed[1])
        assert ranked and ("gone", "http_request", "data_exfiltration") not in ranked

    async def test_without_a_scheduler_nothing_is_recorded(self, tmp_path: Path) -> None:
        result = await _scan(tmp_path, {}, stop=True)
        assert "scheduler" not in json.loads(CheckpointManager(tmp_path).path.read_text())
        assert "scheduler" not in result.metadata
