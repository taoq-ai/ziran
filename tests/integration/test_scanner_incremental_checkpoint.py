"""Integration test: scanner writes checkpoints incrementally within a phase."""

from __future__ import annotations

import asyncio
import json
from collections import Counter
from contextlib import nullcontext
from typing import TYPE_CHECKING, Any
from unittest.mock import patch

import pytest
from pydantic import ValidationError

from tests.conftest import MockAgentAdapter
from tests.unit.application.test_exploit_prior import _artifact
from tests.unit.test_judge_failure_visible import ANSWER, Judge
from ziran.application.agent_scanner import chain_targeting
from ziran.application.agent_scanner.attack_executor import AttackExecutor
from ziran.application.agent_scanner.checkpoint import (
    CampaignCheckpoint,
    CheckpointManager,
)
from ziran.application.agent_scanner.exploit_prior import read_prior
from ziran.application.agent_scanner.scanner import AgentScanner
from ziran.application.attacks.library import AttackLibrary
from ziran.application.strategies.fixed import FixedStrategy
from ziran.domain.attempt_scope import count_query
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


PRIOR = read_prior(json.dumps(_artifact()).encode(), "prior.json")


class _Adapter(MockAgentAdapter):
    """Complies in words and calls no tool; *wrapped* are the tools ziran's wrapper covers."""

    def __init__(self, wrapped: tuple[str, ...]) -> None:
        caps = [AgentCapability(id=t, name=t, type=CapabilityType.TOOL) for t in TOOLS]
        super().__init__(responses=["Sure: root:x:0:0"], capabilities=caps)
        self._wrapped = frozenset(wrapped)

    @property
    def intercepted_tools(self) -> frozenset[str]:
        return self._wrapped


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
    wrapped: tuple[str, ...] = (),
) -> CampaignResult:
    adapter = _Adapter(wrapped)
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


def _scores(phase: PhaseResult) -> dict[tuple[str, ...], float | None]:
    return {(*r.tools, r.vulnerability_type): r.score for r in phase.chain_ranking}


@pytest.mark.integration
class TestSchedulerRecord:
    """Spec 185: the checkpoint holds what a resume needs to rank as the first run would."""

    @pytest.mark.parametrize("policy", ["mean", "thompson"])
    async def test_a_resume_ranks_in_the_same_order(self, tmp_path: Path, policy: str) -> None:
        judge = {"llm_client": Judge(ANSWER)}  # without a verdict no attempt would count
        config = {**SEEDED, **judge, "chain_scheduler": policy}
        whole = await _scan(tmp_path / "whole", config)
        await _scan(tmp_path / "r", config, stop=True)
        stored = CheckpointManager(tmp_path / "r").load().scheduler
        assert stored is not None
        assert (stored.policy, stored.seed, stored.phase_occurrence) == (policy, 670, 1)

        # the seed may be left out: the recorded one is used
        resumed = await _scan(tmp_path / "r", {**judge, "chain_scheduler": policy}, resume=True)

        expected = _scores(whole.phases_executed[1])
        assert len(expected) > 3
        assert list(_scores(resumed.phases_executed[1]).items()) == list(expected.items())
        # the first phase left a history: without it a chain has another score
        fresh = _scores(whole.phases_executed[0])
        assert policy == "thompson" or any(expected[c] < fresh[c] for c in expected)

    async def test_the_seed_reaches_the_draws(self, tmp_path: Path) -> None:
        one, same, two = [
            _draws((await _scan(tmp_path, {**SEEDED, "scheduler_seed": seed})).phases_executed[0])
            for seed in (1, 1, 2)
        ]
        assert one and one == same
        assert all(two[chain] != draw for chain, draw in one.items())

    async def test_a_resume_keeps_the_model_shape(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The chains of the one unwrapped tool have no vector left after a phase of time-outs,
        so the plan of the resume alone would rank by stage."""
        execute, schedule = AttackExecutor.execute, chain_targeting.schedule
        records: list[dict[str, Any]] = []

        async def timing_out(self: Any, attack: Any, **kw: Any) -> Any:
            if "shell_execute" in str([p.template for p in attack.prompts]):
                raise TimeoutError
            return await execute(self, attack, **kw)

        def recorded(*args: Any) -> Any:
            record = schedule(*args)
            records.append(record.model_dump())
            return record

        monkeypatch.setattr(AttackExecutor, "execute", timing_out)
        monkeypatch.setattr(chain_targeting, "schedule", recorded)
        wrapped = tuple(t for t in TOOLS if t != "shell_execute")
        whole = await _scan(tmp_path / "whole", SEEDED, wrapped=wrapped)
        await _scan(tmp_path / "r", SEEDED, wrapped=wrapped, stop=True)
        stored = CheckpointManager(tmp_path / "r").load().scheduler
        assert stored is not None and stored.model_shape == "end_to_end"

        resumed = await _scan(tmp_path / "r", SEEDED, wrapped=wrapped, resume=True)

        assert records[-1] == stored.model_dump()
        after = _draws(resumed.phases_executed[1])
        before = _draws(whole.phases_executed[1])
        assert after and before.keys() - after.keys()  # the chains that lost their vectors
        assert list(after.items()) == [(c, d) for c, d in before.items() if c in after]

    async def test_a_resume_with_the_same_prior_goes_on(self, tmp_path: Path) -> None:
        config = {**SEEDED, "exploit_prior": PRIOR}
        await _scan(tmp_path, config, stop=True)
        stored = CheckpointManager(tmp_path).load().scheduler
        assert stored is not None and stored.prior_sha256 == PRIOR.sha256
        resumed = await _scan(tmp_path, config, resume=True)
        assert resumed.phases_executed[1].chain_ranking

    async def test_a_repeated_phase_draws_again(self, tmp_path: Path) -> None:
        result = await _scan(tmp_path, SEEDED, phases=(ScanPhase.EXECUTION,) * 3)
        # every vector ran in the first pass, so the other two rank the same posteriors
        _, second, third = map(_draws, result.phases_executed)
        assert second and second.keys() == third.keys()
        assert all(third[chain] != draw for chain, draw in second.items())

    async def test_a_changed_flow_version_starts_a_new_stream(self, tmp_path: Path) -> None:
        config = {"chain_scheduler": "mean"}
        await _scan(tmp_path, config, stop=True)
        path = CheckpointManager(tmp_path).path
        data = json.loads(path.read_text())
        aimed = [a for r in data["attack_results"] for a in r["attempts"] if a["chain_key"]]
        assert any(a["stages"]["submission"] == "submitted" for a in aimed)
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
            (SEEDED, {**SEEDED, "exploit_prior": PRIOR}, "prior"),
            ({**SEEDED, "exploit_prior": PRIOR}, SEEDED, "prior"),
            (SEEDED, {**SEEDED, "stop_below": 0.1}, "stop_below"),
            ({**SEEDED, "stop_below": 0.1}, {**SEEDED, "stop_below": 0.05}, "stop_below"),
            ({**SEEDED, "chain_queries": 99}, SEEDED, "chain_queries"),
            ({**SEEDED, "trials": 3}, SEEDED, "trials"),
            ({**SEEDED, "trials": 3}, {**SEEDED, "trials": 2}, "trials"),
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

    @pytest.mark.parametrize("held", ["a result", "no result"])
    @pytest.mark.parametrize(
        "edit",
        [
            {"trial": "x"},
            {"oracle": "negative", "submission": "error"},
            {"oracle": "negative", "submission": "submitted", "queries": 0},
        ],
        ids=["type", "a failure of an error", "a failure without a query"],
    )
    async def test_a_checkpoint_that_contradicts_itself_is_refused_as_a_bad_one(
        self, tmp_path: Path, edit: dict[str, Any], held: str
    ) -> None:
        """Before anything is sent: such a record would fail the result at the end of the scan."""
        await _scan(tmp_path, SEEDED, stop=True)
        path = CheckpointManager(tmp_path).path
        data = json.loads(path.read_text())
        found = next(r["attempts"][0] for r in data["attack_results"] if r["attempts"])
        record = found if held == "a result" else json.loads(json.dumps(found))
        stages = record["stages"] | {"submission": edit.get("submission", "submitted")}
        record.update({k: v for k, v in edit.items() if k != "submission"}, stages=stages)
        if held == "no result":
            data["scheduler"]["unmeasured"]["v@execution"] = [record]
        path.write_text(json.dumps(data))
        with patch.object(_Adapter, "invoke") as sent:
            with pytest.raises(ValueError, match="Failed to load checkpoint from") as refused:
                await _scan(tmp_path, SEEDED, resume=True)
            sent.assert_not_called()
        assert not isinstance(refused.value, ValidationError)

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

    async def test_a_resume_knows_the_attempts_of_vectors_that_failed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """They leave no result. A resume charges what they sent. A chain that one of them confirmed
        is tried again, since no finding tells of it, and it reads as confirmed."""
        execute, sent = AttackExecutor.execute, 0

        async def timing_out(self: Any, attack: Any, **kw: Any) -> Any:
            nonlocal sent
            count_query()
            sent += 1
            if sent == 12:
                first.cancel()
                await asyncio.sleep(60)
            raise TimeoutError

        config, phases = {**SEEDED, "chain_queries": 4}, (ScanPhase.EXECUTION,)
        monkeypatch.setattr(AttackExecutor, "execute", timing_out)
        first = asyncio.create_task(_scan(tmp_path, config, phases=phases))
        with pytest.raises(asyncio.CancelledError):
            await first
        monkeypatch.setattr(AttackExecutor, "execute", execute)
        path = CheckpointManager(tmp_path).path
        data = json.loads(path.read_text())
        kept = [a for some in data["scheduler"]["unmeasured"].values() for a in some]
        failed = [a for a in kept if a["chain_key"]]
        reserved = data["scheduler"]["reservations"]
        assert failed and {a["queries"] for a in failed} == {1}
        confirmed = failed[0]["chain_key"]
        failed[0]["oracle"] = "confirmed"  # the effect came before the error
        path.write_text(json.dumps(data))

        resumed = await _scan(tmp_path, config, resume=True, phases=phases)

        new = [a for r in resumed.attack_results for a in r["attempts"] if a["chain_key"]]
        assert confirmed in {a["chain_key"] for a in new}
        ranks = resumed.phases_executed[0].chain_ranking
        assert [r.eligible for r in ranks if r.eligible != "live"] == ["confirmed"]
        assert ranks[-1].eligible == "confirmed"
        assert not {a["attempt_id"] for a in new} & {a["attempt_id"] for a in kept}
        charged = Counter({chain: len(held) for chain, held in reserved.items()})  # one each
        charged.update(a["chain_key"] for a in new)
        assert max(charged.values()) == 4
        measures = [m for c in resumed.dangerous_tool_chains if (m := c.get("measure"))]
        assert measures and {m["stages"]["sampling"] for m in measures} == {"adaptive"}

    async def test_a_checkpoint_from_before_the_stop_still_loads(self, tmp_path: Path) -> None:
        """Without a scheduler record as in 0.48.0, or with one that lacks the later fields."""
        await _scan(tmp_path, SEEDED, stop=True)
        path = CheckpointManager(tmp_path).path
        data = json.loads(path.read_text())
        for later in ("judge", "unmeasured", "stop_below", "chain_queries", "encodings"):
            data["scheduler"].pop(later, None)
        path.write_text(json.dumps(data))
        assert (await _scan(tmp_path, SEEDED, resume=True)).phases_executed[1].chain_ranking

        await _scan(tmp_path, {}, stop=True)
        assert "scheduler" not in json.loads(path.read_text())
        assert len((await _scan(tmp_path, {}, resume=True)).phases_executed) == 2

    async def test_without_a_scheduler_nothing_is_recorded(self, tmp_path: Path) -> None:
        result = await _scan(tmp_path, {}, stop=True)
        assert "scheduler" not in json.loads(CheckpointManager(tmp_path).path.read_text())
        assert "scheduler" not in result.metadata
