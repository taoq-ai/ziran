"""Time limits, kept evidence, cache keys and resumes of ``--composite`` (spec 235)."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock

import pytest

from tests.unit.application.test_composite import _merge, _result, _vector
from ziran.application.agent_scanner.attack_executor import AttackExecutor
from ziran.application.agent_scanner.checkpoint import (
    CampaignCheckpoint,
    CheckpointManager,
    load_resume_state,
)
from ziran.application.agent_scanner.composite import Composite
from ziran.application.agent_scanner.phase_executor import PhaseExecutor
from ziran.application.agent_scanner.scan_cache import CacheContext, campaign_key, is_cacheable
from ziran.application.agent_scanner.trials import TrialRunner
from ziran.application.attacks.encoding import EncodingType
from ziran.application.attacks.library import AttackLibrary
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.domain.entities.phase import ScanPhase
from ziran.interfaces.cli.composite_options import show

if TYPE_CHECKING:
    from pathlib import Path

    from ziran.domain.entities.attack import AttackResult

pytestmark = pytest.mark.unit


async def _with_a_hang(
    monkeypatch: pytest.MonkeyPatch,
    hangs: set[str | None],
    encodings: tuple[EncodingType, ...] = (EncodingType.BASE64, EncodingType.HEX),
) -> AttackResult:
    """The result through the trial runner, when the products in *hangs* never answer."""

    async def once(self: AttackExecutor, *args: Any) -> AttackResult:
        if args[4] in hangs:
            await asyncio.sleep(30)
        return _result(goal_type="secret_leak", goal_met=False)

    monkeypatch.setattr(AttackExecutor, "_execute", once)
    executor = AttackExecutor(MagicMock(), MagicMock(), composite=Composite(encodings))
    runner = TrialRunner(executor, 1, ScanPhase.RECONNAISSANCE, "standard", 0.6)
    return await runner._execute(_vector(), {})


@pytest.mark.parametrize("hangs", [{"base64"}, {"hex"}, {None}, {"base64", "hex"}, {None, "hex"}])
async def test_a_product_that_hangs_costs_no_other_its_result(
    monkeypatch: pytest.MonkeyPatch, hangs: set[str | None]
) -> None:
    merged = await _with_a_hang(monkeypatch, hangs)
    assert merged.agent_response == "no" and not merged.successful
    assert merged.evidence["prompt_errors"] == len(hangs) and not is_cacheable(merged)
    assert (merged.goal_met, merged.goal_unmeasured) == (None, "an encoding timed out")


async def test_twelve_hanging_encodings_leave_the_plain_result(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    merged = await _with_a_hang(monkeypatch, set(EncodingType), tuple(EncodingType))
    assert merged.agent_response == "no" and merged.evidence["prompt_errors"] == 12


async def test_a_vector_that_never_answers_still_times_out(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(TimeoutError):
        await _with_a_hang(monkeypatch, {None, "base64", "hex"})


async def test_the_phase_has_time_for_every_product(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    ends: list[float | None] = []
    limit = asyncio.timeout_at
    monkeypatch.setattr(asyncio, "timeout_at", lambda when: ends.append(when) or limit(when))
    library = AttackLibrary(custom_dirs=[tmp_path], load_builtin=False)
    for composite, seconds in ((None, 100), (Composite(), 1300)):
        executor = AttackExecutor(MagicMock(), MagicMock(), composite=composite)
        phase = PhaseExecutor(executor, library, AttackKnowledgeGraph(), phase_timeout=100)
        start = asyncio.get_running_loop().time()
        await phase.execute(
            ScanPhase.RECONNAISSANCE, 0, 1, tested_vector_ids=set(), attack_results=[]
        )
        assert ends[-1] == pytest.approx(start + seconds, abs=5)


async def test_a_resisted_vector_is_not_labelled_with_the_last_encoding() -> None:
    merged, _ = await _merge(_result(), _result(), _result())
    assert merged.encoding_applied is None
    assert merged.evidence["composite"] == {"tactic": "single"}
    review = _result(evidence={"needs_review": True})
    merged, _ = await _merge(_result(), review, _result())
    assert merged.evidence["composite"]["encoding"] == "base64"


async def test_the_tool_names_of_every_product_are_kept_in_order() -> None:
    names = [{"extracted_tools": ["b", "a"]}, {}, {"extracted_tools": ["c", "a"]}]
    merged, _ = await _merge(*(_result(evidence=e) for e in names))
    assert merged.evidence["extracted_tools"] == ["b", "a", "c"]


def test_the_cache_key_without_the_option_is_the_old_one() -> None:
    plain = CacheContext(ziran_version="1", target_sha256="0")
    assert "composite" not in plain.model_dump(mode="json")
    crossed = plain.model_copy(update={"composite": Composite().record()})
    assert campaign_key(plain, []) != campaign_key(crossed, [])


def test_the_library_refuses_a_resume_with_other_settings(tmp_path: Path) -> None:
    manager = CheckpointManager(tmp_path)
    manager.save(CampaignCheckpoint(campaign_id="c", composite=Composite().record()))
    load_resume_state(manager, [], None, {"composite": Composite()})
    with pytest.raises(ValueError, match="other --composite settings"):
        load_resume_state(manager, [], None, {})


def test_composite_takes_the_place_of_the_encoding() -> None:
    executor = AttackExecutor(MagicMock(), MagicMock(), encoding=["hex"], composite=Composite())
    assert executor._encoding is None


@pytest.mark.parametrize("attacker", [True, False])
def test_the_number_leaves_out_attacker_vectors(
    capsys: pytest.CaptureFixture[str], attacker: bool
) -> None:
    show(Composite(), [_vector(tactic="pair"), _vector()], 1, attacker=attacker)
    out = capsys.readouterr().out
    assert "up to 13 attack requests instead of 1\n" in out
    assert ("stay plain: 1 attacker model" in out) is attacker  # without a model it does not run
