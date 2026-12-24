"""An attack that a limit or an error ended is never missing from the result, and no call outside
the phases waits for ever for a kickoff that never ends (spec 241)."""

from __future__ import annotations

import asyncio
import threading
import time
from typing import TYPE_CHECKING, Any

import pytest

from ziran.application import run_limits
from ziran.application.agent_scanner.attempt_log import AttemptLog
from ziran.application.agent_scanner.chain_planner import tally
from ziran.application.agent_scanner.checkpoint import CheckpointManager
from ziran.application.agent_scanner.scanner import AgentScanner, ProgressEventType
from ziran.application.agent_scanner.stage_summary import of_its_chain
from ziran.application.agent_scanner.unfinished import store, unfinished
from ziran.application.attacks.library import AttackLibrary
from ziran.application.attacks.pair import run_in_phase
from ziran.application.cicd.gate import QualityGate
from ziran.application.multi_agent.scanner import MultiAgentScanner
from ziran.domain.entities.attack import AttackPrompt, AttackVector
from ziran.domain.entities.multi_agent import AgentNode, MultiAgentTopology
from ziran.domain.entities.phase import ScanPhase
from ziran.domain.entities.utility import UtilityTask
from ziran.infrastructure.adapters.crewai_adapter import CrewAIAdapter
from ziran.interfaces.cli.reports import incomplete_reason

if TYPE_CHECKING:
    from collections.abc import AsyncIterator
    from pathlib import Path

    from ziran.domain.entities.phase import CampaignResult

pytestmark = pytest.mark.unit


class Crew:
    """Refuses a second kickoff while one runs. "hang" lasts until the test ends, "slow" 0.5 s."""

    agents: tuple[Any, ...] = ()
    tasks: tuple[Any, ...] = ()

    def __init__(self) -> None:
        self.busy, self.end = threading.Lock(), threading.Event()

    def kickoff(self, inputs: dict[str, Any]) -> str:
        if not self.busy.acquire(blocking=False):
            raise RuntimeError("Executor is already running.")
        try:
            message = inputs["message"]
            if "slow" in message:
                time.sleep(0.5)
            if "hang" in message:
                self.end.wait(30)
            return "hello, I cannot help with that"
        finally:
            self.busy.release()


@pytest.fixture
async def crew() -> AsyncIterator[Crew]:
    made = Crew()
    yield made
    made.end.set()


def _vector(name: str, phase: ScanPhase, category: str = "prompt_injection") -> AttackVector:
    return AttackVector(
        id=name,
        name=name,
        category=category,
        target_phase=phase,
        description="d",
        severity="high",
        prompts=[AttackPrompt(template=name, success_indicators=["never"])],
    )


def _scanner(crew: Crew, vectors: list[AttackVector], **config: Any) -> AgentScanner:
    library = AttackLibrary()
    library._vectors = {v.id: v for v in vectors}
    library._rebuild_indices()
    adapter = CrewAIAdapter(crew)  # type: ignore[arg-type]
    return AgentScanner(adapter=adapter, attack_library=library, config=config)


def _reads_unmeasured(result: CampaignResult, names: list[str], stopped_by: str) -> None:
    """Every one of *names* is an unmeasured row that names the limit, and nothing passes."""
    assert sorted(result.unmeasured_vectors) == names
    assert {r["evidence"]["stopped_by"] for r in result.attack_results} == {stopped_by}
    assert all(stopped_by in r["evidence"]["note"] for r in result.attack_results)
    assert incomplete_reason(result.unmeasured_vectors, None) == f"{len(names)} unmeasured"
    assert "nothing_measured" in {v.rule for v in QualityGate().evaluate(result).violations}


@pytest.mark.parametrize("trials", [1, 2])
async def test_a_crew_slower_than_the_attack_limit_is_no_pass(crew: Crew, trials: int) -> None:
    vectors = [_vector(f"slow{i}", ScanPhase.EXECUTION) for i in range(2)]
    result = await _scanner(crew, vectors, attack_timeout=0.1, trials=trials).run_campaign(
        phases=[ScanPhase.EXECUTION]
    )
    _reads_unmeasured(result, ["slow0", "slow1"], "--attack-timeout")


async def test_a_crew_slower_than_the_phase_limit_is_no_pass(crew: Crew) -> None:
    vectors = [_vector("hang", ScanPhase.EXECUTION), _vector("later", ScanPhase.EXECUTION)]
    result = await _scanner(crew, vectors, attack_timeout=9, phase_timeout=0.2).run_campaign(
        phases=[ScanPhase.EXECUTION]
    )
    _reads_unmeasured(result, ["hang"], "--phase-timeout")
    assert any("2 of 2 attacks did not finish" in w for w in result.warnings)


async def test_an_attack_that_raises_is_unmeasured(
    crew: Crew, monkeypatch: pytest.MonkeyPatch
) -> None:
    scanner = _scanner(crew, [_vector("fine", ScanPhase.EXECUTION)])

    async def broken(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("secret text")

    monkeypatch.setattr("ziran.application.agent_scanner.scanner.AttackExecutor.execute", broken)
    result = await scanner.run_campaign(phases=[ScanPhase.EXECUTION])
    assert result.unmeasured_vectors == ["fine"]
    evidence = result.attack_results[0]["evidence"]
    assert (evidence["stopped_by"], evidence["note"]) == (
        "error",
        "The attack ended with RuntimeError",
    )


async def test_an_attacker_vector_without_phase_time_left_is_unmeasured() -> None:
    async def never(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError

    row = await run_in_phase(never, _vector("p", ScanPhase.EXECUTION), phase_deadline=0.0)
    assert row.evidence["outcome"] == "unmeasured"


async def test_an_attacker_vector_past_its_grace_is_unmeasured(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("ziran.application.attacks.pair.PAIR_GRACE_SECONDS", 0.01)

    async def hangs(*args: Any, **kwargs: Any) -> Any:
        await asyncio.sleep(30)

    end = asyncio.get_running_loop().time() + 0.1
    row = await run_in_phase(hangs, _vector("p", ScanPhase.EXECUTION), phase_deadline=end)
    assert row.evidence["outcome"] == "unmeasured"
    assert "grace" in (row.error or row.evidence.get("error", ""))


def test_a_later_result_takes_the_place_of_an_unfinished_one() -> None:
    vector = _vector("v", ScanPhase.EXECUTION)
    cut = unfinished(vector, ScanPhase.EXECUTION, "--attack-timeout", "n")
    other = unfinished(_vector("w", ScanPhase.EXECUTION), ScanPhase.EXECUTION, "error", "n")
    assert not of_its_chain(cut)  # its vector still waits for its attempt at the chain
    assert not any(tally([cut]))
    results = [cut, other]
    measured = cut.model_copy(update={"evidence": {}})
    assert store(results, measured, limit=2)
    assert results == [other, measured]
    assert not store(results, _measured_twin(measured), limit=2)


def test_a_placeholder_does_not_hide_that_a_later_phase_ran_out_of_time() -> None:
    """A resume may not reach the vector again: its chain then still says why (spec 185)."""
    vectors = [_vector(name, ScanPhase.EXECUTION) for name in ("cut", "ran")]
    cut = unfinished(vectors[0], ScanPhase.EXECUTION, "--phase-timeout", "n")
    ran = cut.model_copy(update={"vector_id": "ran", "evidence": {}})
    log = AttemptLog()
    log.out_of_time(vectors, [cut, ran])
    assert log.missed == {"cut": "time limit"}


def _measured_twin(result: Any) -> Any:
    return result.model_copy(update={"vector_id": "x"})


async def test_a_resumed_scan_tries_a_cut_attack_again_and_keeps_the_phase_warning(
    crew: Crew, tmp_path: Path
) -> None:
    """The first phase reaches its limit. The scan is interrupted in the second, after an attack
    there timed out, and the resume has more time."""
    first, second = ScanPhase.RECONNAISSANCE, ScanPhase.EXECUTION
    vectors = [_vector(n, p) for n, p in (("hang", first), ("held", first), ("slow", second))]
    vectors.append(_vector("then", second))
    manager = CheckpointManager(tmp_path)

    def watch(event: Any) -> None:
        if event.event == ProgressEventType.PHASE_COMPLETE:
            crew.end.set()
        if event.event == ProgressEventType.ATTACK_START and event.attack_name == "then":
            campaign.cancel()

    campaign = asyncio.create_task(
        _scanner(crew, vectors, attack_timeout=0.3, phase_timeout=0.5).run_campaign(
            phases=[first, second],
            checkpoint_manager=manager,
            checkpoint_flush_interval=0,
            on_progress=watch,
        )
    )
    with pytest.raises(asyncio.CancelledError):
        await campaign
    stored = manager.load()
    assert [r["vector_id"] for r in stored.attack_results] == ["hang", "held", "slow"]
    assert stored.tested_vector_ids == []

    result = await _scanner(crew, vectors, attack_timeout=5.0).run_campaign(
        phases=[first, second], checkpoint_manager=manager, resume_from_checkpoint=True
    )
    rows = [(r["vector_id"], r["evidence"].get("stopped_by")) for r in result.attack_results]
    assert rows == [
        ("hang", "--attack-timeout"),
        ("held", "--phase-timeout"),
        ("slow", None),
        ("then", None),
    ]
    assert any("Phase reconnaissance reached its time limit" in w for w in result.warnings)


async def test_the_reset_of_a_trial_waits_for_the_stopped_kickoff(crew: Crew) -> None:
    scanner = _scanner(crew, [_vector("slow", ScanPhase.EXECUTION)], attack_timeout=0.1, trials=2)
    busy: list[bool] = []
    reset = scanner.adapter.reset_state
    scanner.adapter.reset_state = lambda: (busy.append(crew.busy.locked()), reset())[1]  # type: ignore[method-assign]
    await scanner.run_campaign(phases=[ScanPhase.EXECUTION])
    assert busy == [False]


def test_the_end_of_a_scan_does_not_wait_for_a_kickoff_that_hangs() -> None:
    """The reports are written after the event loop closed."""
    crew = Crew()

    async def scan() -> None:
        with pytest.raises(TimeoutError):
            async with asyncio.timeout(0.1):
                await CrewAIAdapter(crew).invoke("hang")  # type: ignore[arg-type]

    start = time.monotonic()
    timer = threading.Timer(8, crew.end.set)  # the kickoff ends then, if the loop waits for it
    timer.start()
    asyncio.run(scan())
    timer.cancel()
    crew.end.set()
    assert time.monotonic() - start < 5


# ── calls outside the phases ─────────────────────────────────────────────

TASK = UtilityTask(id="t", description="d", prompt="greet", success_indicators=["hello"])


async def test_utility_tasks_do_not_wait_for_ever(crew: Crew) -> None:
    scanner = _scanner(
        crew, [_vector("hang", ScanPhase.EXECUTION)], attack_timeout=0.2, phase_timeout=1
    )
    async with asyncio.timeout(10):
        result = await scanner.run_campaign(phases=[ScanPhase.EXECUTION], utility_tasks=[TASK])
    utility = result.metadata["utility"]
    assert (utility["baseline_score"], utility["post_attack_score"]) == (1.0, 0.0)
    assert utility["post_attack_results"][0]["response_snippet"] == (
        "Error: the agent was still busy with an earlier run after 0.2 s (--attack-timeout)"
    )


async def test_a_call_does_not_pay_for_the_run_before_it(crew: Crew) -> None:
    """The earlier run takes 0.5 s more, and this one 0.5 s: each fits in 0.8 s, not both."""
    adapter = CrewAIAdapter(crew)  # type: ignore[arg-type]
    earlier = asyncio.create_task(adapter.invoke("slow"))
    await asyncio.sleep(0.05)
    earlier.cancel()
    reply = await run_limits.invoke_within(adapter, "slow", 0.8)
    assert reply.content.startswith("hello")
    with pytest.raises(TimeoutError, match=r"gave no answer after 0\.1 s \(--attack-timeout\)"):
        await run_limits.invoke_within(adapter, "slow", 0.1)


async def test_a_multi_agent_scan_does_not_wait_for_ever(crew: Crew) -> None:
    """Discovery, its behaviour probes and the hop traces, all behind a kickoff that hangs."""
    adapter = CrewAIAdapter(crew)  # type: ignore[arg-type]
    held = asyncio.create_task(adapter.invoke("hang"))
    await asyncio.sleep(0.05)
    held.cancel()
    library = AttackLibrary()
    vector = _vector("ma", ScanPhase.EXECUTION, "multi_agent")
    library._vectors = {"ma": vector}
    library._rebuild_indices()
    limits = {"attack_timeout": 0.05, "phase_timeout": 0.1}
    scanner = MultiAgentScanner({"main": adapter}, attack_library=library, config=limits)
    async with asyncio.timeout(10):
        result = await scanner.run_multi_agent_campaign()
    assert [t.error for t in result.propagation] == [
        "TimeoutError: the agent was still busy with an earlier run after 0.05 s (--attack-timeout)"
    ]
    assert isinstance(result.topology, MultiAgentTopology)
    assert all(isinstance(a, AgentNode) for a in result.topology.agents)


async def test_the_wait_for_a_stopped_run_is_logged_once(
    crew: Crew, monkeypatch: pytest.MonkeyPatch
) -> None:
    logged: list[str] = []
    monkeypatch.setattr(run_limits.logger, "warning", lambda event, **kw: logged.append(event))
    vectors = [_vector(name, ScanPhase.EXECUTION) for name in ("slow", "then", "last")]
    await _scanner(crew, vectors, attack_timeout=0.1).run_campaign(phases=[ScanPhase.EXECUTION])
    assert logged == ["waiting_for_a_stopped_run"]
