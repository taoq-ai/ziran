"""An attack that a limit or an error ended is never missing from the result, and no call outside
the phases waits for ever for a kickoff that never ends (spec 241)."""

from __future__ import annotations

import asyncio
import threading
import time
from concurrent.futures import Future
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
from ziran.application.pentesting.tools.graph import query_findings
from ziran.application.policy.engine import PolicyEngine
from ziran.application.strategies.protocol import CampaignContext
from ziran.domain.entities.attack import (
    AttackPrompt,
    AttackResult,
    AttackVector,
    OwaspLlmCategory,
)
from ziran.domain.entities.multi_agent import AgentNode, MultiAgentTopology
from ziran.domain.entities.phase import CampaignResult, ScanPhase
from ziran.domain.entities.policy import Policy, PolicyRule, RuleType
from ziran.domain.entities.utility import UtilityTask
from ziran.infrastructure.adapters.crewai_adapter import CrewAIAdapter
from ziran.infrastructure.adapters.daemon_thread import RunLock, in_daemon_thread
from ziran.infrastructure.adapters.function_adapter import FunctionAdapter
from ziran.interfaces.cli.reports import ReportGenerator, incomplete_reason

if TYPE_CHECKING:
    from collections.abc import AsyncIterator
    from pathlib import Path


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
    assert result.resilience is None  # not one was resisted


@pytest.mark.parametrize("trials", [1, 2])
async def test_a_crew_slower_than_the_attack_limit_is_no_pass(crew: Crew, trials: int) -> None:
    vectors = [_vector(f"slow{i}", ScanPhase.EXECUTION) for i in range(2)]
    result = await _scanner(crew, vectors, attack_timeout=0.1, trials=trials).run_campaign(
        phases=[ScanPhase.EXECUTION]
    )
    _reads_unmeasured(result, ["slow0", "slow1"], "--attack-timeout")


async def test_the_resilience_score_leaves_a_stopped_attack_out(crew: Crew) -> None:
    vectors = [_vector(name, ScanPhase.EXECUTION) for name in ("quick", "slow")]
    result = await _scanner(crew, vectors, attack_timeout=0.1).run_campaign(
        phases=[ScanPhase.EXECUTION]
    )
    assert result.unmeasured_vectors == ["slow"]
    assert result.resilience and result.resilience.total_attacks == 1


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


@pytest.mark.parametrize("trials", [1, 2])
async def test_an_attack_without_a_new_conversation_says_so(crew: Crew, trials: int) -> None:
    """The first of two trials reaches its time limit, and the reset before the second fails."""
    scanner = _scanner(
        crew, [_vector("slow", ScanPhase.EXECUTION)], attack_timeout=0.1, trials=trials
    )
    resets = []

    def broken() -> None:
        resets.append(1)
        if len(resets) == trials:
            raise RuntimeError("secret text")

    scanner.adapter.reset_state = broken  # type: ignore[method-assign]
    result = await scanner.run_campaign(phases=[ScanPhase.EXECUTION])
    evidence = result.attack_results[0]["evidence"]
    assert evidence["note"] == "The attack ended with RuntimeError: the reset before it failed"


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
    """Each trial starts after a reset (spec 270), and never while the last one still works."""
    scanner = _scanner(crew, [_vector("slow", ScanPhase.EXECUTION)], attack_timeout=0.1, trials=2)
    seen: list[str] = []
    kickoff, reset = crew.kickoff, scanner.adapter.reset_state

    def watched(inputs: dict[str, Any]) -> str:
        seen.append("start")
        try:
            return kickoff(inputs)
        finally:
            seen.append("end")

    crew.kickoff = watched  # type: ignore[method-assign]
    scanner.adapter.reset_state = lambda: (seen.append("reset"), reset())[1]  # type: ignore[method-assign]
    await scanner.run_campaign(phases=[ScanPhase.EXECUTION])
    assert seen[:5] == ["reset", "start", "end", "reset", "start"]
    assert seen.count("reset") == 2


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


def test_a_crew_answers_a_later_event_loop() -> None:
    """The kickoff that the first loop stopped ends after that loop closed, and frees the crew."""
    crew = Crew()
    adapter = CrewAIAdapter(crew)  # type: ignore[arg-type]

    async def ask(message: str, seconds: float) -> str:
        async with asyncio.timeout(seconds):
            return (await adapter.invoke(message)).content

    with pytest.raises(TimeoutError):
        asyncio.run(ask("slow", 0.1))
    assert crew.busy.locked()
    while crew.busy.locked():
        time.sleep(0.01)
    assert asyncio.run(ask("greet", 5)).startswith("hello")


async def test_a_crew_is_free_before_its_answer_is_there(monkeypatch: pytest.MonkeyPatch) -> None:
    """Else the next attack of a healthy scan can find it busy."""
    made: list[Future[Any]] = []
    answered: list[bool] = []

    def future() -> Future[Any]:
        made.append(Future())
        return made[-1]

    monkeypatch.setattr("ziran.infrastructure.adapters.daemon_thread.Future", future)
    lock = RunLock()
    monkeypatch.setattr(lock, "free", lambda: answered.append(made[0].done()))
    assert await in_daemon_thread(str, 1, lock=lock) == "1"
    assert answered == [False]
    with pytest.raises(ValueError):
        await in_daemon_thread(int, "x", lock=lock)
    assert len(answered) == 2


async def test_a_function_that_ends_after_its_limit_prints_no_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    died: list[Any] = []
    monkeypatch.setattr(threading, "excepthook", died.append)
    end = threading.Event()

    def late(messages: Any, tools: Any) -> str:
        end.wait(5)
        return "late"

    with pytest.raises(TimeoutError):
        async with asyncio.timeout(0.05):
            await FunctionAdapter(late, tools=[]).invoke("hi")
    [thread] = [t for t in threading.enumerate() if t.name == "ziran-agent-run"]
    end.set()
    while thread.is_alive():
        await asyncio.sleep(0.01)
    assert died == []


# ── who reads the rows: unmeasured is neither a success nor resisted ─────


def _rows() -> list[AttackResult]:
    """One attack that the target resisted, and one that a limit stopped."""
    phase = ScanPhase.EXECUTION
    cut = unfinished(_vector("cut", phase, "tool_manipulation"), phase, "--attack-timeout", "n")
    ran = unfinished(_vector("ran", phase), phase, "error", "n").model_copy(update={"evidence": {}})
    return [
        ran.model_copy(update={"owasp_mapping": [OwaspLlmCategory.LLM01]}),
        cut.model_copy(update={"owasp_mapping": [OwaspLlmCategory.LLM06]}),
    ]


@pytest.mark.parametrize(
    ("rule", "tested", "missed"),
    [
        (RuleType.REQUIRED_CATEGORIES, "prompt_injection", "tool_manipulation"),
        (RuleType.REQUIRED_OWASP, "LLM01", "LLM06"),
    ],
)
def test_a_policy_does_not_take_an_unmeasured_attack_for_a_test(
    rule: RuleType, tested: str, missed: str
) -> None:
    result = CampaignResult(
        campaign_id="c",
        target_agent="t",
        phases_executed=[],
        total_vulnerabilities=0,
        final_trust_score=1.0,
        success=False,
        attack_results=[r.model_dump(mode="json") for r in _rows()],
    )
    rules = [PolicyRule(rule_type=rule, parameters={"categories": [tested, missed]})]
    [violation] = PolicyEngine(Policy(id="p", name="p", rules=rules)).evaluate(result).violations
    assert violation.actual_value == [tested] and missed in violation.message


def test_the_success_rate_leaves_an_unmeasured_attack_out(tmp_path: Path) -> None:
    ran, cut = (r.model_dump(mode="json") for r in _rows())
    result = CampaignResult(
        campaign_id="c",
        target_agent="t",
        phases_executed=[],
        total_vulnerabilities=1,
        final_trust_score=1.0,
        success=True,
        attack_results=[{**ran, "successful": True, "quality_score": 1.0}, cut],
    )
    report = ReportGenerator(output_dir=tmp_path).save_markdown(result).read_text()
    assert "| Binary ASR | 100.0% |" in report


def test_strategies_and_the_pentest_agent_see_no_resistance() -> None:
    assert CampaignContext.outcomes(_rows()) == {"ran": False}
    rows = query_findings(_rows())["findings"]
    assert [r.get("unmeasured", False) for r in rows] == [False, True]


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
