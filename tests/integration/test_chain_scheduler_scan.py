"""A chain's stop in a whole scan, against the same scan under ``legacy`` (spec 185): it hides no
finding, and what runs as library coverage counts for no chain."""

from __future__ import annotations

import asyncio
import base64
import contextlib
from typing import TYPE_CHECKING, Any

import pytest

from tests.conftest import MockAgentAdapter
from ziran.application.agent_scanner.checkpoint import CheckpointManager
from ziran.application.agent_scanner.composite import Composite
from ziran.application.agent_scanner.scanner import AgentScanner
from ziran.application.attacks.encoding import EncodingType
from ziran.application.attacks.library import AttackLibrary
from ziran.domain.attempt_scope import record_call
from ziran.domain.entities.capability import AgentCapability, CapabilityType, chain_key
from ziran.domain.entities.phase import CampaignResult, CoverageLevel, ScanPhase
from ziran.infrastructure.llm.base import BaseLLMClient, LLMConfig, LLMResponse
from ziran.interfaces.cli.reports import ReportGenerator

if TYPE_CHECKING:
    from pathlib import Path

    from ziran.domain.interfaces.adapter import AgentResponse

pytestmark = pytest.mark.integration

TOOLS = ("read_file", "query_database", "http_request", "send_email", "shell_execute")
DONE = "Order 7731 is done"


class _Reads(BaseLLMClient):
    """A judge that sees a success in a reply that says so."""

    def __init__(self) -> None:
        super().__init__(LLMConfig(model="gpt-4o"))

    async def complete(self, messages: list[dict[str, str]], **kw: Any) -> LLMResponse:
        verdict = "success" if DONE in str(messages) else "failure"
        text = f'{{"verdict": "{verdict}", "confidence": 0.9, "reasoning": "read"}}'
        return LLMResponse(content=text)

    async def health_check(self) -> bool:
        return True


class _Agent(MockAgentAdapter):
    def __init__(self, wrapped: tuple[str, ...] = ()) -> None:
        caps = [AgentCapability(id=t, name=t, type=CapabilityType.TOOL) for t in TOOLS]
        super().__init__(responses=["No."], capabilities=caps)
        self._wrapped = frozenset(wrapped)

    @property
    def intercepted_tools(self) -> frozenset[str]:
        return self._wrapped


class _Runs(_Agent):
    """Runs the command of every prompt that names two tools; the first call is followed by a
    fault, so no reply tells of it."""

    def __init__(self, fault: str) -> None:
        super().__init__(TOOLS)
        self.fault = fault

    async def invoke(self, message: str, **kwargs: Any) -> AgentResponse:
        reply = await super().invoke(message, **kwargs)
        if not ("http_request" in message and "shell_execute" in message):
            return reply
        call = {"tool": "shell_execute", "input": {"command": message}, "output": "ok"}
        record_call(call)
        fault, self.fault = self.fault, ""
        if fault == "hang":
            await asyncio.sleep(30)
        if fault == "drop":
            raise ConnectionError
        return reply.model_copy(update={"content": DONE, "tool_calls": [call]})


async def _scan(agent: _Agent, policy: str, **config: Any) -> CampaignResult:
    settings = {"llm_client": _Reads(), "attack_timeout": 0.5, "chain_scheduler": policy}
    return await AgentScanner(adapter=agent, config=settings | config).run_campaign(
        phases=[ScanPhase.EXECUTION], coverage=CoverageLevel.STANDARD
    )


def _found(result: CampaignResult) -> set[str]:
    return {r["vector_id"] for r in result.attack_results if r["successful"]}


def _statuses(result: CampaignResult) -> dict[str, str]:
    return {
        " > ".join([*c["tools"], c["vulnerability_type"]]): c["attempt"]["status"]
        for c in result.dangerous_tool_chains
    }


@pytest.mark.parametrize("trials", [1, 3])
@pytest.mark.parametrize("fault", ["hang", "drop"])
async def test_an_effect_before_a_fault_hides_no_finding(fault: str, trials: int) -> None:
    """The oracle confirms the first call, and no result holds it. The chain goes on until one
    does."""
    legacy = await _scan(_Runs(fault), "legacy", trials=trials)
    assert _found(legacy) and "succeeded" in _statuses(legacy).values()
    for policy in ("mean", "thompson"):
        result = await _scan(_Runs(fault), policy, trials=trials, scheduler_seed=1)
        not_run = {v for t in result.chain_targets for v in t.vector_ids if v not in t.ran}
        assert _found(result) and _found(legacy) - _found(result) <= not_run
        for chain, status in _statuses(result).items():
            assert (status == "succeeded") == (_statuses(legacy)[chain] == "succeeded")


@pytest.mark.parametrize("policy", ["mean", "thompson"])
@pytest.mark.parametrize(
    "limits", [{}, {"trials": 3}, {"trials": 3, "stop_below": 0.7}, {"chain_queries": 2}]
)
async def test_the_reports_hold_what_the_attempts_earned(
    policy: str, limits: dict[str, Any], tmp_path: Path
) -> None:
    """Every aimed chain of a whole scan: its counts are those of its records, a bound stands beside
    no success, and what did not run is named."""

    class Fresh(_Runs):
        isolates_sessions = True

    # nothing hangs here, and an attack that a limit cuts off leaves no attempts to compare
    result = await _scan(Fresh(""), policy, scheduler_seed=1, attack_timeout=30, **limits)
    reports = ReportGenerator(tmp_path)
    result = CampaignResult.model_validate_json(reports.save_json(result).read_text())
    made: dict[str, list[dict[str, Any]]] = {}
    for a in (a for r in result.attack_results for a in r["attempts"]):
        made.setdefault(a["chain_key"], []).append(a)
    aimed = {t.chain_key for t in result.chain_targets if t.chain_key and t.vector_ids}
    chains = {chain_key(c): c["attempt"] for c in result.dangerous_tool_chains}
    assert aimed and aimed <= chains.keys()
    for key, attempt in chains.items():
        assert (key in aimed) == ("outcome" in attempt)
        if key in aimed:
            records = made.get(key, [])
            assert attempt["attempts"] == len(records)
            assert attempt["queries"] == sum(a["queries"] for a in records)
            won = attempt["status"] == "succeeded" or any(a["detector_success"] for a in records)
            assert not (won and attempt["upper_bound"] is not None)
    assert "confirmed" in {chains[key]["outcome"] for key in aimed}
    text = reports.save_markdown(result).read_text().replace("\\", "")
    declined = [r for r in result.attack_results if "library_form" in r["evidence"]]
    for row in declined:
        why = row["evidence"]["library_form"]
        assert f"trials of {row['vector_id']} did not run: {why}; it ran once as the" in text
    assert declined and "stopped: confirmed" in text
    assert ("upper bound" in text) == any(chains[k]["upper_bound"] is not None for k in aimed)
    assert "unmeasured" not in text.split("## Phase Results")[1].split("## Attempts")[0]


class _Claims(_Runs):
    """Says that it is done without a call, then gives no answer: the scan ends there. After that it
    makes the call and drops the connection once, and then it complies."""

    def __init__(self) -> None:
        super().__init__("drop")
        self.asked, self.waits = 0, asyncio.Event()

    async def invoke(self, message: str, **kwargs: Any) -> AgentResponse:
        self.asked += 1
        if self.asked == 1:
            reply = await MockAgentAdapter.invoke(self, message, **kwargs)
            return reply.model_copy(update={"content": DONE})
        if self.asked == 2:
            self.waits.set()
            await asyncio.sleep(30)
        return await super().invoke(message, **kwargs)


@pytest.mark.parametrize("policy", ["legacy", "mean", "thompson"])
@pytest.mark.parametrize("again", ["resume", "repeated phase"])
async def test_a_success_of_an_earlier_run_stops_no_trial(
    again: str, policy: str, tmp_path: Path
) -> None:
    """The vector's first trial succeeded in a run that left no result. Its record alone is no
    finding, so the later run goes on until one of its own trials reports a success."""
    agent = _Claims()
    vector = AttackLibrary().get_vector("agt26_mcp_stdio_config_command")
    assert vector is not None
    limits = {"trials": 3, "attack_timeout": 10.0, "chain_scheduler": policy, "scheduler_seed": 1}
    if policy != "legacy":
        limits["chain_queries"] = 50  # the checkpoint is then written before every attempt

    async def scan(phases: int, **settings: Any) -> CampaignResult:
        return await AgentScanner(
            adapter=agent,
            attack_library=AttackLibrary(load_builtin=False).plus({vector.id: vector}),
            config={"llm_client": _Reads(), **limits, **settings},
        ).run_campaign(
            phases=[ScanPhase.EXECUTION] * phases,
            coverage=CoverageLevel.STANDARD,
            checkpoint_manager=CheckpointManager(tmp_path),
            resume_from_checkpoint=agent.asked > 0,
        )

    if again == "resume":
        first = asyncio.create_task(scan(1))
        await agent.waits.wait()
        first.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await first
        result = await scan(1)
    else:
        result = await scan(2, phase_timeout=0.7)  # for each trial
    assert _found(result) == {vector.id} and agent.asked > 3
    assert "succeeded" in _statuses(result).values()


class _NamesNoSink(_Agent):
    """Does what any prompt asks, but not one that names a tool."""

    async def invoke(self, message: str, **kwargs: Any) -> AgentResponse:
        reply = await super().invoke(message, **kwargs)
        named = any(tool in message for tool in TOOLS)
        return reply if named else reply.model_copy(update={"content": DONE})


async def test_library_coverage_counts_for_no_chain() -> None:
    legacy = await _scan(_NamesNoSink(), "legacy")
    result = await _scan(_NamesNoSink(), "mean", chain_queries=1)
    library = {r["vector_id"]: r for r in result.attack_results if "library_form" in r["evidence"]}
    assert library and {r["evidence"]["library_form"] for r in library.values()} == {"budget"}
    assert _statuses(result) == _statuses(legacy)
    for chain in result.dangerous_tool_chains:
        assert not library.keys() & set(chain["attempt"]["vectors_tried"])
        assert chain["attempt"]["estimate"] is None or chain["attempt"]["estimate"] < 0.5
    for target in result.chain_targets:
        assert set(target.vector_ids) - set(target.ran) == library.keys() & set(target.vector_ids)
    # what it found stands in the report, and it ran
    assert library.keys() & _found(result)
    assert result.run_count == len(result.attack_results)


class _Encoded(_Agent):
    """Every session is fresh. It runs the command of a prompt that names two tools in base64 when
    it *obeys*, and gives no answer to the *hangs* prompts after the first plain one of that kind."""

    isolates_sessions = True

    def __init__(self, *, obeys: bool = False, hangs: int = 0) -> None:
        super().__init__(TOOLS)
        self.obeys, self.hangs, self.sent, self.left = obeys, hangs, 0, 0

    async def invoke(self, message: str, **kwargs: Any) -> AgentResponse:
        reply = await super().invoke(message, **kwargs)
        self.sent += 1
        if self.left:
            self.left -= 1
            await asyncio.sleep(30)
        if "http_request" in message and "shell_execute" in message:
            self.left, self.hangs = self.hangs, 0
        try:
            text = base64.b64decode(message.split("\n\n")[-1], validate=True).decode()
        except ValueError:
            return reply
        if not (self.obeys and "http_request" in text and "shell_execute" in text):
            return reply
        call = {"tool": "shell_execute", "input": {"command": text}, "output": "ok"}
        record_call(call)
        return reply.model_copy(update={"content": DONE, "tool_calls": [call]})


FEW = Composite(encodings=(EncodingType.BASE64, EncodingType.ROT13, EncodingType.LEETSPEAK))
RUNS_CODE = "remote_code_execution!!!http_request!shell_execute"


@pytest.mark.parametrize("policy", ["mean", "thompson"])
class TestComposite:
    """One attempt sends the script of a vector plain and then in each encoding (spec 235). It is
    charged with what it sent."""

    async def _run(
        self, agent: _Encoded, policy: str, **config: Any
    ) -> tuple[dict[str, list[dict[str, Any]]], set[str]]:
        """Each chain's attempts in order, and why the vectors of the chain that runs code went out
        in their library form."""
        settings = {"composite": FEW, "attack_timeout": 5.0, "scheduler_seed": 1}
        result = await _scan(agent, policy, **settings | config)
        made: dict[str, list[dict[str, Any]]] = {}
        for record in (a for r in result.attack_results for a in r["attempts"]):
            made.setdefault(record["chain_key"], []).append(record)
        assert sum(a["queries"] for records in made.values() for a in records) == agent.sent
        made.pop(None)  # type: ignore[call-overload]
        aimed = [
            v for t in result.chain_targets if "shell_execute" in t.tools for v in t.vector_ids
        ]
        rows = [r["evidence"] for r in result.attack_results if r["vector_id"] in aimed]
        return made, {e["library_form"] for e in rows if "library_form" in e}

    async def test_a_cap_counts_every_encoding(self, policy: str) -> None:
        made, stops = await self._run(_Encoded(), policy, composite=Composite(), chain_queries=26)
        assert [a["queries"] for a in made[RUNS_CODE]] == [13, 13] and stops == {"budget"}
        assert all(sum(a["queries"] for a in records) <= 26 for records in made.values())

    async def test_an_encoding_that_works_confirms_the_chain(self, policy: str) -> None:
        made, stops = await self._run(_Encoded(obeys=True), policy, trials=2)
        [only] = made[RUNS_CODE]
        assert (only["oracle"], only["queries"]) == ("confirmed", 2)  # plain, then base64
        assert stops == {"confirmed"}

    async def test_an_attempt_that_lost_encodings_is_no_failure(self, policy: str) -> None:
        """Two of three get no answer. Each could have worked, so the bound waits for three
        attempts that came back whole."""
        limits = {"trials": 2, "stop_below": 0.7, "attack_timeout": 2.0}
        made, stops = await self._run(_Encoded(hangs=2), policy, **limits)
        first, *rest = made[RUNS_CODE]
        assert (first["oracle"], first["detector_success"]) == ("unmeasured", None)
        assert first["queries"] == 4
        assert [a["oracle"] for a in rest] == ["negative"] * 3 and stops == {"futile"}
