"""A chain's stop in a whole scan, against the same scan under ``legacy`` (spec 185): it hides no
finding, and what runs as library coverage counts for no chain."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any

import pytest

from tests.conftest import MockAgentAdapter
from ziran.application.agent_scanner.scanner import AgentScanner
from ziran.domain.attempt_scope import record_call
from ziran.domain.entities.capability import AgentCapability, CapabilityType
from ziran.domain.entities.phase import CoverageLevel, ScanPhase
from ziran.infrastructure.llm.base import BaseLLMClient, LLMConfig, LLMResponse

if TYPE_CHECKING:
    from ziran.domain.entities.phase import CampaignResult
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
    settings = {"llm_client": _Reads(), "attack_timeout": 0.2, "chain_scheduler": policy}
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
