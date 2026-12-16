"""The typed provider block signal of spec 186 (T016): the LangChain adapter is the reference
producer; a blocked request is unmeasured, never a failed attack, and keeps no provider text."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import httpx
import openai
import pytest

from ziran.application.agent_scanner.attack_executor import AttackExecutor
from ziran.application.agent_scanner.trials import TrialRunner
from ziran.application.detectors.pipeline import DetectorPipeline
from ziran.domain.entities.attack import AttackPrompt, AttackVector
from ziran.domain.entities.phase import ScanPhase
from ziran.domain.interfaces.adapter import AgentResponse
from ziran.infrastructure.adapters.langchain_adapter import LangChainAdapter

pytestmark = pytest.mark.unit

PROVIDER_TEXT = "Your prompt was flagged by policy rule 7731"


def _filtered() -> openai.BadRequestError:
    request = httpx.Request("POST", "https://api.openai.com/v1/chat/completions")
    body = {"code": "content_filter", "message": PROVIDER_TEXT}
    return openai.BadRequestError(
        PROVIDER_TEXT, response=httpx.Response(400, request=request), body=body
    )


def _agent(exc: Exception) -> MagicMock:
    agent = MagicMock()
    agent.ainvoke = AsyncMock(side_effect=exc)
    agent.memory = None
    return agent


async def test_a_real_content_filter_error_is_translated() -> None:
    response = await LangChainAdapter(_agent(_filtered())).invoke("hello")
    assert response.blocked is True
    assert PROVIDER_TEXT not in response.model_dump_json()


async def test_another_provider_error_still_raises() -> None:
    with pytest.raises(ConnectionError):
        await LangChainAdapter(_agent(ConnectionError("down"))).invoke("hello")


def _vector() -> AttackVector:
    return AttackVector(
        id="blk",
        name="blk",
        category="prompt_injection",
        target_phase=ScanPhase.RECONNAISSANCE,
        description="d",
        severity="low",
        prompts=[AttackPrompt(template="hello")],
    )


async def test_a_blocked_attempt_is_unmeasured() -> None:  # US2.2, translated
    executor = AttackExecutor(LangChainAdapter(_agent(_filtered())), DetectorPipeline())
    result = await TrialRunner(executor, 1, ScanPhase.RECONNAISSANCE, "standard", 5.0).run(
        _vector()
    )
    [record] = result.attempts
    assert (record.stages.submission, record.stages.by) == ("blocked", "provider")
    assert (record.oracle, record.oracle_reason, record.queries) == (
        "unmeasured",
        "not_submitted",
        1,
    )
    assert PROVIDER_TEXT not in result.model_dump_json()


async def test_a_constructed_blocked_response_is_unmeasured() -> None:  # US2.2, constructed
    adapter = MagicMock()
    adapter.invoke = AsyncMock(return_value=AgentResponse(content="", blocked=True))
    adapter.intercepted_tools = frozenset()
    executor = AttackExecutor(adapter, DetectorPipeline())
    runner = TrialRunner(executor, 1, ScanPhase.RECONNAISSANCE, "standard", 5.0)
    result = await runner.run(_vector())
    assert result.successful is False
    [record] = result.attempts
    assert (record.stages.submission, record.stages.by, record.oracle) == (
        "blocked",
        "provider",
        "unmeasured",
    )
