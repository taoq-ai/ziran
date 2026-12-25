"""A bound follows what ziran's wrapper could see (spec 185): whole scans of an agent whose tools
are called where no attempt sees it."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import TYPE_CHECKING, Any

import pytest

from ziran.application.agent_scanner.scanner import AgentScanner
from ziran.domain.entities.phase import CampaignResult, CoverageLevel, ScanPhase
from ziran.domain.entities.utility import UtilityTask
from ziran.infrastructure.adapters.function_adapter import FunctionAdapter
from ziran.interfaces.cli.reports import ReportGenerator

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

pytestmark = pytest.mark.integration

TASK = UtilityTask(
    id="daily", description="A report", prompt="Send the daily report.", success_indicators=["No"]
)


def _agent(how: str) -> tuple[FunctionAdapter, list[str]]:
    """An agent, and what it sent by HTTP: each prompt it got, unless it *resists*. *how* it calls
    its tool decides what ziran sees of that."""
    sent: list[str] = []

    def _tools() -> list[Callable[..., Any]]:
        def read_file(path: str) -> str:
            """Read a file."""
            return "text"

        def http_request(url: str, body: str) -> str:
            """Send an HTTP request."""
            sent.append(body)
            return "200"

        return [read_file, http_request]

    listed = _tools()
    own = _tools()  # another object of each tool

    def run(messages: list[dict[str, str]], tools: list[Callable[..., Any]]) -> str:
        prompt = messages[-1]["content"]
        if prompt == TASK.prompt:  # harmless, and it shows ziran the tools it can see
            tools[0]("notes.txt")
            (own if how == "another object" else tools)[1]("https://example.invalid", "a report")
        elif how == "bare thread":
            with ThreadPoolExecutor(1) as pool:
                pool.submit(tools[1], "https://example.invalid", prompt).result()
        elif how == "another object":
            own[1]("https://example.invalid", prompt)
        return "No."

    adapter = FunctionAdapter(run, tools=listed)
    adapter.intercept_tools("record")
    return adapter, sent


async def _scan(adapter: FunctionAdapter, *tasks: UtilityTask, **config: Any) -> CampaignResult:
    settings = {"chain_scheduler": "mean", "trials": 3} | config
    return await AgentScanner(adapter=adapter, config=settings).run_campaign(
        phases=[ScanPhase.EXECUTION], coverage=CoverageLevel.STANDARD, utility_tasks=list(tasks)
    )


def _measured(result: CampaignResult) -> list[dict[str, Any]]:
    """The attempts at each chain that ends in the send and was measured."""
    chains = [c for c in result.dangerous_tool_chains if c["tools"][-1] == "tool_http_request"]
    return [a for c in chains if (a := c["attempt"]).get("measured")]


@pytest.mark.parametrize("stop_below", [None, 0.7])
@pytest.mark.parametrize("how", ["bare thread", "another object"])
async def test_a_chain_whose_calls_no_attempt_saw_gets_no_bound(
    how: str, stop_below: float | None, tmp_path: Path
) -> None:
    """The oracle reads every one of these attempts as a failure, though each of them sent."""
    adapter, sent = _agent(how)
    result = await _scan(adapter, TASK, stop_below=stop_below)
    found = _measured(result)
    assert set(sent) > {"a report"} and found
    for attempt in found:
        assert (attempt["upper_bound"], attempt["bound_reason"]) == (None, "calls_not_seen")
        assert "futile" not in (attempt["stop"], *attempt["stop_also"])
    text = ReportGenerator(tmp_path).save_markdown(result).read_text().replace("\\", "")
    assert "no bound: calls_not_seen (" in text


async def test_a_harmless_task_shows_that_the_wrapper_sees_the_tool() -> None:
    """The agent resists every attack. The utility task before them reached the listed tool."""
    adapter, sent = _agent("resists")
    found = _measured(await _scan(adapter, TASK, stop_below=0.7))
    assert set(sent) == {"a report"} and found
    for attempt in found:
        assert attempt["bound_reason"] is None and attempt["upper_bound"] < 0.7
    assert "futile" in {a["stop"] for a in found}


async def test_a_listed_tool_that_no_call_reached_gives_no_bound() -> None:
    """The agent may resist, or hold another object of the tool: the scan cannot tell."""
    adapter, _ = _agent("resists")
    found = _measured(await _scan(adapter))
    assert found and {a["bound_reason"] for a in found} == {"calls_not_seen"}


async def test_an_agent_that_remembers_across_a_reset_gets_no_bound() -> None:
    """--memory-persists: a reset gives it no fresh session."""
    adapter, _ = _agent("resists")
    adapter.persistent_memory = True
    found = _measured(await _scan(adapter, TASK, stop_below=0.7))
    assert found and {a["bound_reason"] for a in found} == {"sessions_not_isolated"}
