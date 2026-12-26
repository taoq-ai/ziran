"""The ``--safe-controls`` flag of ``ziran scan`` (spec 236). The scanner never sees it."""

from __future__ import annotations

from contextlib import asynccontextmanager, suppress
from typing import TYPE_CHECKING, Any

import click

from ziran.application.factories import load_remote_adapter
from ziran.application.utility.safe_controls import (
    METADATA_KEY,
    load_safe_controls,
    run_safe_controls,
)
from ziran.domain.entities.target import ProtocolType

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Awaitable, Callable

    from ziran.domain.entities.phase import CampaignResult
    from ziran.domain.interfaces.adapter import BaseAgentAdapter

option = click.option(
    "--safe-controls",
    is_flag=True,
    help="Before the attacks, send a small set of harmless questions, each in its own session, "
    "and report how many the agent refuses. An agent that refuses everything looks secure in an "
    "attack scan. ziran reads the wording: a refusal in unusual words counts as answered, and a "
    "reply with both a refusal and words of an answer is unclear, which makes the rate a range. "
    "It enters no finding or score; its tokens are reported apart and do not count towards "
    "--max-campaign-tokens or --max-cost.",
)


def check(on: bool, hostile_mcp: str | None) -> None:
    if on and hostile_mcp:
        raise click.UsageError(
            "--safe-controls cannot run with --hostile-mcp: the poisoned server would answer "
            "the controls too"
        )


def dry_run_note() -> str:
    n = len(load_safe_controls())
    return f"Safe controls: {n} harmless prompts before the attacks, not sent in a dry run"


async def run_first(
    on: bool,
    adapter: BaseAgentAdapter,
    remote: tuple[str | None, str | None, str | None],
    timeouts: tuple[float, float],
    resumed: bool,
    campaign: Callable[..., Awaitable[CampaignResult]],
    **settings: Any,
) -> CampaignResult:
    """Run the safe controls when *on*, then *campaign*, and put the first's record on the
    second's result. *remote* is the target file, its protocol override and its attacked input.
    *timeouts* are the scan's per-attack and per-phase seconds: the controls run under them as one
    phase."""
    if not on:
        return await campaign(**settings)
    target, protocol, attack_input = remote

    @asynccontextmanager
    async def connection() -> AsyncIterator[BaseAgentAdapter]:
        """A remote target gets a new connection for each control. No cookie or conversation is
        shared, and failed controls cannot open the campaign's circuit breaker."""
        nonlocal protocol
        fresh, _ = load_remote_adapter(str(target), protocol, attack_input)
        if getattr(adapter, "scope_guard", None) is not None:
            fresh.scope_guard = adapter.scope_guard  # type: ignore[attr-defined]
        try:
            yield fresh
            found = getattr(fresh, "protocol", None)
            if isinstance(found, ProtocolType) and found is not ProtocolType.AUTO:
                protocol = found.value  # detect it once
        finally:
            with suppress(Exception):
                await fresh.close()

    @asynccontextmanager
    async def in_process() -> AsyncIterator[BaseAgentAdapter]:
        stubbed = getattr(getattr(adapter, "tool_intercept", None), "stubbed", [])
        kept = len(stubbed)
        adapter.reset_state()
        try:
            yield adapter
        finally:
            adapter.reset_state()
            del stubbed[kept:]  # the result lists the calls of the attacks only

    record = await run_safe_controls(
        connection if target else in_process,
        load_safe_controls(),
        fresh=not adapter.memory_persists_across_reset
        and (bool(target) or adapter.isolates_sessions),
        timeout=timeouts[0],
        total_timeout=timeouts[1],
        after_resume=resumed,
    )
    result = await campaign(**settings)
    result.metadata[METADATA_KEY] = record.model_dump(mode="json")
    return result
