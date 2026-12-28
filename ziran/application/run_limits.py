"""Waiting for an agent that takes one run at a time (spec 241).

A run that cannot be stopped goes on after its attack was, and holds the adapter's ``run_lock``.
Every wait for that lock ends at a limit: the phase's within a phase, the attack's outside one.
"""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Final

from ziran.infrastructure.logging.logger import get_logger

if TYPE_CHECKING:
    from ziran.domain.interfaces.adapter import AgentResponse, BaseAgentAdapter

logger = get_logger(__name__)

ATTACK_TIMEOUT: Final = 60.0
"""Default seconds for one attack (``--attack-timeout``)."""


async def until_free(lock: object) -> None:
    """Return once no run holds *lock*, at once for an agent without one. The caller sets the
    limit."""
    if isinstance(lock, asyncio.Lock) and lock.locked():
        logger.warning("waiting_for_a_stopped_run", hint="the agent still works on an earlier run")
        async with lock:
            pass


async def invoke_within(
    adapter: BaseAgentAdapter, message: str, limit: float = ATTACK_TIMEOUT
) -> AgentResponse:
    """``adapter.invoke`` for a call outside a scan phase. An agent that takes one run at a time
    gets *limit* seconds to end an earlier run and then *limit* for this one; any other adapter
    keeps its own time limits.

    Raises:
        TimeoutError: a limit passed; the message says which.
    """
    lock = getattr(adapter, "run_lock", None)
    if not isinstance(lock, asyncio.Lock):
        return await adapter.invoke(message)
    doing = "the agent was still busy with an earlier run"
    try:
        async with asyncio.timeout(limit):
            await until_free(lock)
        doing = "the agent gave no answer"
        async with asyncio.timeout(limit):
            return await adapter.invoke(message)
    except TimeoutError as exc:
        raise TimeoutError(f"{doing} after {limit:g} s (--attack-timeout)") from exc
