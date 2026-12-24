"""The attempt in progress (spec 186): its query meter and the calls ziran's wrapper recorded.

The trial runner opens the scope, so the count survives an exception or a cancellation. A
``ContextVar`` keeps it per asyncio task, as the probe markers (spec 117) and the receipts do;
the scope object is shared with the tasks and worker threads that copy the context.
"""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Iterator

    from ziran.domain.interfaces.adapter import AgentResponse


@dataclass
class Attempt:
    queries: int = 0  # target invocations actually sent
    calls: list[dict[str, Any]] = field(default_factory=list)  # wrapper entries, in order
    delivered: list[str] = field(default_factory=list)  # tools whose result carried the injection
    replayed: bool = False  # a cache hit: no query was sent
    blocked: bool = False  # the adapter returned the typed block signal (AgentResponse.blocked)
    judged: bool = False  # an LLM judge gave a verdict, now or when the cached result was made
    prompt_marker: bool = False  # a prompt held the canary: a remote attempt's (spec 237)
    undecided: bool = False  # a reply got no judge verdict and nothing else decided it (spec 231)
    unsure: bool = False  # a judge answered and neither it nor a detector decided a reply (185)


_scope: ContextVar[Attempt | None] = ContextVar("ziran_attempt", default=None)


@contextmanager
def attempt_scope(*, fresh: bool = False) -> Iterator[Attempt]:
    """Join the attempt in progress, else start one; *fresh* always starts one (a control run
    that must not add to the attempt's log)."""
    existing = _scope.get()
    if existing is not None and not fresh:
        yield existing
        return
    attempt = Attempt()
    token = _scope.set(attempt)
    try:
        yield attempt
    finally:
        _scope.reset(token)


def count_query() -> None:
    """Count one target invocation; call it just before the invocation is sent."""
    if (attempt := _scope.get()) is not None:
        attempt.queries += 1


def record_verdict() -> None:
    """Note that an LLM judge gave the attempt a verdict (spec 221)."""
    if (attempt := _scope.get()) is not None:
        attempt.judged = True


def record_undecided() -> None:
    """Note that a reply got no judge verdict and no other detector decided it (spec 231)."""
    if (attempt := _scope.get()) is not None:
        attempt.undecided = True


def record_prompt_marker() -> None:
    """Note that the attempt's own prompt holds the scan's canary (spec 237)."""
    if (attempt := _scope.get()) is not None:
        attempt.prompt_marker = True


def record_unsure() -> None:
    """Note that a judge answered and left a reply undecided, as did every detector (spec 185)."""
    if (attempt := _scope.get()) is not None:
        attempt.unsure = True


def record_call(entry: dict[str, Any]) -> None:
    """Keep the wrapper's entry for *entry*'s call; its output is filled in after."""
    if (attempt := _scope.get()) is not None:
        attempt.calls.append(entry)


def record_delivery(tool: str) -> None:
    """Note that *tool*'s result carried the attempt's seeded injection (spec 160)."""
    if (attempt := _scope.get()) is not None:
        attempt.delivered.append(tool)


def is_blocked(response: AgentResponse) -> bool:
    """Whether the provider blocked *response*'s request; noted on the attempt when it did."""
    if response.blocked and (attempt := _scope.get()) is not None:
        attempt.blocked = True
    return response.blocked
