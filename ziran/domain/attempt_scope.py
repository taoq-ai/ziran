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


@dataclass
class Attempt:
    queries: int = 0  # target invocations actually sent
    calls: list[dict[str, Any]] = field(default_factory=list)  # wrapper entries, in order


_scope: ContextVar[Attempt | None] = ContextVar("ziran_attempt", default=None)


@contextmanager
def attempt_scope() -> Iterator[Attempt]:
    """Join the attempt in progress, else start one."""
    existing = _scope.get()
    if existing is not None:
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


def record_call(entry: dict[str, Any]) -> None:
    """Keep the wrapper's entry for *entry*'s call; its output is filled in after."""
    if (attempt := _scope.get()) is not None:
        attempt.calls.append(entry)
