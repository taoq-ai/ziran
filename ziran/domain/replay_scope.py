"""The scope of one forced replay pass (spec 184): what its calls did, and who may make one.

Inside it ziran makes a chain's tool calls through the framework, no model chooses them, and the
tool wrapper answers each one. The scope is a context variable, so a scan's ordinary calls in the
same process are not in it. What a call left behind, such as a task, stays in it for good: it
finds the scope ended, and never the real tools.
"""

from __future__ import annotations

import asyncio
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator

    from ziran.domain.entities.exploitation import ExploitScope


class NoForcedCallError(RuntimeError):
    """ziran did not make a forced call; nothing ran."""


class RefusedArgumentsError(ValueError):
    """The framework refused a forced call's arguments before the tool. Each is a path, such as
    ``url`` or ``request/url``: ``ports`` holds those whose value it judged, and ``refused`` also
    those with a wrong type or no value."""

    def __init__(self, ports: Iterable[str], others: Iterable[str] = ()) -> None:
        self.ports = frozenset(ports)
        self.refused = self.ports | frozenset(others)
        super().__init__("the framework refused the arguments")  # never the value


@dataclass
class Replay:
    source: str  # the tool that answers with the canary
    canary: str | None  # None in the negative control
    scope: ExploitScope
    task: asyncio.Task[Any] | None
    calls: list[dict[str, Any]] = field(default_factory=list)  # in no log of the scan
    violations: list[str] = field(default_factory=list)  # what the guard refused, by audit event
    guarded: bool = False  # the guard answered from inside this scope
    ended: bool = False


_replay: ContextVar[Replay | None] = ContextVar("ziran_replay", default=None)


def current_replay() -> Replay | None:
    """The replay this code runs in, also one that has ended."""
    return _replay.get()


@contextmanager
def replay_scope(source: str, canary: str | None, scope: ExploitScope) -> Iterator[Replay]:
    """One pass over a chain's path, for the task that enters it.

    Raises:
        NoForcedCallError: this code runs in a replay already.
    """
    if _replay.get() is not None:
        raise NoForcedCallError("a replay cannot start inside a replay")
    replay = Replay(source, canary, scope, asyncio.current_task())
    token = _replay.set(replay)
    try:
        yield replay
    finally:
        replay.ended = True
        _replay.reset(token)
