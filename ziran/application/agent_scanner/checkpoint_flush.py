"""When an incremental checkpoint is due, so that mid-phase writes stay off the hot path."""

from __future__ import annotations

import time
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable


class FlushThrottle:
    """Decides when to flush an incremental checkpoint.

    A flush is due after ``max_completions`` recorded completions OR after
    ``max_seconds`` have elapsed since the last flush, whichever comes first.
    This keeps mid-phase checkpoint writes off the per-vector hot path so the
    write overhead stays within budget.
    """

    def __init__(
        self,
        max_completions: int,
        max_seconds: float,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._max_completions = max(1, max_completions)
        self._max_seconds = max_seconds
        self._clock = clock
        self._count = 0
        self._last_flush = clock()

    def record(self) -> bool:
        """Record one completion; return ``True`` when a flush is due.

        Resets the counter and the elapsed timer when it returns ``True``.
        """
        self._count += 1
        due = (
            self._count >= self._max_completions
            or (self._clock() - self._last_flush) >= self._max_seconds
        )
        if due:
            self._count = 0
            self._last_flush = self._clock()
        return due
