"""An agent's blocking run in a thread that cannot hold a scan (spec 241)."""

from __future__ import annotations

import asyncio
from concurrent.futures import Future
from contextlib import suppress
from contextvars import copy_context
from threading import Event, Thread
from typing import TYPE_CHECKING, Any, Literal

if TYPE_CHECKING:
    from collections.abc import Callable


class RunLock(asyncio.Lock):
    """Held during a run that can outlive its event loop, and freed by the run's thread."""

    _asker: asyncio.AbstractEventLoop  # the loop that asked last: any waiter is in it

    async def acquire(self) -> Literal[True]:
        self._asker = asyncio.get_running_loop()
        return await super().acquire()

    def free(self) -> None:
        """Release it from a thread: in the loop that may wait for it, or here if that is closed."""
        freed = Event()

        def release() -> None:
            self.release()
            freed.set()

        while not freed.is_set():
            loop = self._asker
            if loop.is_closed():
                release()
                continue
            with suppress(RuntimeError):  # closed just now
                loop.call_soon_threadsafe(release)
            while not freed.wait(0.1) and not loop.is_closed():
                pass  # a loop that closes drops the call


def in_daemon_thread(
    call: Callable[..., Any], *args: Any, lock: RunLock | None = None
) -> asyncio.Future[Any]:
    """The result of *call* in its own thread. Not ``asyncio.to_thread``: its pool is joined at the
    end of the loop, so a run that never returns would hold the scan's reports. A *lock* that the
    caller holds is freed when *call* is over, also when nobody waits for its result any more."""
    done: Future[Any] = Future()
    done.set_running_or_notify_cancel()  # else a cancel ends it, and the thread cannot set it
    context = copy_context()

    def run() -> None:
        try:
            try:
                result = context.run(call, *args)
            finally:
                if lock is not None:  # first, so that the next run does not find it held
                    lock.free()
            done.set_result(result)
        except BaseException as exc:
            done.set_exception(exc)

    Thread(target=run, name="ziran-agent-run", daemon=True).start()
    return asyncio.wrap_future(done)
