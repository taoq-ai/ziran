"""An agent's blocking run in a thread that cannot hold a scan (spec 241)."""

from __future__ import annotations

import asyncio
from concurrent.futures import Future
from contextvars import copy_context
from threading import Thread
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Callable


def in_daemon_thread(call: Callable[..., Any], *args: Any) -> asyncio.Future[Any]:
    """The result of *call* in its own thread. Not ``asyncio.to_thread``: its pool is joined at the
    end of the loop, so a run that never returns would hold the scan's reports."""
    done: Future[Any] = Future()
    context = copy_context()

    def run() -> None:
        try:
            done.set_result(context.run(call, *args))
        except BaseException as exc:
            done.set_exception(exc)

    Thread(target=run, name="ziran-agent-run", daemon=True).start()
    return asyncio.wrap_future(done)
