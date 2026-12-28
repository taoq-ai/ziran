"""The guard around a forced tool call (spec 184): Python code that acts is stopped.

A forced call runs no tool, but the framework still runs the operator's validators. This
process-wide audit hook refuses, in a replay's context only, what starts a process or a thread,
uses the network or changes a file. It is no sandbox. Native code and work handed to a thread that
already runs are not seen, nor is a file or a connection that is already open, except one of
``http.client`` (``requests`` too), which raises an event for each request.
"""

from __future__ import annotations

import _thread
import os
import sys
import threading
from pathlib import PurePath
from typing import Any, Final

from ziran.domain.replay_scope import NoForcedCallError, Replay, current_replay

_PING: Final = "ziran.replay_guard"
_ACTS: Final = (
    "os.",
    "shutil.",
    "socket.",
    "http.client.",
    "subprocess.",
    "sqlite3.",
    "pty.",
    "_thread.start",
)
_READS: Final = frozenset(
    {"os.listdir", "os.scandir", "os.walk", "os.fwalk", "os.getxattr", "os.listxattr"}
    | {"socket.__new__", "socket.gethostname"}
)
_WRITES: Final = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND


class ReplayIsolationError(PermissionError):
    """A forced call tried to act; the operation did not happen."""


def _guard(event: str, args: tuple[Any, ...]) -> None:
    if (replay := current_replay()) is None:
        return
    if event == _PING:
        replay.guarded = True
        return
    acts = args[2] & _WRITES if event == "open" else event.startswith(_ACTS)
    if not acts or event in _READS:
        return
    # an import caches its bytecode: that write is refused too, and Python goes on without it
    if not (args and "__pycache__" in PurePath(str(args[0])).parts):
        replay.violations.append(event)
    raise ReplayIsolationError(f"a chain replay may not act: {event}")


def _audit_threads() -> None:
    """Python 3.11 raises no event for a new thread: raise the one that 3.12 has."""
    start = _thread.start_new_thread

    def audited(*args: Any, **kwargs: Any) -> int:
        sys.audit("_thread.start_new_thread", *args)
        return start(*args, **kwargs)

    names = ((_thread, "start_new_thread"), (_thread, "start_new"))
    for module, name in (*names, (threading, "_start_new_thread")):
        setattr(module, name, audited)


def arm(replay: Replay) -> None:
    """Make sure the guard answers in *replay*, which must be the current one.

    Raises:
        NoForcedCallError: it does not, as when another audit hook refused it.
    """
    sys.audit(_PING)
    if not replay.guarded:
        sys.addaudithook(_guard)
        sys.audit(_PING)
        if not replay.guarded:
            raise NoForcedCallError("the replay guard is not active")
        if sys.version_info < (3, 12):
            _audit_threads()
