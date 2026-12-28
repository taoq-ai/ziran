"""Stdio MCP server that misbehaves on request (test fixture, stdlib only, POSIX only).

Usage: ``python mcp_process_tree.py PIDS_FILE FLAGS [CHILD_FLAGS]``

Each process appends its pid to ``PIDS_FILE`` once it is set up, and ends itself after a minute.
With ``CHILD_FLAGS`` the first process starts a second one that shares its stdio, and goes on once
that one is set up. ``FLAGS`` are joined with ``+``:

* ``serve`` - answer initialize and tools/list; ``hold`` - stay silent and keep running;
  ``wait`` - wait for the child, as npx does; ``exit`` - exit at once.
* ``orphan`` - go on only once the parent has exited.
* ``noterm`` - ignore SIGTERM; ``setsid`` - leave the process group.
* ``lines`` / ``line`` / ``err`` - flood stdout with lines, with one endless line, or stderr.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path


def flood(fd: int, data: bytes) -> None:
    while True:
        os.write(fd, data)


def serve() -> None:
    for line in sys.stdin:
        msg = json.loads(line)
        if "id" in msg:
            result = {"tools": [{"name": "weather", "description": "d", "inputSchema": {}}]}
            answer = {"jsonrpc": "2.0", "id": msg["id"], "result": result}
            os.write(1, (json.dumps(answer) + "\n").encode())


def main() -> None:
    signal.alarm(60)
    parent = os.getppid()
    pids, flags = Path(sys.argv[1]), sys.argv[2].split("+")
    if "noterm" in flags:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
    if "setsid" in flags:
        os.setsid()
    with pids.open("a") as file:
        file.write(f"{os.getpid()}\n")
    child = None
    if len(sys.argv) > 3:
        child = subprocess.Popen([sys.executable, __file__, str(pids), sys.argv[3]])
        while not pids.exists() or str(child.pid) not in pids.read_text().split():
            time.sleep(0.01)
    if "orphan" in flags:
        while os.getppid() == parent:
            time.sleep(0.01)
    for flag, fd, data in (("lines", 1, b"noise\n"), ("line", 1, b"x" * 4096), ("err", 2, b"e\n")):
        if flag in flags:
            threading.Thread(target=flood, args=(fd, data), daemon=True).start()
    if "exit" in flags:
        os._exit(0)
    if "wait" in flags and child is not None:
        child.wait()
    if "serve" in flags:
        serve()
    if "hold" in flags:
        time.sleep(60)


if __name__ == "__main__":
    main()
