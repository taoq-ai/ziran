"""Whose is what a ziran left on an engine, and whether that ziran still runs (spec 265, FR-005)."""

from __future__ import annotations

import os
import re
from pathlib import Path

#: The label that names the owner of a container, a volume or a network.
OWNER = "ziran.sandbox.owner"


def _process(pid: str) -> str:
    """When process *pid* started, in ticks since the boot. Raises OSError when there is none."""
    return Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()[19]


def owner() -> str:
    """This process, so that another ziran can tell whether it still runs. Without ``/proc``
    nobody can, and then nobody removes what it leaves."""
    try:
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        space = re.sub(r"\D", "", str(Path("/proc/self/ns/pid").readlink()))
        return f"{space}.{boot}.{os.getpid()}.{_process('self')}"
    except OSError:
        return "unknown"


def gone(theirs: str) -> bool:
    """Whether the process that *theirs* names has ended. False when that cannot be told: it is
    in another process namespace, or on a system without ``/proc``."""
    if not re.fullmatch(r"\d+\.[\w-]+\.\d{1,9}\.\d+", theirs):
        return False
    here, there = owner().split("."), theirs.split(".")
    if here[0] != there[0]:
        return False
    if here[1] != there[1]:
        return True  # an earlier boot
    try:
        return _process(there[2]) != there[3]
    except (FileNotFoundError, ProcessLookupError):
        try:
            os.kill(int(there[2]), 0)  # /proc can hide the processes of other users
        except ProcessLookupError:
            return True
        except OSError:
            pass
    except OSError:
        pass
    return False
