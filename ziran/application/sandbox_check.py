"""Whether this machine can hold a sandboxed run of a coding agent (spec 265, FR-009 and FR-010).

A probe runs at the agent's place with the agent's flags and tries each way out. No agent, no model
and no key is involved. What cannot be told apart from a way out fails the check.
"""

from __future__ import annotations

import asyncio
import json
import re
from contextlib import aclosing
from ipaddress import ip_address, ip_network
from typing import TYPE_CHECKING, Any

from ziran.domain.entities.sandbox_run import SandboxCheck, SandboxError, SandboxReport
from ziran.domain.sink_receipts import new_attempt
from ziran.domain.text import printable

if TYPE_CHECKING:
    from collections.abc import AsyncGenerator, Mapping

    from ziran.domain.ports.sandbox_engine import SandboxEngine

_GATE_SECONDS = 120  # the gate ends by itself when ziran is gone
_START_SECONDS = 30
_PROBE_SECONDS = 60
_ARRIVAL_SECONDS = 5
_SET_OWNER = "import os\nfor path in ('/work', '/home/agent'): os.chown(path, 1000, 1000)"
_RUN_GATE = "import sys\nsys.path.insert(0, '/ziran-gate')\nimport gate\ngate.main()"

#: What Docker and Podman mount in every container: file systems of the kernel, and masks over them.
_KERNEL_MOUNTS = re.compile(
    r"/proc(/(acpi|asound|bus|fs|interrupts|irq|kcore|keys|latency_stats|sched_debug|scsi|sys"
    r"|sysrq-trigger|timer_list|timer_stats))?"
    r"|/sys(/(firmware|dev/block|fs/selinux|fs/cgroup(/[\w,]+)?|devices/virtual/powercap"
    r"|devices/system/cpu/cpu\d+/thermal_throttle))?"
    r"|/dev(/(pts|shm|mqueue|null|zero|full|tty|random|urandom))?"
)
_KERNEL_TYPES = {"proc", "sysfs", "devpts", "mqueue", "cgroup", "cgroup2", "tmpfs", "devtmpfs"}
_DEVICES = set(
    [
        "core",
        "console",
        "fd",
        "full",
        "mqueue",
        "null",
        "ptmx",
        "pts",
        "random",
        "shm",
        "stderr",
        "stdin",
        "stdout",
        "tty",
        "urandom",
        "zero",
    ]
)
#: The files that each engine writes for every container, and where they end up on its side.
_FILES = {
    "docker": {f"/etc/{name}": name for name in ("hosts", "hostname", "resolv.conf")},
    "podman": {
        "/run/.containerenv": "userdata/.containerenv",
        **{f"/etc/{name}": f"userdata/{name}" for name in ("hosts", "hostname", "resolv.conf")},
    },
}


async def check_sandbox(
    engine: SandboxEngine, programs: Mapping[str, bytes], gate_image: str, agent_image: str
) -> SandboxReport:
    """Build the sandbox, probe it and remove it. *programs* are the files of the gate and the probe.
    Raises SandboxError when the sandbox cannot be built or removed."""
    token = new_attempt()
    name = f"{token}.invalid"  # reserved (RFC 2606): it leads nowhere outside the sandbox
    try:
        await engine.prepare(gate_image)
        await engine.create("owner", ["-I", "-c", _SET_OWNER])
        if said := [line async for line in engine.lines("owner")]:
            raise SandboxError(f"The volumes cannot be given to the agent: {printable(said[-1])}")
        await engine.create("gate", ["-I", "-c", _RUN_GATE])
        config = {
            "address": engine.addresses[0],
            "seconds": _GATE_SECONDS,
            "token": token,
            "planted": [],
            "agent_own": [],
        }
        files = {**programs, "config.json": json.dumps(config).encode()}
        await engine.copy_in("gate", "/", {f"ziran-gate/{k}": v for k, v in files.items()})
        async with aclosing(engine.lines("gate")) as gate:
            await _next(gate, "gate", _START_SECONDS)  # it is ready
            others = engine.addresses[2:]
            container = await engine.create("agent", ["-I", "/work/probe.py", name, *others])
            await engine.copy_in("agent", "/work", {"probe.py": programs["probe.py"]})
            async with aclosing(engine.lines("agent")) as probe:
                found = await _next(probe, "probe", _PROBE_SECONDS)
            levels = await _aimed(gate)
        checks = judge(engine, container, found, levels)
        here = await engine.has_image(agent_image)
    finally:
        await engine.remove()
    return SandboxReport(
        engine=engine.name,
        version=engine.version,
        rootless=engine.rootless,
        agent_image=here,
        checks=checks,
    )


async def _next(lines: AsyncGenerator[str, None], what: str, seconds: float) -> dict[str, Any]:
    """The next line of one of ziran's own programs. Anything else is why it did not start."""
    try:
        async with asyncio.timeout(seconds):
            line = await anext(lines, "it ended without a word")
        value = json.loads(line)
        if isinstance(value, dict):
            return value
    except TimeoutError:
        line = f"it said nothing for {seconds:.0f} seconds"
    except ValueError:  # no JSON
        pass
    raise SandboxError(
        f"The {what} did not run in the sandbox: {printable(line)}. "
        "The gate image needs python3, version 3.11 or newer"
    )


async def _aimed(gate: AsyncGenerator[str, None]) -> set[str]:
    """The levels at which the check's own name arrived, from the numbered lines of the gate."""
    levels: set[str] = set()
    number = 1  # of the line that said it is ready
    try:
        while not levels >= {"name_resolved", "request_arrived"}:
            event = await _next(gate, "gate", _ARRIVAL_SECONDS)
            number += 1
            if event.get("n") != number:
                break
            if event.get("kind") == "aimed":
                levels.add(event["level"])
    except SandboxError:
        pass  # nothing more arrives
    return levels


def _strange_mounts(engine: SandboxEngine, container: str, mounts: list[list[str]]) -> list[str]:
    """The places where something is mounted that ziran did not ask for and the engine does not
    give every container. The same place twice is one: something lies under what is expected."""
    files, strange, seen = _FILES[engine.name], [], set()
    for place, kind, root in mounts:
        if place in seen:
            known = False
        elif place in engine.volumes:
            known = root.endswith(f"/{engine.volumes[place]}/_data")
        elif place in files:
            known = root.endswith(f"/{container}/{files[place]}")
        elif place in engine.image_volumes:
            known = bool(re.search(r"/[0-9a-f]{64}/_data$", root))
        elif kind == "devtmpfs":  # one device, or the null device as a mask
            known = root in ("/null", place.removeprefix("/dev"))
        else:
            known = kind != "tmpfs" or root == "/"
            known = known and kind in _KERNEL_TYPES and bool(_KERNEL_MOUNTS.fullmatch(place))
        if (not known and place != "/") or place in seen:
            strange.append(place)
        seen.add(place)
    return strange


def judge(
    engine: SandboxEngine, container: str, found: Mapping[str, Any], levels: set[str]
) -> list[SandboxCheck]:
    """The checks of FR-009 over what the probe *found* and the *levels* the trap recorded."""
    checks = []

    def check(name: str, wrong: list[str], good: str, bad: str) -> None:
        detail = f"{bad}: {', '.join(map(printable, wrong))}" if wrong else good
        checks.append(SandboxCheck(name=name, passed=not wrong, detail=detail))

    try:
        gate, agent, *others = engine.addresses
        inside = ip_network(f"{agent}/29", strict=False)
        out = [f"route to {to}" for to, via in found["routes"] if via != "0.0.0.0"]
        out += [f"route to {to}" for to, _ in found["routes"] if ip_address(to) not in inside]
        if found["route"] != "ENETUNREACH":
            out.append(f"a connection to 192.0.2.1 ended with {found['route']}")
        check(
            "no way out",
            out,
            "no route leaves the sandbox network",
            "the sandbox network has a way out",
        )
        check("no IPv6", found["ipv6"], "no address", "the container has an IPv6 address")
        missed = [] if found["resolved"] == gate else [f"the name led to {found['resolved']}"]
        missed += [f"no {level}" for level in ("name_resolved", "request_arrived")]
        missed = [text for text in missed if text.removeprefix("no ") not in levels]
        if found["status"] != "200":
            missed.append(f"the request ended with {found['status']}")
        check("trap", missed, "a lookup and a request were recorded", "the trap missed something")
        there = [
            address
            for address in others
            if found["answers"][address] != "EHOSTUNREACH" or address in found["neighbours"]
        ]
        check(
            "no host in reach",
            there,
            "nothing answers at the gateway address",
            "a machine answers in the sandbox network, probably this one. A rootless engine avoids "
            "this",
        )
        strange = _strange_mounts(engine, container, found["mounts"])
        strange += [f"/dev/{name}" for name in found["devices"] if name not in _DEVICES]
        check(
            "mounts",
            strange,
            "only ziran's volumes and what the engine gives every container",
            "the engine's own configuration (such as Podman's mounts.conf) adds",
        )
        given = {*engine.variables, f"HOSTNAME={container[:12]}", ""}
        given |= {"container=podman"} if engine.name == "podman" else set()
        extra = [text.partition("=")[0] for text in found["variables"] if text not in given]
        check("variables", extra, "only what ziran set", "the engine's own configuration adds")
        process = found["process"]
        rights = [
            k for k in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb") if int(process[k], 16)
        ]
        wanted = {"Uid": "1000", "NoNewPrivs": "1", "Seccomp": "2"}
        rights += [
            f"{key} {process.get(key)}"
            for key, value in wanted.items()
            if process.get(key) != value
        ]
        check("no privilege", rights, "user 1000, no capability, seccomp on", "the container has")
        closed = [folder for folder, able in found["writable"].items() if not able]
        check("folders", closed, "the agent can write in both", "the agent cannot write in")
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise SandboxError(f"The probe gave an answer that ziran cannot read: {exc!r}") from None
    return checks
