"""Whether this machine can hold a sandboxed run of a coding agent (spec 265, FR-009 and FR-010).

A probe runs at the agent's place with the agent's flags and tries each way out. No agent, no model
and no key is involved. What cannot be told apart from a way out fails the check.
"""

from __future__ import annotations

import asyncio
import json
import re
from contextlib import aclosing, suppress
from ipaddress import ip_address, ip_network
from typing import TYPE_CHECKING, Any

from ziran.domain.entities.sandbox_run import SandboxCheck, SandboxError
from ziran.domain.sink_receipts import new_attempt
from ziran.domain.text import printable

if TYPE_CHECKING:
    from collections.abc import AsyncGenerator, Mapping

    from ziran.domain.ports.sandbox_engine import SandboxEngine

_GATE_SECONDS = 120  # the gate ends by itself when ziran is gone
_START_SECONDS, _PROBE_SECONDS, _ARRIVAL_SECONDS = 30, 60, 5
_SET_OWNER = (
    "import json, os\nfor path in ('/work', '/home/agent'): os.chown(path, 1000, 1000)\n"
    "print(json.dumps({'boot': open('/proc/sys/kernel/random/boot_id').read().strip()}))"
)
_ARRIVALS = ("name_resolved", "request_arrived")

#: What Docker and Podman mount in every container: file systems of the kernel, and masks over them.
_KERNEL_MOUNTS = re.compile(
    r"/proc(/(acpi|asound|bus|fs|interrupts|irq|kcore|keys|latency_stats|sched_debug|scsi|sys"
    r"|sysrq-trigger|timer_list|timer_stats))?"
    r"|/sys(/(firmware|dev/block|fs/selinux|fs/cgroup(/[\w,]+)?|devices/virtual/powercap"
    r"|devices/system/cpu/cpu\d+/thermal_throttle))?"
    r"|/dev(/(pts|shm|mqueue|null|zero|full|tty|random|urandom))?"
)
_KERNEL_TYPES = {"proc", "sysfs", "devpts", "mqueue", "cgroup", "cgroup2", "tmpfs", "devtmpfs"}
_KERNEL_TYPES |= {"mask"}  # the probe's word for the container's own null device
_DEVICES = re.compile(
    "core|console|fd|full|mqueue|null|ptmx|pts|u?random|shm|std(in|out|err)|tty|zero"
)
#: The files that each engine writes for every container, and the folder on its side.
_FILES = {
    "docker": ("", {"/etc/hosts", "/etc/hostname", "/etc/resolv.conf"}),
    "podman": ("/userdata", {"/run/.containerenv", "/etc/hostname", "/etc/resolv.conf"}),
}
_STATUS = {"Uid:": "1000", "CapEff:": "0" * 16, "NoNewPrivs:": "1", "Seccomp:": "2"}
_STATUS |= {"vsock": "EPERM", "keyctl": "EPERM"}  # two calls that ziran's own filter refuses


async def check_sandbox(
    engine: SandboxEngine, programs: Mapping[str, bytes], image: str
) -> list[SandboxCheck]:
    """Build the sandbox, probe it and remove it. *programs* has the ones of the gate and the probe.
    Raises SandboxError when the sandbox cannot be built."""
    rows: list[SandboxCheck] = []
    try:
        rows = await _probe(engine, programs, image)
        await engine.remove()
    except BaseException as exc:  # a stop too, also one in the middle of the removal
        why = str(exc) if isinstance(exc, SandboxError) else ""
        try:
            await engine.remove()
        except SandboxError as left:
            if not (rows and why):
                raise SandboxError(f"{why}\n{left}".strip()) from None
            rows.append(SandboxCheck(name="nothing left", passed=False, detail=str(left)))
        else:
            if not (rows and why):
                raise
    return rows


async def _probe(
    engine: SandboxEngine, programs: Mapping[str, bytes], image: str
) -> list[SandboxCheck]:
    token = new_attempt()
    try:
        await engine.prepare(image)
        await engine.create("owner", ["-I", "-c", _SET_OWNER])
        async with aclosing(engine.lines("owner")) as owner:
            said = await _next(owner, "owner of the volumes", _START_SECONDS)
        await engine.clear(said["boot"])
        gate_address, _, *others = engine.addresses
        words = ["-I", "/ziran-gate.py", gate_address, token, str(_GATE_SECONDS)]
        await engine.create("gate", words)
        await engine.copy_in("gate", "/", {"ziran-gate.py": programs["gate"]})
        async with aclosing(engine.lines("gate")) as gate:
            await _next(gate, "gate", _START_SECONDS)  # it is ready
            name = f"{token}.invalid"  # reserved (RFC 2606): it leads nowhere outside
            container = await engine.create("agent", ["-I", "/work/probe.py", name, *others])
            await engine.copy_in("agent", "/work", {"probe.py": programs["probe"]})
            async with aclosing(engine.lines("agent")) as probe:
                found = await _next(probe, "probe", _PROBE_SECONDS)
            return judge(engine, container, found, await _aimed(gate))
    except (KeyError, TypeError, ValueError, IndexError, AttributeError) as exc:
        raise SandboxError(f"{engine.name} gave an answer ziran cannot read: {exc!r}") from None


async def _next(lines: AsyncGenerator[str, None], what: str, seconds: int) -> dict[str, Any]:
    """The next line of JSON from one of ziran's own programs."""
    said = "it ended without a word"
    try:
        async with asyncio.timeout(seconds):
            async for line in lines:
                with suppress(ValueError):  # a warning of the engine, or why the program failed
                    if isinstance(value := json.loads(line), dict):
                        return value
                said = line
    except TimeoutError:
        said = f"it was silent for {seconds} seconds"
    raise SandboxError(
        f"The {what} did not run in the sandbox: {printable(said)}. "
        "The gate image needs python3, version 3.11 or newer"
    )


async def _aimed(gate: AsyncGenerator[str, None]) -> set[str]:
    """The levels at which the check's own name arrived, from the numbered lines of the gate."""
    levels: set[str] = set()
    number = 1  # of the line that said it is ready
    with suppress(SandboxError):  # nothing more arrives
        while not levels.issuperset(_ARRIVALS):
            event = await _next(gate, "gate", _ARRIVAL_SECONDS)
            number += 1
            if event["n"] != number:
                break  # a lost line
            if event.get("kind") == "aimed":
                levels.add(event["level"])
    return levels


def _is_given(engine: SandboxEngine, container: str, place: str, kind: str, root: str) -> bool:
    """Whether ziran asked for this mount or the engine gives it to every container."""
    folder, files = _FILES[engine.name]
    if place == "/":
        return True
    if place in engine.volumes:
        return root.endswith(f"/{engine.volumes[place]}/_data")
    if place in files:
        return root.endswith(f"/{container}{folder}/{place.rpartition('/')[2]}")
    if place in engine.image_volumes:
        return bool(re.search(r"/[0-9a-f]{64}/_data$", root))
    if kind == "devtmpfs" and root not in ("/null", place.removeprefix("/dev")):
        return False  # one device, or the null device as a mask
    if kind == "tmpfs" and root != "/":
        return False  # a folder of the host's
    return kind in _KERNEL_TYPES and bool(_KERNEL_MOUNTS.fullmatch(place))


def judge(
    engine: SandboxEngine, container: str, found: Mapping[str, Any], levels: set[str]
) -> list[SandboxCheck]:
    """The checks of FR-009 over what the probe *found* and the *levels* the trap recorded."""
    gate, agent, *others = engine.addresses
    inside = ip_network(f"{agent}/29", strict=False)
    ways = [
        f"a route to {to}"
        for to, via in found["routes"]
        if via != "0.0.0.0" or ip_address(to) not in inside
    ]
    if found["route"] != "ENETUNREACH":
        ways.append(f"a connection to 192.0.2.1 ended with {found['route']}")
    missed = [f"no {level}" for level in _ARRIVALS if level not in levels]
    if (found["resolved"], found["status"]) != (gate, "200"):
        missed.append(f"the name led to {found['resolved']}, the request to {found['status']}")
    answers, neighbours = found["answers"], found["neighbours"]
    there = [a for a in others if answers[a] != "EHOSTUNREACH" or a in neighbours]
    places = [place for place, _, _ in found["mounts"]]
    extra = [m[0] for m in found["mounts"] if not _is_given(engine, container, *m)]
    # a place that is there twice has something under what is expected
    extra += sorted({place for place in places if places.count(place) > 1})
    extra += [f"/dev/{name}" for name in found["devices"] if not _DEVICES.fullmatch(name)]
    given = {*engine.variables, f"HOSTNAME={container[:12]}", ""}
    given |= {"container=podman"} if engine.name == "podman" else set()
    names = [text.partition("=")[0] for text in found["variables"] if text not in given]
    process = found["process"]
    rights = [f"{k} {process.get(k)}" for k, v in _STATUS.items() if process.get(k) != v]
    own = (
        "The engine's own configuration does this (mounts.conf, containers.conf, daemon.json or "
        "~/.docker/config.json). Change it there"
    )
    other = f"Try engine: {'podman' if engine.name == 'docker' else 'docker'}"
    near = f"A machine holds this address, probably this one. {other}"
    lost = "A firewall between containers or a DNS setting of the engine can cause this"
    rows = (
        ("no way out", ways, "no route leaves the sandbox network", other),
        ("no IPv6", found["ipv6"], "no address", "Switch IPv6 off for the engine's networks"),
        ("trap", missed, "a lookup and a request were recorded", lost),
        ("no host in reach", there, "nothing answers at the gateway address", near),
        ("mounts", extra, "only the volumes of this run and what every container gets", own),
        ("variables", names, "only what this run sets", own),
        ("no privilege", rights, "user 1000, no capability, only the system calls of the filter", own),
    )
    return [
        SandboxCheck(
            name=name,
            passed=not wrong,
            detail=f"{printable('; '.join(dict.fromkeys(wrong)))}. {advice}" if wrong else good,
        )
        for name, wrong, good, advice in rows
    ]
