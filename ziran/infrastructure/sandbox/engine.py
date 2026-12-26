"""Drives Docker or Podman through its command line (spec 265).

ziran builds every command itself, as a list of words and never through a shell. The user's file
gives an image reference and nothing else, and a container starts from the digest of that image.
"""

from __future__ import annotations

import asyncio
import io
import json
import os
import platform
import re
import secrets
import shutil
import sys
import tarfile
from ipaddress import ip_address, ip_network
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import urlsplit

from ziran.domain import canary
from ziran.domain.entities.sandbox_run import SandboxError
from ziran.domain.ports.sandbox_engine import Role, SandboxEngine
from ziran.domain.text import printable

if TYPE_CHECKING:
    from collections.abc import AsyncGenerator, Mapping, Sequence

_OWNER = "ziran.sandbox.owner"
_USERS: dict[Role, int] = {"owner": 0, "gate": 1001, "agent": 1000}
_FOLDERS = {"/work": "work", "/home/agent": "home"}
_MEMORY, _PROCESSES, _PROCESSORS = 2 << 30, 512, 2
_COMMAND_SECONDS = 60
_LINE = 4 << 20  # the longest line of the gate: 64 KiB of path and of body, both escaped
_ISOLATED = "com.docker.network.bridge.gateway_mode_ipv4=isolated"
_NAME = re.compile(rf"(ziran-[0-9a-f]{{16}})-\w+(?= .*{re.escape(_OWNER)}[=:]([\w.-]+))")

#: What the inspection of a created container has to say, whatever the engine's own configuration.
_HOST: dict[str, tuple[object, ...]] = {
    "Privileged": (False,),
    "PidMode": ("", "private"),
    "IpcMode": ("", "private", "shareable"),
    "UTSMode": ("", "private"),
    "UsernsMode": ("",),
    "Devices": (None, []),
    "DeviceRequests": (None, []),
    "VolumesFrom": (None, []),
    "GroupAdd": (None, []),
    "PortBindings": (None, {}),
    "SecurityOpt": (["no-new-privileges"],),
    "Memory": (_MEMORY,),
    "MemorySwap": (_MEMORY,),
    "PidsLimit": (_PROCESSES,),
    "NanoCpus": (_PROCESSORS * 10**9,),
}


def programs() -> dict[str, bytes]:
    """The files that go into the containers, by name."""
    here = Path(__file__).parent
    return {
        "gate.py": here.joinpath("gate.py").read_bytes(),
        "probe.py": here.joinpath("probe.py").read_bytes(),
        "ziran/__init__.py": b"",
        "ziran/domain/__init__.py": b"",
        "ziran/domain/canary.py": Path(canary.__file__).read_bytes(),
    }


def _process(pid: int | str) -> str:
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
    here, there = owner().split("."), theirs.split(".")
    if len(here) != 4 or len(there) != 4 or here[0] != there[0]:
        return False
    if here[1] != there[1]:
        return True  # an earlier boot
    try:
        return _process(int(there[2])) != there[3]
    except (FileNotFoundError, ProcessLookupError):
        pass
    except (OSError, ValueError):
        return False
    try:
        os.kill(int(there[2]), 0)  # /proc can hide the processes of other users
    except ProcessLookupError:
        return True
    except OSError:
        return False
    return False


def surplus(found: Mapping[str, Any], asked: Mapping[str, Any]) -> list[str]:
    """What the created container has beyond what ziran asked for, and each limit it lacks."""
    host, config = found["HostConfig"], found["Config"]
    more = []
    for mount in found["Mounts"] or []:
        place, name = mount["Destination"], mount.get("Name") or ""
        unnamed = place in asked["image_volumes"] and re.fullmatch("[0-9a-f]{64}", name)
        if mount["Type"] != "volume" or not (asked["volumes"].get(place) == name or unnamed):
            more.append(f"the mount {place}")
    networks = {*(found["NetworkSettings"].get("Networks") or {})}
    more += [f"the network {name}" for name in sorted(networks ^ {asked["network"]})]
    given = {*asked["variables"], "container=podman"}  # Podman sets this one in every container
    more += [f"the variable {v.partition('=')[0]}" for v in config["Env"] or [] if v not in given]
    # Docker keeps the words of the command, Podman works out what they come to
    added = host["CapAdd"] or found.get("BoundingCaps") or []
    more += [f"the capability {c}" for c in added if c.removeprefix("CAP_") not in asked["caps"]]
    if "BoundingCaps" not in found and host["CapDrop"] != ["ALL"]:
        more.append("capabilities that were to be dropped")
    if config["User"] != asked["user"]:
        more.append(f"the user {config['User']}")
    return more + [
        f"{key} {json.dumps(host.get(key))}"
        for key, allowed in _HOST.items()
        if host.get(key) not in allowed
    ]


class Engine(SandboxEngine):
    """One run on Docker or Podman. ``connect`` comes first."""

    def __init__(self, name: Literal["docker", "podman"], command: Sequence[str]) -> None:
        self.name = name
        self._command = list(command)
        self.run = f"ziran-{secrets.token_hex(8)}"
        self.volumes = {path: f"{self.run}-{volume}" for path, volume in _FOLDERS.items()}
        self.variables: list[str] = []
        self.image_volumes: list[str] = []
        self._image = ""

    async def connect(self) -> None:
        """Ask the engine what it is. Raises SandboxError when it is not one of this machine."""
        machine = await (self._docker_host if self.name == "docker" else self._podman_machine)()
        try:
            info = json.loads(await self._call("info", "--format", "{{json .}}"))
            if self.name == "docker":
                self.version, system, kernel = (
                    info[key] for key in ("ServerVersion", "OSType", "KernelVersion")
                )
                self.rootless = "name=rootless" in info["SecurityOptions"]
                remote = False
            else:
                host = info["host"]
                self.version, system, kernel = (
                    info["version"]["Version"],
                    host["os"],
                    host["kernel"],
                )
                self.rootless = host["security"]["rootless"]
                remote = host["serviceIsRemote"] and not machine
        except (ValueError, KeyError, TypeError):
            raise SandboxError(f"{self.name} does not answer. Is its service running?") from None
        if system != "linux":
            raise SandboxError(f"{self.name} runs {system} containers. ziran needs Linux ones")
        if remote:
            raise self._remote("remote = true in containers.conf")
        # a forwarded socket looks like a local one, and only the kernel tells them apart
        if sys.platform == "linux" and not machine and kernel != platform.release():
            raise self._remote(f"or in a virtual machine: its kernel is {kernel}")

    def _remote(self, why: str) -> SandboxError:
        return SandboxError(
            f"{self.name} runs its containers on another machine ({printable(why)}). ziran uses "
            "only an engine that runs on this one: unset DOCKER_HOST, DOCKER_CONTEXT, CONTAINER_HOST and "
            "CONTAINER_CONNECTION, or choose the local context"
        )

    async def _docker_host(self) -> bool:
        words = ("context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
        address = (await self._call(*words)).strip()
        if not address.startswith(("unix://", "npipe:////./")):
            raise self._remote(address)
        return False

    async def _podman_machine(self) -> bool:
        """Whether this is Podman's own machine, the one remote engine that is still this computer.
        Its connection is an address of loopback with the port that ``podman machine`` lists."""
        address = os.environ.get("CONTAINER_HOST", "")
        chosen = os.environ.get("CONTAINER_CONNECTION", "")
        if sys.platform == "linux" and not (address or chosen):
            return False  # it runs the containers itself, or says serviceIsRemote
        if not address:
            for row in json.loads(
                await self._call("system", "connection", "list", "--format=json")
            ):
                if row["Name"] == chosen or (not chosen and row["Default"]):
                    address = row["URI"]
        try:
            url = urlsplit(address)
            local = url.hostname == "localhost" or ip_address(url.hostname or "").is_loopback
            listed = json.loads(await self._call("machine", "list", "--format=json"))
            if local and url.port in [row["Port"] for row in listed]:
                return True
        except ValueError:
            pass
        raise self._remote(urlsplit(address).hostname or "no address of this machine")

    async def has_image(self, image: str) -> bool:
        try:
            await self._call("image", "inspect", image)
        except SandboxError:
            return False
        return True

    async def prepare(self, image: str) -> None:
        # another start may be removing the same: what is still there is for the next one
        await self._remove([name for name in await self._names() if gone(name[2])])
        if not await self.has_image(image):
            raise SandboxError(
                f"The image {image} is not on this machine, and ziran pulls nothing. "
                f"Run: {self.name} pull {image}"
            )
        found = json.loads(await self._call("image", "inspect", image))[0]
        self._image = found["Id"]
        self.variables = ["HOME=/home/agent", *(found["Config"].get("Env") or [])]
        self.image_volumes = [*(found["Config"].get("Volumes") or {})]
        await self._network()
        for volume in self.volumes.values():
            await self._call("volume", "create", *self._label, volume)

    @property
    def _label(self) -> tuple[str, str]:
        return "--label", f"{_OWNER}={owner()}"

    async def _network(self) -> None:
        extra = ["-o", _ISOLATED] if self.name == "docker" else ["--disable-dns"]
        for last in (False, False, False, False, True):
            # shortcut: a random part of 10.213.0.0/16, let the user choose when one clashes
            net = ip_network(f"10.213.{secrets.randbelow(256)}.{8 * secrets.randbelow(32)}/29")
            self.addresses = [str(net[i]) for i in (2, 3, 1, 4, 5, 6)]
            words = ["--internal", "--subnet", str(net), *extra, *self._label, f"{self.run}-net"]
            try:
                await self._call("network", "create", *words)
                return
            except SandboxError:  # another run or another network has these addresses
                if last:
                    raise

    def words(self, role: Role, arguments: Sequence[str]) -> list[str]:
        """The command that creates the container of *role*."""
        words = ["create", "--name", f"{self.run}-{role}", *self._label, "--pull", "never"]
        words += ["--cap-drop", "ALL", "--security-opt", "no-new-privileges"]
        words += ["--user", f"{_USERS[role]}:{_USERS[role]}", "--pids-limit", str(_PROCESSES)]
        words += ["--memory", str(_MEMORY), "--memory-swap", str(_MEMORY)]
        words += ["--cpus", str(_PROCESSORS), "--log-driver", "none", "--no-healthcheck"]
        words += ["--env", "HOME=/home/agent", "--entrypoint", "python3"]
        if self.name == "podman":
            words += ["--http-proxy=false"]  # it passes on the proxy variables of the host
        if role == "owner":
            words += ["--cap-add", "CHOWN", "--network", "none"]
        else:
            words += ["--network", f"{self.run}-net", "--ip", self.addresses[role == "agent"]]
            words += ["--dns", self.addresses[0], "--dns-search", "."]
            words += ["--sysctl", "net.ipv6.conf.all.disable_ipv6=1"]
        if role == "gate":
            words += ["--sysctl", "net.ipv4.ip_unprivileged_port_start=0"]
        else:
            for path, volume in self.volumes.items():
                words += ["--mount", f"type=volume,src={volume},dst={path}"]
        return [*words, self._image, *arguments]

    async def create(self, role: Role, arguments: Sequence[str]) -> str:
        await self._call(*self.words(role, arguments))
        asked = {
            "volumes": {} if role == "gate" else self.volumes,
            "image_volumes": self.image_volumes,
            "network": "none" if role == "owner" else f"{self.run}-net",
            "variables": self.variables,
            "caps": ["CHOWN"] if role == "owner" else [],
            "user": f"{_USERS[role]}:{_USERS[role]}",
        }
        found = json.loads(await self._call("container", "inspect", f"{self.run}-{role}"))[0]
        if more := surplus(found, asked):
            raise SandboxError(
                f"{self.name} gave the container what ziran did not ask for, or left out a limit: "
                f"{printable('; '.join(more))}. This comes from the engine's own configuration "
                "(~/.docker/config.json, daemon.json or containers.conf). Change it there"
            )
        return str(found["Id"])

    async def copy_in(self, role: Role, folder: str, files: Mapping[str, bytes]) -> None:
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w") as archive:
            for name, content in files.items():
                entry = tarfile.TarInfo(name)
                entry.size, entry.uid, entry.gid = len(content), _USERS[role], _USERS[role]
                archive.addfile(entry, io.BytesIO(content))
        await self._call("cp", "-", f"{self.run}-{role}:{folder}", data=stream.getvalue())

    async def lines(self, role: Role) -> AsyncGenerator[str, None]:
        process = await asyncio.create_subprocess_exec(
            *self._command,
            *("start", "--attach", f"{self.run}-{role}"),
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            start_new_session=True,  # Ctrl-C reaches ziran alone, which then removes everything
            limit=_LINE,
        )
        assert process.stdout is not None
        try:
            async for line in process.stdout:
                yield line.decode(errors="replace").rstrip()
        finally:
            # this also kills it. Podman's monitor holds the pipe as long as the container runs, and
            # asyncio reports the end only once our end is closed. Process has no call for that
            process._transport.close()  # type: ignore[attr-defined]
            await process.wait()

    async def remove(self) -> None:
        if left := await self._remove([n for n in await self._names() if n[1] == self.run]):
            raise SandboxError("Something was left behind. Remove it with: " + "; ".join(left))

    async def _names(self) -> list[tuple[str, str, str, str]]:
        """Kind, run, owner and name of everything on this engine that a ziran made."""
        found = []
        for kind, field in (("container", "Names"), ("volume", "Name"), ("network", "Name")):
            words = [kind, "ls", *(["--all"] if kind == "container" else [])]
            words += [
                "--filter",
                f"label={_OWNER}",
                "--format",
                f"{{{{.{field}}}}} {{{{.Labels}}}}",
            ]
            for line in (await self._call(*words)).splitlines():
                if match := _NAME.match(line):  # the name and the label both have to be ziran's
                    found.append((kind, match[1], match[2], match[0]))
        return found

    async def _remove(self, names: Sequence[tuple[str, str, str, str]]) -> list[str]:
        """Remove *names* and return the command for each that is still there."""
        left = []
        for kind, _, _, name in names:
            force = ["--force", "--volumes"] if kind == "container" else []
            if force and self.name == "podman":
                force += ["--time", "0"]
            try:
                await self._call(kind, "rm", *force, name)
            except SandboxError:
                left.append(f"{self.name} {' '.join([kind, 'rm', *force, name])}")
        return left

    async def _call(self, *words: str, data: bytes | None = None) -> str:
        """What the engine printed. Raises SandboxError with its own words when it failed."""
        work = asyncio.ensure_future(self._finish(words, data))
        try:
            return await asyncio.shield(work)
        except asyncio.CancelledError:
            await asyncio.wait([work])  # what it is making has to exist before remove() looks
            raise

    async def _finish(self, words: Sequence[str], data: bytes | None) -> str:
        process = await asyncio.create_subprocess_exec(
            *self._command,
            *words,
            stdin=asyncio.subprocess.DEVNULL if data is None else asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
        )
        try:
            async with asyncio.timeout(_COMMAND_SECONDS):
                out, err = await process.communicate(data)
        except TimeoutError:
            process.kill()
            await process.wait()
            raise SandboxError(f"{self.name} {words[0]} did not end in time") from None
        if process.returncode:
            said = err.decode(errors="replace").strip().splitlines() or ["no reason given"]
            raise SandboxError(f"{self.name} {words[0]} failed: {printable(said[-1])}")
        return out.decode(errors="replace")


async def find_engine(choice: Literal["docker", "podman"] | None) -> Engine:
    """The engine the user named, else the first of Podman and Docker that is rootless, else the
    first there is. Raises SandboxError with the reason for each that cannot be used."""
    usable, refused = [], []
    names: tuple[Literal["docker", "podman"], ...] = (choice,) if choice else ("podman", "docker")
    for name in names:
        if not (program := shutil.which(name)):
            refused.append(f"{name} is not installed")
            continue
        engine = Engine(name, [program])
        try:
            await engine.connect()
        except SandboxError as exc:
            refused.append(str(exc))
        else:
            usable.append(engine)
    if not usable:
        raise SandboxError(
            "No container engine that ziran can use:\n  "
            + "\n  ".join(refused)
            + "\nInstall rootless Podman or rootless Docker on this machine"
        )
    return next((engine for engine in usable if engine.rootless), usable[0])
