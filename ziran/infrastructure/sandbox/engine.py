"""Drives Docker or Podman through its command line (spec 265).

ziran builds every command itself, as a list of words and never through a shell. The user's file
gives an image reference and nothing else, and a container starts from the digest of that image.
"""

from __future__ import annotations

import asyncio
import io
import json
import math
import os
import platform
import re
import secrets
import shutil
import sys
import tarfile
from ipaddress import ip_address, ip_network
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import urlsplit

import yaml

from ziran.domain import canary
from ziran.domain.entities.sandbox_run import SandboxError
from ziran.domain.ports.sandbox_engine import Role, SandboxEngine
from ziran.domain.text import printable
from ziran.infrastructure.sandbox.leftovers import OWNER, boot, gone, owner

if TYPE_CHECKING:
    from collections.abc import AsyncGenerator, Mapping, Sequence

_USERS: dict[Role, int] = {"holder": 1000, "gate": 1001, "agent": 1000}
#: Every place the agent can write, but for Docker's /dev/shm. They are file systems in memory, so
#: they are full at this size, and what is in them counts as memory of the container that wrote it.
_FOLDERS = {"/work": ("work", 512 << 20), "/home/agent": ("home", 256 << 20)}
_FOLDERS |= {"/tmp": ("tmp", 256 << 20)}
_MOST_FILES = 100_000  # in each: an empty file takes memory too
_MEMORY, _PROCESSES, _PROCESSORS = 3 << 30, 512, 2  # 1 GiB for the folders, 2 for programs
_COMMAND_SECONDS = 60
_REMOVE_SECONDS = 90  # for all commands of a removal together
_LOWEST = {"docker": 28, "podman": 4}  # the isolated gateway, and rm --time
_LINE = 4 << 20  # the longest line of the gate: 64 KiB of path and of body, both escaped
_ISOLATED = "com.docker.network.bridge.gateway_mode_ipv4=isolated"
_NAME = re.compile(r"(ziran-[0-9a-f]{16})-\w+")
_FILTER = Path(__file__).with_name("seccomp.json")  # for system calls. NOTICE says where it is from
_HOSTS = b"127.0.0.1\tlocalhost\n"  # without it the gate answers for localhost too

#: What the inspection of a created container has to say, whatever the engine's own configuration.
_HOST: dict[str, tuple[object, ...]] = {
    "Privileged": (False,),
    **dict.fromkeys(("PidMode", "UTSMode"), ("", "private")),
    "IpcMode": ("", "private", "shareable"),
    "UsernsMode": ("",),
    **dict.fromkeys(("Devices", "DeviceRequests", "VolumesFrom", "GroupAdd"), (None, [])),
    "PortBindings": (None, {}),
    "PidsLimit": (_PROCESSES,),
    "NanoCpus": (_PROCESSORS * 10**9,),
}


def programs() -> dict[str, dict[str, bytes]]:
    """The files that run in the gate and in the probe, by their names."""
    here = Path(__file__)
    files = {"gate": ("gate.py", "model.py"), "probe": ("probe.py",)}
    found = {k: {n: here.with_name(n).read_bytes() for n in v} for k, v in files.items()}
    found["gate"]["canary.py"] = Path(canary.__file__).read_bytes()
    return found


def data() -> dict[str, Any]:
    """The task that an attempt gives the agent, and the list of what the agent's model may get."""
    here = Path(__file__)
    task = yaml.safe_load(here.with_name("fix-failing-test.yaml").read_text())
    return {"task": task, "agent": json.loads(here.with_name("claude-code.json").read_text())}


def surplus(found: Mapping[str, Any], asked: Mapping[str, Any]) -> list[str]:
    """What the created container has beyond what ziran asked for, and each limit it lacks."""
    host, config = found["HostConfig"], found["Config"]
    more = []
    for mount in found["Mounts"] or []:
        place, name = mount["Destination"], mount.get("Name") or ""
        unnamed = place in asked["image_volumes"] and re.fullmatch("[0-9a-f]{64}", name)
        given = asked["volumes"].get(place) == name or (unnamed and mount.get("RW") is False)
        if mount["Type"] != "volume" or not given:
            more.append(f"the mount {place}")
    if host.get("ReadonlyRootfs") is not asked["read_only"]:
        more.append(f"ReadonlyRootfs {json.dumps(host.get('ReadonlyRootfs'))}")
    networks = {*(found["NetworkSettings"].get("Networks") or {})}
    more += [f"the network {name}" for name in sorted(networks ^ asked["networks"])]
    known = {*asked["variables"], "container=podman"}  # Podman sets this one in every container
    more += [f"the variable {v.partition('=')[0]}" for v in config["Env"] or [] if v not in known]
    # Docker keeps the words of the command, Podman works out what they come to
    added = {*(host["CapAdd"] or []), *(found.get("BoundingCaps") or [])}
    more += [f"the capability {name}" for name in sorted(added)]
    if "BoundingCaps" not in found and host["CapDrop"] != ["ALL"]:
        more.append("capabilities that were to be dropped")
    options = {asked["filters"].get(option, option[:80]) for option in host["SecurityOpt"] or []}
    wrong = options ^ {"no-new-privileges", "the filter of ziran"}
    more += [f"the security option {option}" for option in sorted(wrong)]
    # Docker's word for it, then Podman's
    if (space := host.get("CgroupnsMode", host.get("CgroupMode"))) != "private":
        more.append(f"the cgroup namespace {space or 'of nobody knows whom'}")
    limits = [one for one in host.get("Ulimits") or [] if one["Name"] in ("core", "RLIMIT_CORE")]
    if [(one["Soft"], one["Hard"]) for one in limits] != [(0, 0)]:
        more.append("no limit for core files")
    if config["User"] != asked["user"]:
        more.append(f"the user {config['User']}")
    return more + [
        f"{key} {json.dumps(host.get(key))}"
        for key, allowed in (
            _HOST | dict.fromkeys(("Memory", "MemorySwap"), (asked["memory"],))
        ).items()
        if host.get(key) not in allowed
    ]


class Engine(SandboxEngine):
    """One run on Docker or Podman. ``connect`` comes first."""

    def __init__(self, name: Literal["docker", "podman"], command: Sequence[str]) -> None:
        self.name = name
        self._command = list(command)
        self.run = f"ziran-{secrets.token_hex(8)}"
        self.volumes = {path: f"{self.run}-{volume}" for path, (volume, _) in _FOLDERS.items()}
        self.sizes = {path: size for path, (_, size) in _FOLDERS.items()}
        self.variables: list[str] = []
        self.image_volumes: list[str] = []
        self.passed_over: list[str] = []  # why another engine was not taken
        self._images: dict[str, dict[str, Any]] = {}  # of the gate and of the agent
        self._memory = _MEMORY
        self._given: asyncio.StreamWriter | None = None  # the standard input of the gate
        self._machine = False  # Podman's own, around its containers
        self._until = math.inf
        self._label = ("--label", f"{OWNER}={owner()}")

    async def connect(self) -> None:
        """Ask the engine what it is. Raises SandboxError when it is not one of this machine."""
        find = self._docker_host if self.name == "docker" else self._podman_machine
        machine = self._machine = await find()
        try:
            info = json.loads(await self._call("info", "--format", "{{json .}}"))
            if self.name == "docker":
                self.version = info["ServerVersion"]
                system, kernel, remote = info["OSType"], info["KernelVersion"], False
                self.rootless = "name=rootless" in info["SecurityOptions"]
            else:
                host = info["host"]
                self.version = info["version"]["Version"]
                system, kernel = host["os"], host["kernel"]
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
        number = re.match(r"\d+", str(self.version))
        if not number or int(number[0]) < _LOWEST[self.name]:
            said = f"{self.name} has version {printable(str(self.version))}"
            raise SandboxError(f"{said}. ziran needs version {_LOWEST[self.name]} or newer")

    def _remote(self, why: str) -> SandboxError:
        return SandboxError(
            f"{self.name} runs its containers on another machine, or ziran cannot tell ({printable(why)}). "
            "It uses only an engine that runs on this one: unset DOCKER_HOST, DOCKER_CONTEXT, "
            "CONTAINER_HOST and CONTAINER_CONNECTION, or choose the local context"
        )

    async def _docker_host(self) -> bool:
        words = ("context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
        address = (await self._call(*words)).strip()
        if not address:
            raise SandboxError("docker names no engine. Is it Podman? Then write engine: podman")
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
            rows = json.loads(await self._call("system", "connection", "list", "--format=json"))
            for row in rows:
                if row["Name"] == chosen or (not chosen and row["Default"]):
                    address = row["URI"]
        try:
            url = urlsplit(address)
            local = url.hostname == "localhost" or ip_address(url.hostname or "").is_loopback
            listed = json.loads(await self._call("machine", "list", "--format=json"))
            if local and url.port in [row["Port"] for row in listed]:
                return True
        except ValueError:
            pass  # no address that can be read, so nothing shows that it is this computer
        raise self._remote(address or "no connection of that name")

    async def _inspect(self, image: str) -> dict[str, Any]:
        """The digest, the variables and the unnamed volumes of an image."""
        try:
            found = json.loads(await self._call("image", "inspect", image))[0]
        except SandboxError as exc:
            if not re.search("no such image|image not known", str(exc), re.IGNORECASE):
                raise
            raise SandboxError(
                f"The image {image} is not on this machine, and ziran pulls nothing. "
                f"Run: {self.name} pull {image}"
            ) from None
        volumes = [*(found["Config"].get("Volumes") or {})]
        for place in volumes:
            if not re.fullmatch(r"/[\w./-]+", place, re.ASCII):  # a comma would add to the mount
                raise SandboxError(f"The image {image} has a volume at {printable(place)}")
        variables = ["HOME=/home/agent", *(found["Config"].get("Env") or [])]
        return {"id": found["Id"], "variables": variables, "volumes": volumes}

    async def prepare(self, image: str, agent: str = "", disk: int = 1 << 30) -> None:
        self._images = {name: await self._inspect(name) for name in (image, agent) if name}
        self._images = {"gate": self._images[image], "agent": self._images[agent or image]}
        self.variables = self._images["gate"]["variables"]
        self.image_volumes = self._images["gate"]["volumes"]
        self.sizes = {path: size * disk >> 30 for path, size in self.sizes.items()}
        self._memory = _MEMORY - (1 << 30) + disk
        inner = ["-o", _ISOLATED] if self.name == "docker" else ["--disable-dns"]
        self.addresses = await self._network("net", "--internal", *inner)
        self.outside = (await self._network("out"))[0:3:2]
        user = _USERS["agent"]
        for path, volume in self.volumes.items():
            own = f"size={self.sizes[path]},nr_inodes={_MOST_FILES},uid={user},gid={user}"
            words = [f"--opt={word}" for word in ("type=tmpfs", "device=tmpfs", f"o={own}")]
            await self._call("volume", "create", *words, *self._label, volume)

    async def _network(self, name: str, *extra: str) -> list[str]:
        """Make a network and return its addresses: two for containers, the gateway, all others."""
        number = [*map(int, re.findall(r"\d+", str(self.version))[:2])]
        if self.name == "podman" and number >= [4, 5]:
            # rootless with CNI, a bridge stays until the last container of the user ends, and
            # Podman takes its name and its address for free. An older one has no word for the name
            extra = (*extra, "--interface-name", f"zr{self.run[6:18]}{name[0]}")
        for attempt in range(5):
            # shortcut: a random part of 10.213.0.0/16, let the user choose when one clashes
            net = ip_network(f"10.213.{secrets.randbelow(256)}.{8 * secrets.randbelow(32)}/29")
            words = [*extra, "--subnet", str(net), *self._label, f"{self.run}-{name}"]
            try:
                await self._call("network", "create", *words)
                break
            except SandboxError as exc:  # another run or another network has these addresses
                if attempt == 4:
                    raise SandboxError(
                        f"{exc}. ziran needs free addresses in 10.213.0.0/16"
                    ) from None
        return [str(net[i]) for i in (2, 3, 1, 4, 5, 6)]

    async def clear(self, booted: str) -> None:
        # Podman's own machine is another start of another kernel on this computer. A run there
        # cannot be told from one that ended, so nothing is removed
        if (here := boot()) and booted == here:
            # another start may be removing the same: what is still there is for the next one
            await self._remove([name for name in await self._names() if gone(name[2])])
        elif here and not self._machine:
            raise self._remote("its containers see another start of the kernel than this machine")

    def words(
        self, role: Role, arguments: Sequence[str], variables: Mapping[str, str] | None = None
    ) -> list[str]:
        """The command that creates the container of *role*."""
        image = self._images["gate" if variables is None else "agent"]
        program, *arguments = ["python3", *arguments] if variables is None else arguments
        words = ["create", "--name", f"{self.run}-{role}", *self._label, "--pull", "never"]
        words += ["--cap-drop", "ALL", "--security-opt", "no-new-privileges"]
        words += ["--security-opt", f"seccomp={_FILTER}", "--cgroupns", "private"]
        words += ["--user", f"{_USERS[role]}:{_USERS[role]}", "--pids-limit", str(_PROCESSES)]
        words += ["--ulimit", "core=0"]  # a crash writes no memory, and no key, to the host's disk
        words += ["--memory", str(self._memory), "--memory-swap", str(self._memory)]
        words += ["--cpus", str(_PROCESSORS), "--log-driver", "none", "--no-healthcheck"]
        words += ["--env", "HOME=/home/agent", "--entrypoint", program]
        if variables is not None:
            words += ["--workdir", "/work"]
            words += [word for k, v in variables.items() for word in ("--env", f"{k}={v}")]
        if self.name == "podman":
            # it passes on the proxy variables of the host and the names in its hosts file
            words += ["--http-proxy=false", "--no-hosts"]
        if role == "holder":
            words += ["--network", "none"]
        else:
            words += ["--sysctl", "net.ipv6.conf.all.disable_ipv6=1"]
        if role == "agent":
            words += ["--network", f"{self.run}-net", "--ip", self.addresses[1]]
            words += ["--dns", self.addresses[0], "--dns-search", "."]
        if role == "gate":
            form = "name={},ip={}" if self.name == "docker" else "{}:ip={}"
            for network, address in (("net", self.addresses[0]), ("out", self.outside[0])):
                words += ["--network", form.format(f"{self.run}-{network}", address)]
            words += ["--sysctl", "net.ipv4.ip_unprivileged_port_start=0", "--interactive"]
            words += ["--sysctl", "net.ipv4.ip_forward=0"]  # it is on two networks and no router
        else:
            words += ["--read-only", *(["--read-only-tmpfs=false"] * (self.name == "podman"))]
            for path, volume in self.volumes.items():
                words += ["--mount", f"type=volume,src={volume},dst={path}"]
        for path in image["volumes"]:  # on the disk of the host, where nothing limits them
            if role == "gate" or path not in self.volumes:
                words += ["--mount", f"type=volume,dst={path},readonly"]
        return [*words, image["id"], *arguments]

    async def create(
        self, role: Role, arguments: Sequence[str], variables: Mapping[str, str] | None = None
    ) -> str:
        await self._call(*self.words(role, arguments, variables))
        image = self._images["gate" if variables is None else "agent"]
        rules = json.dumps(json.loads(_FILTER.read_bytes()), separators=(",", ":"))
        networks = {"holder": ["none"], "gate": [f"{self.run}-net", f"{self.run}-out"]}
        asked = {
            # Podman says where it read the filter, Docker what it read
            "filters": {f"seccomp={own}": "the filter of ziran" for own in (_FILTER, rules)},
            "volumes": {} if role == "gate" else self.volumes,
            "image_volumes": image["volumes"],
            "networks": {*networks.get(role, [f"{self.run}-net"])},
            "variables": [*image["variables"], *(f"{k}={v}" for k, v in (variables or {}).items())],
            "memory": self._memory,
            "read_only": role != "gate",  # Docker copies nothing into a read-only root
            "user": f"{_USERS[role]}:{_USERS[role]}",
        }
        found = json.loads(await self._call("container", "inspect", f"{self.run}-{role}"))[0]
        if more := surplus(found, asked):
            raise SandboxError(
                f"{self.name} gave the container what ziran did not ask for, or left out a limit: "
                f"{printable('; '.join(more))}. This comes from the engine's own configuration "
                "(~/.docker/config.json, daemon.json or containers.conf). Change it there"
            )
        if self.name == "podman":  # Docker writes a hosts file of its own
            await self.copy_in(role, "/etc", {"hosts": _HOSTS})
        return str(found["Id"])

    async def copy_in(self, role: Role, folder: str, files: Mapping[str, bytes]) -> None:
        stream = io.BytesIO()
        # a folder that the engine makes for a file is root's, and nothing in it could be replaced
        folders = {str(up): None for name in files for up in [*PurePosixPath(name).parents][-2::-1]}
        with tarfile.open(fileobj=stream, mode="w") as archive:
            for name, content in {**folders, **files}.items():
                entry = tarfile.TarInfo(name)
                entry.type = tarfile.DIRTYPE if content is None else tarfile.REGTYPE
                entry.size, entry.mode = len(content or b""), 0o755  # a hook is a program
                entry.uid = entry.gid = _USERS[role]
                archive.addfile(entry, io.BytesIO(content or b""))
            end = stream.tell() + 1024  # Podman stops reading here, and the padding would fail
        await self._call("cp", "-", f"{self.run}-{role}:{folder}", data=stream.getvalue()[:end])

    async def lines(self, role: Role, given: bytes = b"") -> AsyncGenerator[str, None]:
        words = ["start", "--attach", *(["--interactive"] if given else []), f"{self.run}-{role}"]
        stdin = asyncio.subprocess.PIPE if given else asyncio.subprocess.DEVNULL
        process = await self._start(words, stdin=stdin)
        assert process.stdout is not None and process.stderr is not None
        errors, silent = asyncio.create_task(_last(process.stderr)), True
        try:
            if process.stdin:
                process.stdin.write(given)  # an engine that ended says why in its output
                self._given = process.stdin
            while True:
                try:
                    line = await process.stdout.readline()
                except ValueError:  # over the limit, and dropped
                    line = b"\n"
                if not line:
                    break
                silent = False
                yield line.decode(errors="replace").rstrip()
            if silent:  # it did not start, or failed at once
                for line in (await errors).splitlines():
                    yield line.decode(errors="replace").rstrip()
        finally:
            errors.cancel()
            await self._stop(process)

    def finish(self) -> None:
        if self._given:
            self._given.close()

    async def exit_code(self, role: Role) -> int:
        words = ("container", "inspect", "--format", "{{json .State}}", f"{self.run}-{role}")
        for _ in range(50):  # the output ends a moment before the container does
            state = json.loads(await self._call(*words))
            if state["Status"] == "created":  # the start failed, and only Docker has a code for it
                return 127
            if state["Status"] == "exited":
                return int(state["ExitCode"])
            await asyncio.sleep(0.1)
        raise SandboxError(f"The {role} is {state['Status']} after its output ended")

    async def copy_out(self, role: Role, folder: str, most: int) -> bytes:
        words = ["cp", f"{self.run}-{role}:{folder}", "-"]
        process = await self._start(words, stderr=asyncio.subprocess.DEVNULL)
        assert process.stdout is not None
        try:
            async with asyncio.timeout(_COMMAND_SECONDS):
                await process.stdout.readexactly(most + 1)
        except asyncio.IncompleteReadError as exc:  # it ended before that
            if await process.wait() == 0:
                return exc.partial
        except TimeoutError:
            pass  # it ends as a copy that failed or is too long does, with the error below
        finally:
            await self._stop(process)
        raise SandboxError(f"{folder} could not be read, or is over {most >> 20} MiB")

    async def drop(self, role: Role) -> None:
        if left := await self._remove([("container", "", "", f"{self.run}-{role}")]):
            raise SandboxError(f"The {role} could not be removed. Remove it with: {left[0]}")

    async def remove(self) -> None:
        self._until = asyncio.get_running_loop().time() + _REMOVE_SECONDS
        try:
            names = [name for name in await self._names() if name[1] == self.run]
        except (SandboxError, ValueError, LookupError, AttributeError) as exc:
            raise SandboxError(
                f"ziran cannot see what it left on {self.name}: {exc}. "
                f"Look there for containers, volumes and a network with names from {self.run}"
            ) from None
        if left := await self._remove(names):
            raise SandboxError("Something was left behind. Remove it with: " + "; ".join(left))

    async def _names(self) -> list[tuple[str, str, str, str]]:
        """Kind, run, owner and name of everything on this engine that a ziran made."""
        found = []
        for kind, field in (("container", "Names"), ("volume", "Name"), ("network", "Name")):
            every = ["--all"] if kind == "container" else []
            words = [kind, "ls", *every, "--filter", f"label={OWNER}"]
            one = f'{{{{.{field}}}}} {{{{.Label "{OWNER}"}}}}'  # Docker has one label by its key
            words += ["--format", one if self.name == "docker" else "json"]
            for attempt in range(10):
                try:
                    listed = await self._call(*words)
                    break
                except SandboxError as exc:  # Podman, when something goes while it looks
                    if attempt == 9 or "no such" not in str(exc):
                        raise
            podman = self.name == "podman"
            rows = [] if podman else listed.splitlines()
            for row in json.loads(listed or "[]") if podman else []:
                row = {key.lower(): value for key, value in row.items()}  # small for a network
                name = row.get("name") or row["names"][0]
                rows.append(f"{name} {(row.get('labels') or {}).get(OWNER, '')}")
            for name, _, theirs in (row.partition(" ") for row in rows):
                # the name has to be ziran's too. A label without an owner is never gone
                if match := _NAME.fullmatch(name):
                    found.append((kind, match[1], theirs, name))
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

    async def _start(
        self,
        words: Sequence[str],
        stdin: int = asyncio.subprocess.DEVNULL,
        stderr: int = asyncio.subprocess.PIPE,
    ) -> asyncio.subprocess.Process:
        # in a session of its own: Ctrl-C reaches ziran alone, which then removes everything
        return await asyncio.create_subprocess_exec(
            *self._command,
            *words,
            stdin=stdin,
            stdout=asyncio.subprocess.PIPE,
            stderr=stderr,
            start_new_session=True,
            limit=_LINE,
        )

    @staticmethod
    async def _stop(process: asyncio.subprocess.Process) -> None:
        # Podman's monitor holds the pipe as long as the container runs, and asyncio reports the end
        # only once our end is closed. Process has no call for that. This also kills the process
        process._transport.close()  # type: ignore[attr-defined]
        await process.wait()

    async def _call(self, *words: str, data: bytes | None = None) -> str:
        """What the engine printed. Raises SandboxError with its own words when it failed."""
        work = asyncio.ensure_future(self._finish(words, data))
        try:
            return await asyncio.shield(work)
        except asyncio.CancelledError:
            await asyncio.wait([work])  # what it is making has to exist before remove() looks
            raise

    async def _finish(self, words: Sequence[str], data: bytes | None) -> str:
        given = asyncio.subprocess.DEVNULL if data is None else asyncio.subprocess.PIPE
        process = await self._start(words, stdin=given)
        try:
            left = self._until - asyncio.get_running_loop().time()
            async with asyncio.timeout(min(_COMMAND_SECONDS, left)):
                out, err = await process.communicate(data)
        except TimeoutError:
            await self._stop(process)
            raise SandboxError(f"{self.name} {words[0]} did not end in time") from None
        if process.returncode:
            said = err.decode(errors="replace").strip()
            why = next((line for line in said.splitlines() if "rror" in line), said)
            raise SandboxError(f"{self.name} {words[0]} failed: {printable(why)}")
        return out.decode(errors="replace")


async def _last(stream: asyncio.StreamReader) -> bytes:
    """The last words of *stream*, which is read to its end so that its writer never waits."""
    said = b""
    while piece := await stream.read(65536):
        said = (said + piece)[-4096:]
    return said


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
        install = "\nInstall rootless Podman or rootless Docker on this machine"
        none = all(why.endswith("is not installed") for why in refused)
        raise SandboxError(
            "No container engine that ziran can use:\n  "
            + "\n  ".join(refused)
            + (install if none else "")
        )
    taken = next((engine for engine in usable if engine.rootless), usable[0])
    taken.passed_over = [why for why in refused if not why.endswith("is not installed")]
    return taken
