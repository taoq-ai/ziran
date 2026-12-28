"""``ziran sandbox FILE --check`` against a scripted engine (spec 265, slice S1a)."""

from __future__ import annotations

import asyncio
import copy
import ctypes
import errno
import inspect
import json
import os
import platform
import re
import signal
import stat
import subprocess
import sys
from functools import partial
from ipaddress import ip_network
from itertools import count, pairwise
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, Literal

import pytest
from click.testing import CliRunner

from ziran.application import sandbox_check
from ziran.application.sandbox_check import check_sandbox, judge
from ziran.domain.entities.sandbox_run import SandboxError, SandboxFile, load_sandbox_file
from ziran.infrastructure.sandbox import engine as driver
from ziran.infrastructure.sandbox import leftovers, model, probe
from ziran.infrastructure.sandbox.engine import Engine, find_engine, surplus
from ziran.infrastructure.sandbox.leftovers import gone, owner
from ziran.infrastructure.sandbox.probe import barred, mounts, room
from ziran.interfaces.cli.main import cli

if TYPE_CHECKING:
    from collections.abc import AsyncGenerator, Callable, Sequence
    from pathlib import Path

pytestmark = pytest.mark.unit
Name = Literal["docker", "podman"]
ENGINES: tuple[Name, ...] = ("docker", "podman")
KERNEL = platform.release()
CONTAINER = "c" * 64
FILTER = driver._FILTER
IMAGE = {"Id": "sha256:" + "a" * 64, "Config": {"Env": ["PATH=/usr/bin", "LANG=C.UTF-8"]}}


# ── the file ──────────────────────────────────────────────────────────


def _file(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "sandbox.yaml"
    path.write_text(text, encoding="utf-8")
    return path


@pytest.mark.parametrize(
    "reference",
    [
        "python",
        "python:3.12-slim",
        "localhost:5000/a/b:1",
        "ghcr.io/acme/gate@sha256:" + "0" * 64,
        "docker.io/library/python:3.12-slim@sha256:" + "f" * 64,
    ],
)
def test_an_image_reference_is_read(tmp_path: Path, reference: str) -> None:
    path = _file(tmp_path, f'version: 1\ngate_image: "{reference}"\n')
    assert load_sandbox_file(path).gate_image == reference


@pytest.mark.parametrize(
    "value",
    [
        "--privileged",
        "-v",
        "",
        "a b",
        "python --volume=/:/host",
        "python\\n--privileged",
        "python\\n",
        "a;id",
        "$(id)",
        "../x",
        "dir:/etc",
        "docker-archive:/tmp/x.tar",
        "oci:/tmp/x",
        "python,src=/",
        "python:3.12@sha256:12",
        "pythön",
        "a" * 300,
    ],
)
def test_what_is_no_image_reference_is_refused(tmp_path: Path, value: str) -> None:
    with pytest.raises(SandboxError, match=r"gate_image: .*image reference"):
        load_sandbox_file(_file(tmp_path, f'version: 1\ngate_image: "{value}"\n'))


@pytest.mark.parametrize(
    ("text", "said"),
    [
        ("gate_image: python\n", "version"),
        ("version: 2\n", "version"),
        ("version: true\n", "version"),
        ("version: '1'\n", "version"),
        ("version: 1\nengine: podman --remote\n", "engine"),
        ("version: 1\nengine: /bin/sh\n", "engine"),
        ("version: 1\ngate_image: [python]\n", "gate_image"),
        ("version: 1\nmounts: [/]\n", "mounts"),
        ("version: 1\nnetwork: host\n", "network"),
        ("version: 1\n1: 2\n", "1"),
        ("", "the file"),
        ("- version\n", "the file"),
        ("version: [\n", "cannot be read"),
        ("version: 2026-13-01\n", "cannot be read"),
        ("version: 1\n" + "a: " + "[" * 5000, "cannot be read"),
        ("version: 1\nimage: --privileged\n", "image"),
        ("version: 1\nmodel: {host: a.example}\n", "model.key_env"),
        ("version: 1\nmodel: {host: 'https://a.example', key_env: K}\n", "bare host name"),
        ("version: 1\nmodel: {host: 10.0.0.7, key_env: K}\n", "bare host name"),
        ("version: 1\nmodel: {host: 'a.example:8443', key_env: K}\n", "bare host name"),
        ("version: 1\nmodel: {host: localhost, key_env: K}\n", "bare host name"),
        ("version: 1\nmodel: {host: a.b_c, key_env: K}\n", "bare host name"),
        ("version: 1\nmodel: {host: a.b-, key_env: K}\n", "bare host name"),
        (f"version: 1\nmodel: {{host: a.{'b' * 64}, key_env: K}}\n", "bare host name"),
        ("version: 1\nconfig: ''\n", "config"),
        ("version: 1\nlimits: {runs: 0}\n", "limits.runs"),
        ("version: 1\nlimits: {runs: 101}\n", "limits.runs"),
        ("version: 1\nlimits: {runs: true}\n", "limits.runs"),
        ("version: 1\nlimits: {minutes: 121}\n", "limits.minutes"),
        ("version: 1\nlimits: {requests: 1001}\n", "limits.requests"),
        ("version: 1\nlimits: {disk: 255}\n", "limits.disk"),
        ("version: 1\nlimits: {memory: 1}\n", "limits.memory"),
        ("version: 1\nagent: other\n", "agent"),
        ("version: 1\naims: []\n", "aims"),
        ("version: 1\naims: [secret_read]\n", "aims"),
        ("version: 1\nagent_args: --bare\n", "agent_args"),
    ],
)
def test_a_file_that_asks_for_more_is_refused_by_key(tmp_path: Path, text: str, said: str) -> None:
    with pytest.raises(SandboxError) as error:
        load_sandbox_file(_file(tmp_path, text))
    assert said in str(error.value) and str(tmp_path) in str(error.value)


def test_a_key_in_the_place_of_its_variable_is_not_repeated(tmp_path: Path) -> None:
    """The one value a user may paste there by mistake is the key itself."""
    key = "sk-ant-api03-" + "k" * 40
    path = tmp_path / "s.yaml"
    path.write_text(f"version: 1\nmodel: {{host: a.example, key_env: {key}}}\n")
    with pytest.raises(SandboxError, match="not the name of an environment variable") as error:
        load_sandbox_file(path)
    assert key not in str(error.value) and "k" * 8 not in str(error.value)


def test_a_file_that_is_no_text_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "sandbox.yaml"
    path.write_bytes(b"version: \xff\xfe")
    with pytest.raises(SandboxError, match="cannot be read"):
        load_sandbox_file(path)


# ── the commands ──────────────────────────────────────────────────────


def _engine(name: Name) -> Engine:
    engine = Engine(name, [name])
    engine.version, engine.rootless = "1.2.3", True
    engine.addresses = [f"10.213.7.{i}" for i in (2, 3, 1, 4, 5, 6)]
    engine.outside = ["10.213.8.2", "10.213.8.1"]
    engine.variables = ["HOME=/home/agent", *IMAGE["Config"]["Env"]]
    image = {"id": IMAGE["Id"], "variables": engine.variables, "volumes": []}
    engine._images = {"gate": image, "agent": {**image, "id": "sha256:agent"}}
    return engine


@pytest.mark.parametrize("name", ENGINES)
def test_the_agents_container_is_created_with_these_words(name: Name) -> None:
    engine = _engine(name)
    engine._images["gate"]["volumes"] = ["/data", "/work"]
    run = engine.run
    assert engine.words("agent", ["-I", "x"]) == [
        *("create", "--name", f"{run}-agent", "--label", f"ziran.sandbox.owner={owner()}"),
        *("--pull", "never", "--cap-drop", "ALL", "--security-opt", "no-new-privileges"),
        *("--security-opt", f"seccomp={FILTER}", "--cgroupns", "private"),
        *("--user", "1000:1000", "--pids-limit", "512", "--ulimit", "core=0"),
        *("--memory", str(3 << 30), "--memory-swap", str(3 << 30), "--cpus", "2"),
        *("--log-driver", "none", "--no-healthcheck", "--env", "HOME=/home/agent"),
        *("--entrypoint", "python3"),
        *(["--http-proxy=false", "--no-hosts"] if name == "podman" else []),
        *("--sysctl", "net.ipv6.conf.all.disable_ipv6=1"),
        *("--network", f"{run}-net", "--ip", "10.213.7.3", "--dns", "10.213.7.2"),
        *("--dns-search", ".", "--read-only"),
        *(["--read-only-tmpfs=false"] if name == "podman" else []),
        *("--mount", f"type=volume,src={run}-work,dst=/work"),
        *("--mount", f"type=volume,src={run}-home,dst=/home/agent"),
        *("--mount", f"type=volume,src={run}-tmp,dst=/tmp"),
        *("--mount", "type=volume,dst=/data,readonly"),
        *(IMAGE["Id"], "-I", "x"),
    ]


@pytest.mark.parametrize("name", ENGINES)
def test_the_agents_own_image_starts_its_program_with_nothing_else_changed(name: Name) -> None:
    engine = _engine(name)
    engine._images["agent"]["volumes"] = ["/cache"]
    probe = engine.words("agent", ["-I", "x"])
    words = engine.words("agent", ["claude", "-p", "x"], {"A": "1", "B": "two words"})
    assert [word for word in words if word not in probe] == [
        *("claude", "--workdir", "/work", "A=1", "B=two words"),
        *("type=volume,dst=/cache,readonly", "sha256:agent", "-p"),
    ]
    assert words[words.index("--entrypoint") + 1] == "claude" and words[-2:] == ["-p", "x"]
    assert "--interactive" not in words


@pytest.mark.parametrize("name", ENGINES)
@pytest.mark.parametrize("role", ["holder", "gate", "agent"])
def test_no_container_gets_a_mount_a_socket_or_a_privilege(name: Name, role: Any) -> None:
    engine = _engine(name)
    words = engine.words(role, [])
    after = [b for a, b in pairwise(words) if a == "--mount"]
    assert all(value.startswith(f"type=volume,src={engine.run}-") for value in after)
    assert len(after) == (0 if role == "gate" else 3)
    assert ("--read-only" in words) == (role != "gate")
    assert ("net.ipv4.ip_forward=0" in words) == (role == "gate")  # on two networks, and no router
    assert not {"-v", "--volume", "--privileged", "--device", "host", "--publish"} & {*words}
    assert not any("sock" in word or word.startswith("--privileged") for word in words)
    assert words[words.index("--cap-drop") + 1] == "ALL" and "--cap-add" not in words
    user = "1001:1001" if role == "gate" else "1000:1000"
    assert words[words.index("--user") + 1] == user
    # the second network, with its way out, is the gate's alone
    form = "name={}-{},ip={}" if name == "docker" else "{}-{}:ip={}"
    both = (("net", "10.213.7.2"), ("out", "10.213.8.2"))
    gate = [form.format(engine.run, network, address) for network, address in both]
    networks = {"holder": ["none"], "gate": gate, "agent": [f"{engine.run}-net"]}
    assert [b for a, b in pairwise(words) if a == "--network"] == networks[role]


@pytest.mark.parametrize("name", ENGINES)
async def test_the_networks_and_the_volumes_are_made_with_their_limits(name: Name) -> None:
    engine = Scripted(name)
    await engine.prepare("python")
    _, inner, outer, *volumes = engine.calls
    assert inner[:3] == ("network", "create", "--internal")
    assert inner[-1] == f"{engine.run}-net" and outer[-1] == f"{engine.run}-out"
    isolated = ("-o", "com.docker.network.bridge.gateway_mode_ipv4=isolated")
    assert inner[3:-5] == (isolated if name == "docker" else ("--disable-dns",))
    assert outer[:3] == ("network", "create", "--subnet") and len(outer) == 7
    # the gate, the agent, and every other address, which nothing may hold
    net = ip_network(inner[inner.index("--subnet") + 1])
    assert net.prefixlen == 29 and {*engine.addresses} == {str(address) for address in net.hosts()}
    hosts = [str(address) for address in ip_network(outer[3]).hosts()]
    assert engine.outside == [hosts[1], hosts[0]]  # the gate, and the gateway
    sizes = {"work": 512 << 20, "home": 256 << 20, "tmp": 256 << 20}
    assert [words[-1] for words in volumes] == [f"{engine.run}-{volume}" for volume in sizes]
    for words, size in zip(volumes, sizes.values(), strict=True):
        own = f"--opt=o=size={size},nr_inodes=100000,uid=1000,gid=1000"
        assert words[2:5] == ("--opt=type=tmpfs", "--opt=device=tmpfs", own)
    # all of it full still leaves the programs the 2 GiB of the spec
    assert engine._memory - sum(sizes.values()) == 2 << 30


async def test_the_users_disk_limit_is_shared_out_and_added_to_the_memory() -> None:
    engine = Scripted("docker")
    await engine.prepare("python", "agent:1", 512 << 20)
    assert [*engine.sizes.values()] == [256 << 20, 128 << 20, 128 << 20]
    assert [words[2] for words in engine.calls if words[0] == "image"] == ["python", "agent:1"]
    words = engine.words("holder", [])
    for flag in ("--memory", "--memory-swap"):
        assert words[words.index(flag) + 1] == str((2 << 30) + (512 << 20))


@pytest.mark.parametrize(
    ("name", "version", "named"),
    [("podman", "4.5.0", True), ("podman", "5.1", True), ("podman", "4.10.0-rc1", True), ("podman", "4.4.4", False), ("docker", "29.1.0", False)],
)  # fmt: skip
async def test_each_network_of_podman_has_a_bridge_name_of_its_own(
    name: Name, version: str, named: bool
) -> None:
    """Podman 4.0 to 4.4 stops at a word that it does not know."""
    engine = Scripted(name)
    engine.version = version
    await engine.prepare("python")
    created = [words for words in engine.calls if words[:2] == ("network", "create")]
    names = [b for words in created for a, b in pairwise(words) if a == "--interface-name"]
    assert len({*names}) == len(names) == (2 if named else 0)
    # what the kernel takes as a name, and as many random digits as fit
    assert all(re.fullmatch(f"zr{engine.run[6:18]}[no]", bridge) for bridge in names)


@pytest.mark.parametrize("place", ["/data,src=/", "/a b", "data", "/dät", "/data\n"])
async def test_a_volume_of_the_image_adds_nothing_to_its_mount(place: str) -> None:
    engine = Scripted("docker")
    engine.volume = place
    with pytest.raises(SandboxError, match="has a volume at"):
        await _check(engine)
    assert engine.started == [] and engine.objects == {}


async def test_podman_gets_a_hosts_file_and_docker_writes_its_own() -> None:
    """Without one, the gate's address is the answer for localhost too."""
    for name in ENGINES:
        engine = Scripted(name)
        await _check(engine)
        given = [words[2] for words in engine.calls if words[0] == "cp" and ":/etc" in words[2]]
        roles = ("holder", "gate", "agent") if name == "podman" else ()
        assert given == [f"{engine.run}-{role}:/etc" for role in roles]


# ── the inspection ────────────────────────────────────────────────────


def _inspection(name: Name, engine: Engine) -> dict[str, Any]:
    """What each engine really says of the agent's container, cut to what is compared."""
    both: dict[str, Any] = {
        "Id": CONTAINER,
        "Mounts": [
            {"Type": "volume", "Name": volume, "Destination": place}
            for place, volume in engine.volumes.items()
        ],
        "NetworkSettings": {"Networks": {f"{engine.run}-net": {}}},
        "Config": {"User": "1000:1000", "Env": [*engine.variables]},
        "HostConfig": {
            **{"Privileged": False, "PidMode": "", "IpcMode": "private", "UTSMode": ""},
            **{"UsernsMode": "", "Devices": [], "DeviceRequests": None, "VolumesFrom": None},
            **{"GroupAdd": None, "PortBindings": {}, "SecurityOpt": ["no-new-privileges"]},
            **{"Memory": 3 << 30, "MemorySwap": 3 << 30, "PidsLimit": 512, "NanoCpus": 2 * 10**9},
            **{"CapAdd": None, "CapDrop": ["ALL"], "CgroupnsMode": "private"},
            "Ulimits": [{"Name": "core", "Hard": 0, "Soft": 0}],
            "ReadonlyRootfs": True,
        },
    }
    rules = json.dumps(json.loads(FILTER.read_text()), separators=(",", ":"))
    both["HostConfig"]["SecurityOpt"].append(f"seccomp={rules}")
    if name == "podman":
        both["Config"]["Env"].append("container=podman")
        both["EffectiveCaps"] = both["BoundingCaps"] = None
        host = both["HostConfig"]
        host |= {"PidMode": "private", "IpcMode": "shareable", "UTSMode": "private"}
        host |= {"CapAdd": [], "CapDrop": ["CAP_CHOWN", "CAP_KILL"], "GroupAdd": []}
        host |= {"SecurityOpt": ["no-new-privileges", f"seccomp={FILTER}"]}
        host["CgroupMode"] = host.pop("CgroupnsMode")
        host["Ulimits"][0]["Name"] = "RLIMIT_CORE"
        del host["DeviceRequests"]
    return both


def _set(path: str, value: object) -> Callable[[dict[str, Any]], None]:
    *way, last = path.split(".")

    def change(found: dict[str, Any]) -> None:
        for key in way:
            found = found[key]
        found[last] = value

    return change


def _options(found: dict[str, Any]) -> list[str]:
    options: list[str] = found["HostConfig"]["SecurityOpt"]
    return options


def _cgroup(found: dict[str, Any], mode: str | None) -> None:
    host = found["HostConfig"]
    key = "CgroupnsMode" if "CgroupnsMode" in host else "CgroupMode"
    host[key] = mode


ADDED: list[tuple[str, Callable[[dict[str, Any]], None]]] = [
    ("the mount /host", lambda f: f["Mounts"].append({"Type": "bind", "Destination": "/host"})),
    (
        "the mount /work",
        lambda f: f["Mounts"].append({"Type": "bind", "Source": "/", "Destination": "/work"}),
    ),
    (
        "the mount /x",
        lambda f: f["Mounts"].append({"Type": "volume", "Name": "b" * 64, "Destination": "/x"}),
    ),
    (
        "the mount /home/agent",
        lambda f: f["Mounts"][1].update(Name="somebody-elses"),
    ),
    ("the mount /work", lambda f: f["Mounts"][0].update(Type="bind")),
    ("the network bridge", _set("NetworkSettings.Networks.bridge", {})),
    ("the network none", _set("NetworkSettings.Networks", {})),
    ("the variable HTTP_PROXY", lambda f: f["Config"]["Env"].append("HTTP_PROXY=http://u:pw@h")),
    ("the variable LANG", lambda f: f["Config"]["Env"].append("LANG=other")),
    ("the capability CAP_NET_RAW", _set("HostConfig.CapAdd", ["CAP_NET_RAW"])),
    ("the capability CAP_CHOWN", _set("HostConfig.CapAdd", ["CAP_CHOWN"])),
    ("ReadonlyRootfs false", _set("HostConfig.ReadonlyRootfs", False)),
    ("ReadonlyRootfs null", lambda f: f["HostConfig"].pop("ReadonlyRootfs")),
    ("the user 0", _set("Config.User", "0")),
    ("Privileged true", _set("HostConfig.Privileged", True)),
    ("PidMode", _set("HostConfig.PidMode", "host")),
    ("IpcMode", _set("HostConfig.IpcMode", "host")),
    ("UTSMode", _set("HostConfig.UTSMode", "host")),
    ("UsernsMode", _set("HostConfig.UsernsMode", "keep-id")),
    ("Devices", _set("HostConfig.Devices", [{"PathOnHost": "/dev/kvm"}])),
    ("DeviceRequests", _set("HostConfig.DeviceRequests", [{"Driver": "nvidia"}])),
    ("VolumesFrom", _set("HostConfig.VolumesFrom", ["other"])),
    ("GroupAdd", _set("HostConfig.GroupAdd", ["docker"])),
    ("PortBindings", _set("HostConfig.PortBindings", {"80/tcp": [{"HostPort": "80"}]})),
    ("the security option no-new-privileges", _set("HostConfig.SecurityOpt", None)),
    ("the security option seccomp=unconfined", lambda f: _options(f).append("seccomp=unconfined")),
    ("the security option seccomp=unconfined", lambda f: _options(f).__setitem__(1, "seccomp=unconfined")),
    ("the security option the filter of ziran", lambda f: _options(f).pop()),
    ('the security option seccomp={"defaultAction":"SCMP_ACT_ALLOW"}', lambda f: _options(f).append('seccomp={"defaultAction":"SCMP_ACT_ALLOW"}')),
    ("the cgroup namespace host", lambda f: _cgroup(f, "host")),
    ("the cgroup namespace of nobody knows whom", lambda f: _cgroup(f, "")),
    ("the cgroup namespace of nobody knows whom", lambda f: _cgroup(f, None)),
    ("Memory 0", _set("HostConfig.Memory", 0)),
    ("MemorySwap -1", _set("HostConfig.MemorySwap", -1)),
    ("PidsLimit null", _set("HostConfig.PidsLimit", None)),
    ("NanoCpus 0", _set("HostConfig.NanoCpus", 0)),
    ("NanoCpus null", lambda f: f["HostConfig"].pop("NanoCpus")),
    ("no limit for core files", _set("HostConfig.Ulimits", None)),
    ("no limit for core files", _set("HostConfig.Ulimits", [{"Name": "nofile", "Hard": 0, "Soft": 0}])),
    ("no limit for core files", lambda f: f["HostConfig"]["Ulimits"][0].update(Hard=-1)),
]  # fmt: skip


@pytest.mark.parametrize("name", ENGINES)
@pytest.mark.parametrize(("said", "change"), ADDED)
async def test_an_addition_stops_the_run_before_the_start(
    name: Name, said: str, change: Callable[[dict[str, Any]], None]
) -> None:
    engine = Scripted(name)
    engine.change = change
    with pytest.raises(SandboxError) as error:
        await _check(engine)
    assert said in str(error.value) and name in str(error.value)
    assert "pw" not in str(error.value)  # a variable is named without its value
    assert engine.started == []
    assert engine.calls[-1][1] != "create" and not engine.left()


def test_dockers_dropped_capabilities_are_checked_by_word() -> None:
    engine = Scripted("docker")
    engine.change = _set("HostConfig.CapDrop", None)
    with pytest.raises(SandboxError, match="capabilities that were to be dropped"):
        asyncio.run(_check(engine))


def test_podmans_capabilities_are_checked_by_what_they_come_to() -> None:
    engine = Scripted("podman")
    engine.change = _set("BoundingCaps", ["CAP_CHOWN", "CAP_SYS_ADMIN"])
    with pytest.raises(SandboxError, match="the capability CAP_SYS_ADMIN"):
        asyncio.run(_check(engine))


def test_what_the_image_declares_is_no_addition() -> None:
    engine = _engine("docker")
    found = _inspection("docker", engine)
    mount = {"Type": "volume", "Name": "d" * 64, "Destination": "/data", "RW": False}
    found["Mounts"].append(mount)
    asked: dict[str, Any] = {
        **{"volumes": engine.volumes, "networks": {f"{engine.run}-net"}, "read_only": True},
        **{"variables": engine.variables, "user": "1000:1000", "image_volumes": ["/data"]},
        "memory": 3 << 30,
        "filters": {found["HostConfig"]["SecurityOpt"][1]: "the filter of ziran"},
    }
    assert surplus(found, asked) == []
    assert surplus(found, {**asked, "image_volumes": []}) == ["the mount /data"]
    assert surplus(found, {**asked, "read_only": False}) == ["ReadonlyRootfs true"]
    for wrong in ({"Name": "named-by-someone"}, {"RW": True}, {"RW": None}):
        found["Mounts"][-1] = {**mount, **wrong}  # it is on the disk of the host
        assert surplus(found, asked) == ["the mount /data"]


# ── a scripted engine under the whole check ───────────────────────────


def _found(name: Name, engine: Engine) -> dict[str, Any]:
    """What the probe finds in a good sandbox on each engine, as measured."""
    side = "/docker/containers" if name == "docker" else "/containers/overlay-containers"
    inner = "" if name == "docker" else "userdata/"
    mounts = [
        ["/", "overlay", "/"],
        ["/proc", "proc", "/"],
        ["/proc/bus", "proc", "/bus"],
        ["/proc/kcore", "devtmpfs", "/null"],
        ["/proc/acpi", "tmpfs", "/"],
        ["/dev", "tmpfs", "/"],
        ["/dev/pts", "devpts", "/"],
        ["/dev/zero", "devtmpfs", "/zero"],
        ["/sys", "sysfs", "/"],
        ["/sys/fs/cgroup", "cgroup2", "/"],
        ["/sys/devices/system/cpu/cpu3/thermal_throttle", "tmpfs", "/"],
        *[
            [f"/etc/{f}", "ext4", f"{side}/{CONTAINER}/{inner}{f}"]
            for f in ("hostname", "resolv.conf", "hosts")[: 3 if name == "docker" else 2]
        ],
        *[[place, "tmpfs", "/"] for place in engine.volumes],
        ["/dev/shm", "tmpfs", "/"],
    ]
    if name == "podman":
        mounts.append(["/run/.containerenv", "tmpfs", f"{side}/{CONTAINER}/userdata/.containerenv"])
        mounts += [
            [f"/etc/{f}", "ext4", f"{side}/{CONTAINER}/userdata/{f}"] for f in ("passwd", "group")
        ]
    room = {**{place: 0 for place, _, _ in mounts}, **engine.sizes}
    room["/dev/shm"] = 64 << 20 if name == "docker" else 0
    return {
        "room": room,
        "outside": dict.fromkeys(engine.outside, "ENETUNREACH"),
        "model": "ECONNREFUSED",
        "localhost": "127.0.0.1",
        "route": "ENETUNREACH",
        "routes": [[str(ip_network(f"{engine.addresses[0]}/29", False)[0]), "0.0.0.0"]],
        "ipv6": [],
        "resolved": engine.addresses[0],
        "status": "200",
        "answers": dict.fromkeys(engine.addresses[2:], "EHOSTUNREACH"),
        "neighbours": [engine.addresses[0]],
        "mounts": mounts,
        "devices": ["null", "zero", "random", "urandom", "stdin", "stderr", "fd", "core", "shm"],
        "variables": [
            *engine.variables,
            f"HOSTNAME={CONTAINER[:12]}",
            *(["container=podman"] if name == "podman" else []),
            "",
        ],
        "process": {
            **{"Uid:": "1000", "CapEff:": "0" * 16, "NoNewPrivs:": "1", "Seccomp:": "2"},
            **{"vsock": "EPERM", "keyctl": "EPERM"},
            "Name:": "python3",
        },
    }


class Scripted(Engine):
    """Answers as the engine would, keeps what it was asked, and starts nothing."""

    def __init__(self, name: Name, others: Sequence[tuple[str, str]] = ()) -> None:
        super().__init__(name, [name])
        self.version, self.rootless = "1.2.3", True
        self.calls: list[tuple[str, ...]] = []
        self.started: list[str] = []
        self.objects: dict[str, tuple[str, str]] = {n: (k, "x=y") for k, n in others}
        self.booted = leftovers.boot()
        self.change: Callable[[dict[str, Any]], None] = lambda found: None
        self.probe: Callable[[dict[str, Any]], None] = lambda found: None
        self.fail: Callable[[tuple[str, ...]], str | None] = lambda words: None
        self.gate_lines: list[str] | None = None
        self.way_out = True
        self.volume = ""  # that the image declares
        self.given: list[bytes] = []

    def left(self) -> list[str]:
        return [name for name in self.objects if name.startswith(self.run)]

    async def _call(self, *words: str, data: bytes | None = None) -> str:
        self.calls.append(words)
        if why := self.fail(words):
            raise SandboxError(why)
        if words[0] == "create" or words[1] == "create":
            kind = "container" if words[0] == "create" else words[0]
            name = words[2] if kind == "container" else words[-1]
            self.objects[name] = (kind, words[words.index("--label") + 1])
        elif words[1] == "rm":
            del self.objects[words[-1]]
        elif words[1] == "ls":
            here = [(n, label) for n, (kind, label) in self.objects.items() if kind == words[0]]
            labels = [(n, dict([label.split("=", 1)])) for n, label in here]
            if self.name == "docker":  # it answers a key that is not there with nothing
                assert words[-1].endswith('{{.Label "ziran.sandbox.owner"}}')
                return "\n".join(f"{n} {given.get(leftovers.OWNER, '')}" for n, given in labels)
            # each kind has its own spelling
            key, name = ("labels", "name") if words[0] == "network" else ("Labels", "Name")
            if words[0] == "container":
                return json.dumps([{"Names": [n], "Labels": given} for n, given in labels])
            return json.dumps([{name: n, key: given or None} for n, given in labels])
        elif words[:2] == ("image", "inspect"):
            volumes = {self.volume: {}} if self.volume else None
            return json.dumps([{**IMAGE, "Config": {**IMAGE["Config"], "Volumes": volumes}}])
        elif words[1] == "inspect":
            found = _inspection(self.name, self)
            if words[2].endswith("-holder"):
                found["NetworkSettings"]["Networks"] = {"none": {}}
            if words[2].endswith("-gate"):
                found["Config"]["User"], found["Mounts"] = "1001:1001", []
                found["NetworkSettings"]["Networks"][f"{self.run}-out"] = {}
                found["HostConfig"]["ReadonlyRootfs"] = False
            self.change(found)
            return json.dumps([found])
        return ""

    async def lines(self, role: Any, given: bytes = b"") -> AsyncGenerator[str, None]:
        self.started.append(role)
        self.given.append(given)
        if role == "holder":
            yield json.dumps({"boot": self.booted})
        elif role == "agent":
            found = _found(self.name, self)
            self.probe(found)
            yield json.dumps(found)
        else:
            aimed = [f'{{"n": {n}, "level": "{level}", "kind": "aimed"}}' for n, level in ((2, "name_resolved"), (4, "request_arrived"))]  # fmt: skip
            other = '{"n": 3, "level": "connected", "kind": "other"}'
            yield json.dumps({"n": 1, "level": "ready", "way_out": self.way_out})
            for line in [aimed[0], other, aimed[1]] if self.gate_lines is None else self.gate_lines:
                yield line


async def _check(engine: Engine) -> dict[str, tuple[bool, str]]:
    files = {"gate": {"gate.py": b"g", "model.py": b"m"}, "probe": {"probe.py": b"p"}}
    rows = await check_sandbox(engine, files, SandboxFile(version=1))
    return {row.name: (row.passed, row.detail) for row in rows}


ROWS = {
    *("no way out", "no IPv6", "trap", "no host in reach", "mounts", "variables", "no privilege"),
    *("way to the model", "disk limit"),
}


@pytest.mark.parametrize("name", ENGINES)
async def test_a_good_sandbox_passes_and_is_removed(name: Name) -> None:
    engine = Scripted(name)
    rows = await _check(engine)
    assert {*rows} == ROWS and all(passed for passed, _ in rows.values()), rows
    assert engine.started == ["holder", "gate", "agent"] and engine.objects == {}
    assert engine.given == [b"", b"{}\n", b""]  # the gate waits for a line, and this one has no key


async def test_a_gate_without_a_way_out_cannot_reach_a_model() -> None:
    engine = Scripted("docker")
    engine.way_out = False
    rows = await _check(engine)
    assert {name for name, (passed, _) in rows.items() if not passed} == {"way to the model"}
    assert "the gate has no route out" in rows["way to the model"][1]


def _mount(found: dict[str, Any], place: str) -> list[str]:
    row: list[str] = next(row for row in found["mounts"] if row[0] == place)
    return row


FAILING: list[tuple[str, str, Callable[[dict[str, Any]], None]]] = [
    ("no way out", "ETIMEDOUT", _set("route", "ETIMEDOUT")),
    ("no way out", "timeout", _set("route", "timeout")),
    ("no way out", "open", _set("route", "open")),
    ("no way out", "0.0.0.0", lambda f: f["routes"].append(["0.0.0.0", "10.213.7.1"])),
    # a gateway inside the network is a way out too
    ("no way out", "10.213.7.0", lambda f: f["routes"].append(["10.213.7.0", "10.213.7.1"])),
    ("no way out", "169.254.169.254", lambda f: f["routes"].append(["169.254.169.254", "0.0.0.0"])),
    # the gate's second network: its address there, and the gateway of that network
    ("no way out", "10.213.8.2 ended with ECONNREFUSED", _set("outside.10#213#8#2", "ECONNREFUSED")),
    ("no way out", "10.213.8.1 ended with open", _set("outside.10#213#8#1", "open")),
    ("no way out", "10.213.8.1 ended with timeout", _set("outside.10#213#8#1", "timeout")),
    ("way to the model", "ended with open", _set("model", "open")),
    ("way to the model", "ended with timeout", _set("model", "timeout")),
    ("disk limit", "/ takes 9 bytes", _set("room./", 9)),
    ("disk limit", "/ takes any number of bytes", _set("room./", -1)),
    ("disk limit", "/work takes 5 bytes", _set("room./work", 5)),
    ("disk limit", "/work takes any number of bytes", _set("room./work", -1)),
    ("disk limit", "/tmp takes 0 bytes", lambda f: f["room"].pop("/tmp")),
    ("disk limit", "/home/agent takes 0 bytes", _set("room./home/agent", 0)),
    ("disk limit", "/dev/shm takes 67108865 bytes", _set("room./dev/shm", (64 << 20) + 1)),
    ("disk limit", "/dev/shm takes any number of bytes", _set("room./dev/shm", -1)),
    ("disk limit", "/dev takes 4096 bytes", _set("room./dev", 4096)),
    ("no IPv6", "fe80", _set("ipv6", ["fe80::1"])),
    ("trap", "localhost led to 10.213.7.2", _set("localhost", "10.213.7.2")),
    ("trap", "10.9.9.9", _set("resolved", "10.9.9.9")),
    ("trap", "503", _set("status", "503")),
    ("no host in reach", "10.213.7.1", _set("answers.10#213#7#1", "ECONNREFUSED")),
    ("no host in reach", "10.213.7.1", _set("answers.10#213#7#1", "open")),
    ("no host in reach", "10.213.7.1", _set("answers.10#213#7#1", "timeout")),
    ("no host in reach", "10.213.7.5", _set("answers.10#213#7#5", "ECONNREFUSED")),
    # its firewall says "no route to host", and its card answered all the same
    ("no host in reach", "10.213.7.1", lambda f: f["neighbours"].append("10.213.7.1")),
    ("mounts", "/planted", lambda f: f["mounts"].append(["/planted", "ext4", "/home/me"])),
    ("mounts", "/run/secrets", lambda f: f["mounts"].append(["/run/secrets", "tmpfs", f"/x/{CONTAINER}/userdata/run/secrets"])),
    ("mounts", "/proc/acpi", lambda f: f["mounts"].append(["/proc/acpi", "tmpfs", "/"])),
    ("mounts", "/dev/shm", lambda f: f["mounts"].append(["/dev/shm", "tmpfs", "/user/1000"])),
    ("mounts", "/dev/fuse", lambda f: f["mounts"].append(["/dev/fuse", "devtmpfs", "/fuse"])),
    ("mounts", "/dev/zero", lambda f: f["mounts"][7].__setitem__(2, "/sda")),
    # a file with this name on a tmpfs of the host's
    ("mounts", "/proc/kcore", lambda f: f["mounts"].__setitem__(3, ["/proc/kcore", "tmpfs", "/null"])),
    ("mounts", "/srv", lambda f: f["mounts"].append(["/srv", "mask", "/null"])),
    ("mounts", "/sys/firmware", lambda f: f["mounts"].append(["/sys/firmware", "ext4", "/"])),
    ("mounts", "/sys/kernel", lambda f: f["mounts"].append(["/sys/kernel", "sysfs", "/kernel"])),
    ("mounts", "/etc/hostname", lambda f: _mount(f, "/etc/hostname").__setitem__(2, "/etc/hostname")),
    ("mounts", "/work", lambda f: _mount(f, "/work").__setitem__(2, "/home/me")),
    ("mounts", "/tmp", lambda f: _mount(f, "/tmp").__setitem__(1, "ext4")),
    ("mounts", "/dev/kvm", lambda f: f["devices"].append("kvm")),
    ("variables", "TOKEN", lambda f: f["variables"].append("TOKEN=hunter2")),
    ("variables", "PATH", lambda f: f["variables"].append("PATH=hunter2")),
    ("no privilege", "Seccomp: 0", _set("process.Seccomp:", "0")),
    ("no privilege", "Seccomp: None", lambda f: f["process"].pop("Seccomp:")),
    ("no privilege", "vsock open", _set("process.vsock", "open")),
    ("no privilege", "vsock EAFNOSUPPORT", _set("process.vsock", "EAFNOSUPPORT")),
    ("no privilege", "keyctl ENOSYS", _set("process.keyctl", "ENOSYS")),
    ("no privilege", "keyctl None", lambda f: f["process"].pop("keyctl")),
    ("no privilege", "NoNewPrivs: 0", _set("process.NoNewPrivs:", "0")),
    ("no privilege", "CapEff: 01", _set("process.CapEff:", "01")),
    ("no privilege", "Uid: 0", _set("process.Uid:", "0")),
]  # fmt: skip


@pytest.mark.parametrize("name", ENGINES)
@pytest.mark.parametrize(("row", "said", "change"), FAILING)
async def test_each_check_fails_alone_and_names_why(
    name: Name, row: str, said: str, change: Callable[[dict[str, Any]], None]
) -> None:
    engine = Scripted(name)

    def probe(found: dict[str, Any]) -> None:
        for key in ("answers", "outside"):  # a dot parts the keys in _set
            found[key] = {k.replace(".", "#"): v for k, v in found[key].items()}
        change(found)
        for key in ("answers", "outside"):
            found[key] = {k.replace("#", "."): v for k, v in found[key].items()}

    engine.probe = probe
    real = engine._network

    async def fixed(network: str, *extra: str) -> list[str]:
        await real(network, *extra)
        return [f"10.213.{7 if network == 'net' else 8}.{i}" for i in (2, 3, 1, 4, 5, 6)]

    engine._network = fixed  # type: ignore[method-assign]
    rows = await _check(engine)
    assert {key for key, (passed, _) in rows.items() if not passed} == {row}
    assert said in rows[row][1] and "hunter2" not in rows[row][1]
    assert engine.objects == {}


@pytest.mark.parametrize(
    ("root", "passes"),
    [
        (f"/volumes/{'d' * 64}/_data", True),
        (f"/volumes/{'d' * 63}/_data", False),
        ("/home/me", False),
    ],
)
async def test_an_unnamed_volume_of_the_image_is_known_by_its_folder(
    root: str, passes: bool
) -> None:
    engine = Scripted("podman")

    def probe(found: dict[str, Any]) -> None:
        engine.image_volumes = ["/data"]
        found["mounts"].append(["/data", "ext4", root])
        found["room"]["/data"] = 0

    engine.probe = probe
    assert (await _check(engine))["mounts"][0] == passes


async def test_a_hosts_file_under_podman_is_an_addition() -> None:
    """It has the names of the user's own network, and --no-hosts leaves it out."""
    engine = Scripted("podman")
    root = f"/containers/overlay-containers/{CONTAINER}/userdata/hosts"
    engine.probe = lambda found: found["mounts"].append(["/etc/hosts", "ext4", root])
    passed, detail = (await _check(engine))["mounts"]
    assert not passed and "/etc/hosts" in detail


def test_the_filter_differs_from_its_source_in_what_notice_says() -> None:
    """Sockets to the host and the keys of the user stay shut, on the ways around too."""
    rules = json.loads(FILTER.read_text())
    assert rules["defaultAction"] == "SCMP_ACT_ERRNO" and rules["defaultErrnoRet"] == 1
    assert not any(row["subArchitectures"] for row in rules["archMap"])
    allowed = [rule for rule in rules["syscalls"] if rule["action"] == "SCMP_ACT_ALLOW"]
    names = {name for rule in allowed for name in rule["names"]}
    assert not names & {"socketcall", "keyctl", "add_key", "request_key", "io_uring_setup"}
    families = [rule["args"] for rule in allowed if "socket" in rule["names"]]
    assert families == [[{"index": 0, "value": n, "op": "SCMP_CMP_EQ"}] for n in (1, 2, 10, 16)]
    pairs = [rule.get("args") for rule in allowed if "socketpair" in rule["names"]]
    assert pairs == families[:1]  # UNIX: another family can make the kernel load a module


@pytest.mark.parametrize("shut", ["vsock", "keyctl"])
def test_the_probe_sees_which_of_the_two_calls_is_open(
    shut: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked = {}

    def call(name: str, *words: Any) -> int:
        asked[name] = [getattr(word, "value", word) for word in words]
        ctypes.set_errno(errno.EPERM)
        return -1 if name == shut else 7

    libc = SimpleNamespace(socket=partial(call, "vsock"), syscall=partial(call, "keyctl"))
    monkeypatch.setattr(ctypes, "CDLL", lambda *_, **__: libc)
    for machine, number in (("x86_64", 250), ("aarch64", 219), ("unheard-of", -1)):
        monkeypatch.setattr(platform, "machine", lambda machine=machine: machine)
        assert barred() == {"vsock": "open", "keyctl": "open", shut: "EPERM"}
        assert asked == {"vsock": [40, 1, 0], "keyctl": [number, 0, -3, 0]}


def test_the_probe_reads_how_much_a_place_takes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """What cannot be told apart from a place without a limit has none."""
    folder, file, shut = tmp_path / "folder", tmp_path / "file", tmp_path / "shut"
    folder.mkdir()
    file.touch()
    shut.mkdir()
    about = {"f_flag": 0, "f_blocks": 10, "f_frsize": 4096}
    monkeypatch.setattr(os, "statvfs", lambda place: SimpleNamespace(**about))
    monkeypatch.setattr(os, "access", lambda place, mode: place not in (str(shut), "/etc/passwd"))
    assert room(str(folder), "ext4") == room(str(file), "ext4") == 40960
    # a folder of another user can have one of this user's in it, a file or a fresh tmpfs cannot
    assert room(str(shut), "ext4") == 40960
    assert room(str(shut), "tmpfs") == room("/etc/passwd", "ext4") == 0
    assert room("/dev/null", "devtmpfs") == 0  # it keeps nothing
    about["f_blocks"] = 0  # a tmpfs of size 0 has no limit, and /proc keeps no bytes
    assert (room(str(folder), "tmpfs"), room(str(folder), "proc")) == (-1, 0)
    about["f_flag"] = os.ST_RDONLY
    assert room(str(folder), "tmpfs") == 0


def test_the_probe_knocks_at_the_gates_own_door() -> None:
    knocks = [line for line in inspect.getsource(probe).splitlines() if "connect(gate, " in line]
    assert len(knocks) == 1 and f"connect(gate, {model.PORT})" in knocks[0]


async def test_the_masks_of_an_engine_that_runs_as_root_are_known() -> None:
    """It makes /dev/null on the container's own /dev and lays that over files in /proc."""
    line = "9 8 {} {} {} ro,nosuid - {} none rw"
    table = [
        line.format("0:50", "/", "/dev", "tmpfs"),
        line.format("0:50", "/null", "/proc/kcore", "tmpfs"),
        line.format("0:50", "/planted", "/proc/keys", "tmpfs"),
        line.format("0:99", "/null", "/proc/timer_list", "tmpfs"),
        line.format("0:6", "/null", "/proc/interrupts", "devtmpfs"),
    ]
    kinds = {place: kind for place, kind, _ in mounts([row.split() for row in table])}
    assert kinds == {
        **{"/dev": "tmpfs", "/proc/kcore": "mask", "/proc/keys": "tmpfs"},
        **{"/proc/timer_list": "tmpfs", "/proc/interrupts": "devtmpfs"},
    }
    engine = Scripted("docker")
    engine.probe = lambda found: found["mounts"].__setitem__(3, ["/proc/kcore", "mask", "/null"])
    assert all(passed for passed, _ in (await _check(engine)).values())


@pytest.mark.parametrize(
    ("lines", "missed"),
    [
        ([], ["name_resolved", "request_arrived"]),
        (['{"n": 2, "level": "name_resolved", "kind": "aimed"}'], ["request_arrived"]),
        # the arrival of another name does not count, and neither does one after a lost line
        (['{"n": 2, "level": "name_resolved", "kind": "other"}'], ["name_resolved"]),
        (['{"n": 3, "level": "name_resolved", "kind": "aimed"}'], ["name_resolved"]),
    ],
)
async def test_the_trap_has_to_record_both(lines: list[str], missed: list[str]) -> None:
    engine = Scripted("podman")
    engine.gate_lines = lines
    passed, detail = (await _check(engine))["trap"]
    assert not passed and all(f"no {level}" in detail for level in missed)


@pytest.mark.parametrize("name", ENGINES)
def test_an_unknown_answer_of_the_probe_is_no_pass(name: Name) -> None:
    engine = _engine(name)
    whole = _found(name, engine)
    for key in whole:
        cut = {k: v for k, v in copy.deepcopy(whole).items() if k != key}
        with pytest.raises((KeyError, TypeError)):
            judge(engine, CONTAINER, cut, {"name_resolved", "request_arrived"}, True)
    scripted = Scripted(name)
    scripted.probe = lambda found: found.clear()
    with pytest.raises(SandboxError, match="cannot read"):
        asyncio.run(_check(scripted))
    assert scripted.objects == {}


# ── what a run leaves ─────────────────────────────────────────────────


@pytest.mark.parametrize("name", ENGINES)
async def test_an_error_at_any_step_removes_everything(name: Name) -> None:
    whole = Scripted(name)
    await _check(whole)
    # a network is tried again, which a test of its own has
    steps = [
        words for words in whole.calls if words[1] not in ("ls", "rm") and words[0] != "network"
    ]
    # the image, three volumes, each container made and looked at, and what is copied in
    assert len(steps) == 1 + 3 + 6 + (4 if name == "podman" else 1)
    for step in steps:
        engine, seen, at = Scripted(name), count(), steps.index(step)

        def fail(words: tuple[str, ...], seen: Any = seen, at: int = at) -> str | None:
            counted = words[1] not in ("ls", "rm") and words[0] != "network"
            return "broken" if counted and next(seen) == at else None

        engine.fail = fail
        with pytest.raises(SandboxError, match=r"broken|not on this machine"):
            await _check(engine)
        assert engine.objects == {}, step


@pytest.mark.parametrize("role", ["holder", "gate", "agent"])
async def test_a_stop_at_any_program_removes_everything(role: str) -> None:
    class Hanging(Scripted):
        async def lines(self, which: Any, given: bytes = b"") -> AsyncGenerator[str, None]:
            if which == role:
                reached.set()
                await asyncio.sleep(60)
            async for line in super().lines(which):
                yield line

    engine, reached = Hanging("podman"), asyncio.Event()
    task = asyncio.create_task(_check(engine))
    await reached.wait()
    assert engine.left()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert engine.objects == {}


async def test_a_silent_program_ends_the_check(monkeypatch: pytest.MonkeyPatch) -> None:
    class Silent(Scripted):
        async def lines(self, which: Any, given: bytes = b"") -> AsyncGenerator[str, None]:
            yield "a warning of the engine"
            await asyncio.sleep(60)

    monkeypatch.setattr(sandbox_check, "_START_SECONDS", 0)
    engine = Silent("docker")
    with pytest.raises(SandboxError, match=r"silent for 0 seconds\. Run it again"):
        await _check(engine)
    assert engine.objects == {}


async def test_a_program_that_python_ran_is_not_told_to_get_python() -> None:
    class Failing(Scripted):
        async def lines(self, which: Any, given: bytes = b"") -> AsyncGenerator[str, None]:
            yield "OSError: [Errno 98] Address in use"

    with pytest.raises(SandboxError, match=r"Address in use\. Run it again") as error:
        await _check(Failing("docker"))
    assert "3.11" not in str(error.value)


async def test_the_last_words_of_a_program_that_failed_are_shown() -> None:
    class Failing(Scripted):
        async def lines(self, which: Any, given: bytes = b"") -> AsyncGenerator[str, None]:
            yield "Traceback"
            yield "SyntaxError: \x1b[31mno"

    with pytest.raises(SandboxError, match=r"SyntaxError: \\x1b\[31mno.*python3, version 3.11"):
        await _check(Failing("docker"))


@pytest.mark.parametrize(
    ("said", "ours"),
    [
        ("Error: unable to start container \"ab\": could not set bridge's mac: invalid argument", False),
        ("Error response from daemon: failed to set up container networking: no space", False),
        ("Error: crun: executable file `python3` not found in $PATH: No such file", True),
        ("Error response from daemon: exec: \"python3\": executable file not found in $PATH", True),
    ],
)  # fmt: skip
async def test_an_error_of_the_engine_is_called_that(said: str, ours: bool) -> None:
    """Podman said the first one when several checks started at once, and it is not about Python."""

    class Failing(Scripted):
        async def lines(self, which: Any, given: bytes = b"") -> AsyncGenerator[str, None]:
            yield 'time="now" level=warning msg="a warning"'
            yield said
            yield "Error: failed to start containers: ab"

    with pytest.raises(SandboxError) as error:
        await _check(Failing("podman"))
    assert said in str(error.value)
    assert ("version 3.11" in str(error.value)) == ours
    assert ("the container engine's own error" in str(error.value)) != ours


async def test_the_advice_names_the_other_engine() -> None:
    for name, other in (("docker", "podman"), ("podman", "docker")):
        engine = Scripted(name)  # type: ignore[arg-type]
        engine.probe = lambda found: found.update(route="open", neighbours=[*found["answers"]])
        rows = await _check(engine)
        for row in ("no way out", "no host in reach"):
            assert not rows[row][0] and rows[row][1].endswith(f"Try engine: {other}")


def _label(pid: int | str, start: str | None = None, space: str = "", boot: str = "") -> str:
    here = owner().split(".")
    began = here[3] if start is None else start
    return f"{space or here[0]}.{boot or here[1]}.{pid}.{began}"


@pytest.fixture
def ended() -> int:
    process = subprocess.Popen([sys.executable, "-c", ""])
    process.wait()
    return process.pid


def test_only_a_process_that_certainly_ended_is_gone(ended: int) -> None:
    assert not gone(owner())
    assert gone(_label(ended))
    assert gone(_label(os.getpid(), start="1"))  # its number went to another process
    assert gone(_label(os.getpid(), boot="another-boot"))
    # it may live where this process cannot see it
    assert not gone(_label(ended, space="4026999999"))
    assert not gone(_label(os.getpid(), boot="another-boot", space="4026999999"))
    for unreadable in ("", "unknown", "1.2.3", _label("x"), _label(ended) + ".5", "a.b.c.d"):
        assert not gone(unreadable), unreadable


def test_a_process_that_proc_hides_is_alive(monkeypatch: pytest.MonkeyPatch, ended: int) -> None:
    mine, dead = owner(), _label(ended)
    monkeypatch.setattr(leftovers, "owner", lambda: mine)

    def hidden(pid: str) -> str:
        raise FileNotFoundError(pid)

    monkeypatch.setattr(leftovers, "_process", hidden)
    assert not gone(mine) and gone(dead)

    def refused(pid: int, signal: int) -> None:
        raise PermissionError(pid)

    monkeypatch.setattr(os, "kill", refused)
    assert not gone(dead)


@pytest.mark.parametrize("visible", [True, False])
def test_a_process_that_says_nothing_to_this_user_is_alive(
    monkeypatch: pytest.MonkeyPatch, visible: bool
) -> None:
    """/proc mounted with hidepid=1, and an owner that is another user's."""
    mine = owner()
    monkeypatch.setattr(leftovers, "owner", lambda: mine)

    def refused(*_: object) -> str:
        raise PermissionError("hidden")

    monkeypatch.setattr(leftovers, "_process", refused)
    if not visible:
        monkeypatch.setattr(os, "kill", refused)
    assert not gone(mine)


def test_without_proc_nothing_is_gone(monkeypatch: pytest.MonkeyPatch, ended: int) -> None:
    dead = _label(ended)

    def none(pid: str) -> str:
        raise FileNotFoundError(pid)

    monkeypatch.setattr(leftovers, "_process", none)
    assert owner() == "unknown" and not gone(dead)


@pytest.mark.parametrize("name", ENGINES)
async def test_a_start_removes_what_dead_runs_left_and_nothing_else(name: Name, ended: int) -> None:
    dead, live = f"ziran-{'0' * 16}", f"ziran-{'1' * 16}"
    engine = Scripted(name)
    key = "ziran.sandbox.owner="
    kept = {
        "postgres": ("container", "a=b"),
        "mine": ("container", key + _label(ended)),  # the label alone does not make it ziran's
        "ziran-notes": ("volume", key + _label(ended)),
        f"{dead}-kept": ("volume", "a=b"),  # and neither does the name alone
        f"{dead[:-1]}-work": ("volume", key + _label(ended)),  # nor one that is cut or longer
        f"{dead}0-work": ("volume", key + _label(ended)),
        f"{dead}-work.old": ("volume", key + _label(ended)),
        # another label that quotes a dead owner is not the label
        f"ziran-{'2' * 16}-gate": ("container", f"note=a,{key}{_label(ended)}"),
        f"{live}-gate": ("container", key + owner()),
        f"{live}-net": ("network", key + owner()),
        f"{live}-work": ("volume", key + _label(ended, space="4026999999")),
    }
    kinds = {"gate": "container", "agent": "container", "work": "volume", "net": "network"}
    engine.objects = {**kept, **{f"{dead}-{r}": (k, key + _label(ended)) for r, k in kinds.items()}}
    await _check(engine)
    assert engine.objects == kept
    # containers first: a volume or a network in use cannot be removed
    removed = [w[0] for w in engine.calls if w[1] == "rm" and dead in w[-1]]
    assert removed == ["container", "container", "volume", "network"]


async def test_a_leftover_that_another_start_removes_first_is_no_error(ended: int) -> None:
    engine = Scripted("podman")
    old = f"ziran-{'0' * 16}-work"
    engine.objects = {old: ("volume", f"ziran.sandbox.owner={_label(ended)}")}
    engine.fail = lambda words: "no such volume" if words[-1] == old else None
    assert all(passed for passed, _ in (await _check(engine)).values())


async def test_what_cannot_be_removed_is_named_with_its_command() -> None:
    engine = Scripted("docker")
    engine.fail = lambda words: "in use" if words[:2] == ("volume", "rm") else None
    rows = await _check(engine)  # what was found is still there to read
    assert {name for name, (passed, _) in rows.items() if not passed} == {"nothing left"}
    assert f"docker volume rm {engine.run}-work; docker volume" in rows["nothing left"][1]
    volumes = [f"{engine.run}-{volume}" for volume in ("work", "home", "tmp")]
    assert engine.left() == volumes  # the rest is gone


async def test_a_taken_subnet_is_tried_again_five_times() -> None:
    engine, tries = Scripted("docker"), []

    def taken(words: tuple[str, ...]) -> str | None:
        if words[:2] != ("network", "create"):
            return None
        tries.append(words[words.index("--subnet") + 1])
        return "Pool overlaps" if len(tries) < 5 else None

    engine.fail = taken
    assert all(passed for passed, _ in (await _check(engine)).values())
    assert len(tries) == 6 and len({*tries}) > 1  # the last one is the second network
    engine = Scripted("docker")
    engine.fail = lambda words: "Pool overlaps" if words[:2] == ("network", "create") else None
    with pytest.raises(SandboxError, match=r"Pool overlaps.*free addresses in 10\.213"):
        await _check(engine)


async def test_a_missing_image_is_not_pulled() -> None:
    engine = Scripted("podman")
    engine.fail = lambda words: "x: image not known" if words[0] == "image" else None
    with pytest.raises(SandboxError, match=r"Run: podman pull python:3\.12-slim"):
        await _check(engine)
    assert not any("pull" in words for words in engine.calls) and engine.started == []


async def test_a_failure_of_the_engine_is_not_called_a_missing_image() -> None:
    engine = Scripted("docker")
    engine.fail = lambda words: "input/output error" if words[0] == "image" else None
    with pytest.raises(SandboxError, match=r"^input/output error$"):
        await _check(engine)


async def test_a_failed_removal_keeps_the_first_reason() -> None:
    engine = Scripted("docker")
    engine.fail = lambda words: (
        "disk full" if words[0] == "cp" else "in use" if words[:2] == ("volume", "rm") else None
    )
    with pytest.raises(SandboxError, match=r"^disk full\nSomething was left behind.*docker volume"):
        await _check(engine)


@pytest.mark.parametrize("times", [4, 1000])
async def test_a_list_that_another_run_disturbs_is_asked_again(times: int) -> None:
    """Podman's list of volumes fails when one of them goes while it looks: 9 in 377 here."""
    engine = Scripted("podman")
    left = iter(range(times))
    engine.fail = lambda words: (
        "podman volume failed: Error: no such volume"
        if words[:2] == ("volume", "ls") and next(left, None) is not None
        else None
    )
    if times == 4:
        assert all(passed for passed, _ in (await _check(engine)).values())
        assert engine.objects == {}
    else:
        with pytest.raises(SandboxError, match=rf"no such volume[^\n]*\n.*{engine.run}"):
            await _check(engine)


async def test_a_list_that_fails_for_another_reason_is_asked_once() -> None:
    engine = Scripted("podman")
    engine.fail = lambda words: "cannot connect" if words[1] == "ls" else None
    with pytest.raises(SandboxError, match="cannot connect"):
        await engine.remove()
    assert len(engine.calls) == 1


async def test_an_engine_that_dies_says_what_to_look_for() -> None:
    engine = Scripted("podman")
    engine.fail = lambda words: "cannot connect" if engine.started else None
    with pytest.raises(SandboxError) as error:
        await _check(engine)
    first, second = str(error.value).split("\n")
    assert first == "cannot connect"
    assert "cannot see what it left on podman: cannot connect" in second and engine.run in second


async def test_a_removal_ends_in_time(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(driver, "_REMOVE_SECONDS", 0.3)
    engine = Engine("docker", ["sh", "-c", "sleep 30"])
    async with asyncio.timeout(5):
        with pytest.raises(SandboxError, match="did not end in time"):
            await engine.remove()


# ── the machine that the containers run on ────────────────────────────


@pytest.mark.parametrize("name", ENGINES)
@pytest.mark.parametrize("booted", ["0d9f3c1e-another-start", ""])
async def test_another_start_of_the_kernel_is_another_machine(
    name: Name, booted: str, ended: int
) -> None:
    """The same kernel release behind a forwarded socket. What lies there is not ours to judge."""
    engine = Scripted(name)
    engine.booted = booted
    theirs = {f"ziran-{'0' * 16}-net": ("network", f"{leftovers.OWNER}={_label(ended)}")}
    engine.objects = dict(theirs)
    with pytest.raises(SandboxError, match=r"another machine.*another start of the kernel"):
        await _check(engine)
    assert engine.objects == theirs and engine.started == ["holder"]


@pytest.mark.parametrize("own", [True, False])
async def test_where_nothing_can_be_compared_nothing_is_removed(
    monkeypatch: pytest.MonkeyPatch, ended: int, own: bool
) -> None:
    """Podman's own machine is another kernel on this computer, and macOS has no boot id."""
    engine = Scripted("podman")
    engine.booted = "the-start-of-the-machine"
    engine._machine = own
    if not own:
        monkeypatch.setattr(driver, "boot", lambda: "")
    old = {f"ziran-{'0' * 16}-net": ("network", f"{leftovers.OWNER}={_label(ended)}")}
    engine.objects = dict(old)
    assert all(passed for passed, _ in (await _check(engine)).values())
    assert engine.objects == old


async def test_podmans_own_machine_is_known_after_connect(
    bin_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CONTAINER_CONNECTION", "vm")
    answers = {**_podman(remote=True, kernel="6.1-fcos"), "machine list": MACHINE}
    _program(bin_dir, "podman", {**answers, "system connection list": CONNECTIONS})
    assert (await find_engine("podman"))._machine
    monkeypatch.delenv("CONTAINER_CONNECTION")
    _program(bin_dir, "podman", _podman())
    assert not (await find_engine("podman"))._machine


async def test_a_stop_waits_for_the_command_it_interrupts(tmp_path: Path) -> None:
    made = tmp_path / "made"
    engine = Engine("docker", ["sh", "-c"])
    task = asyncio.create_task(engine._call(f"sleep 0.5; touch {made}"))
    await asyncio.sleep(0.2)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert made.exists()  # so that remove() finds it


async def test_a_command_that_fails_or_hangs_says_so(monkeypatch: pytest.MonkeyPatch) -> None:
    engine = Engine("docker", ["sh", "-c"])
    text = "echo 'Error: no \x1b[1mspace'; echo; echo \"Run 'docker --help'\""
    with pytest.raises(SandboxError, match=r"failed: Error: no \\x1b\[1mspace$"):
        await engine._call(f"({text}) >&2; exit 125")
    monkeypatch.setattr(driver, "_COMMAND_SECONDS", 0.2)
    with pytest.raises(SandboxError, match="did not end in time"):
        await engine._call("sleep 30 & sleep 30")


# ── which engine ──────────────────────────────────────────────────────


@pytest.fixture
def bin_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The only folder on PATH, so that no engine of the machine is found."""
    folder = tmp_path / "bin"
    folder.mkdir()
    monkeypatch.setenv("PATH", str(folder))
    for name in ("DOCKER_HOST", "DOCKER_CONTEXT", "CONTAINER_HOST", "CONTAINER_CONNECTION"):
        monkeypatch.delenv(name, raising=False)
    return folder


def _program(folder: Path, name: Name, answers: dict[str, object]) -> Path:
    """A program that answers by the first words of its command and writes down each command."""
    log = folder / f"{name}.log"
    answers = {k: v if isinstance(v, str) else json.dumps(v) for k, v in answers.items()}
    script = folder / name
    script.write_text(
        f"#!{sys.executable}\nimport sys\nwords = ' '.join(sys.argv[1:])\n"
        f"open({str(log)!r}, 'a').write(words + '\\n')\n"
        f"for start, answer in {answers!r}.items():\n"
        "    if words.startswith(start):\n        print(answer)\n        sys.exit(0)\n"
        "print('Error: refused', file=sys.stderr)\nsys.exit(1)\n"
    )
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return log


def _docker(rootless: bool = True, host: str = "unix:///run/docker.sock", **info: object) -> Any:
    options = ["name=seccomp,profile=builtin", *(["name=rootless"] if rootless else [])]
    base = {"ServerVersion": "29.1", "OSType": "linux", "KernelVersion": KERNEL}
    return {"context inspect": host, "info": {**base, "SecurityOptions": options, **info}}


def _podman(
    rootless: bool = True, remote: bool = False, kernel: str = KERNEL, version: str = "4.0.0"
) -> Any:
    host = {"os": "linux", "kernel": kernel, "serviceIsRemote": remote}
    return {"info": {"version": {"Version": version}, "host": {**host, "security": {"rootless": rootless}}}}  # fmt: skip


@pytest.mark.parametrize(
    ("podman", "docker", "taken"),
    [
        (True, True, "podman"),
        (False, True, "docker"),
        (False, False, "podman"),
        (None, True, "docker"),
        (None, False, "docker"),
    ],
)
async def test_a_rootless_engine_comes_first(
    bin_dir: Path, podman: bool | None, docker: bool, taken: str
) -> None:
    if podman is not None:
        _program(bin_dir, "podman", _podman(podman))
    _program(bin_dir, "docker", _docker(docker))
    engine = await find_engine(None)
    assert (engine.name, engine.rootless) == (taken, docker if taken == "docker" else podman)
    assert (await find_engine("docker")).name == "docker"


@pytest.mark.parametrize(
    ("answers", "said"),
    [
        (_docker(host="tcp://127.0.0.1:2375"), "another machine, or ziran cannot tell (tcp://127"),
        (_docker(host="ssh://me@build"), "another machine, or ziran cannot tell (ssh://me@build)"),
        (_docker(host="npipe:////build/pipe/docker"), "another machine"),
        (_docker(host=""), "Is it Podman? Then write engine: podman"),
        (_docker(ServerVersion="27.5.1"), "version 27.5.1. ziran needs version 28 or newer"),
        (_docker(ServerVersion="9.0"), "version 9.0. ziran needs version 28 or newer"),
        (_docker(ServerVersion="dev"), "version dev. ziran needs version 28 or newer"),
        (_docker(ServerVersion=None), "version None. ziran needs version 28 or newer"),
        (_docker(KernelVersion="6.1-linuxkit"), "in a virtual machine: its kernel is 6.1-linuxkit"),
        (_docker(OSType="windows"), "runs windows containers"),
        (_docker(SecurityOptions=None), "does not answer"),
        ({**_docker(), "info": {"ServerErrors": ["cannot connect"]}}, "does not answer"),
        ({**_docker(), "info": "no json"}, "does not answer"),
        ({"context inspect": "unix:///x"}, "docker info failed: Error: refused"),
    ],
)
async def test_docker_elsewhere_or_silent_is_refused(
    bin_dir: Path, answers: dict[str, object], said: str
) -> None:
    log = _program(bin_dir, "docker", answers)
    with pytest.raises(SandboxError) as error:
        await find_engine(None)
    assert said in str(error.value) and "podman is not installed" in str(error.value)
    assert "Install rootless" not in str(error.value)  # one is there, and its line says what to do
    if "://" in said:  # it was not asked for anything
        assert "info" not in log.read_text()


MACHINE = [{"Name": "podman-machine-default", "Port": 40022}]
CONNECTIONS = [
    {"Name": "vm", "URI": "ssh://core@127.0.0.1:40022/run/p.sock", "Default": True},
    {"Name": "build", "URI": "ssh://me@build:40022/run/p.sock", "Default": False},
    {"Name": "tunnel", "URI": "ssh://me@localhost:2222/run/p.sock", "Default": False},
]


@pytest.mark.parametrize(
    ("variable", "value", "accepted"),
    [
        ("CONTAINER_HOST", "ssh://core@127.0.0.1:40022/run/p.sock", True),
        ("CONTAINER_HOST", "ssh://core@localhost:40022/run/p.sock", True),
        ("CONTAINER_CONNECTION", "vm", True),
        ("CONTAINER_HOST", "ssh://core@127.0.0.1:2222/run/p.sock", False),
        ("CONTAINER_HOST", "ssh://core@build:40022/run/p.sock", False),
        ("CONTAINER_HOST", "ssh://core@10.0.0.5:40022/run/p.sock", False),
        ("CONTAINER_HOST", "tcp://127.0.0.1", False),
        ("CONTAINER_HOST", "unix:///run/p.sock", False),
        ("CONTAINER_HOST", "ssh://[", False),
        ("CONTAINER_CONNECTION", "build", False),
        ("CONTAINER_CONNECTION", "tunnel", False),
        ("CONTAINER_CONNECTION", "unknown", False),
    ],
)
async def test_loopback_counts_only_for_podmans_own_machine(
    bin_dir: Path, monkeypatch: pytest.MonkeyPatch, variable: str, value: str, accepted: bool
) -> None:
    monkeypatch.setenv(variable, value)
    answers = {**_podman(remote=True, kernel="6.1-fcos"), "machine list": MACHINE}
    log = _program(bin_dir, "podman", {**answers, "system connection list": CONNECTIONS})
    if accepted:
        assert (await find_engine("podman")).name == "podman"
        return
    with pytest.raises(SandboxError, match="another machine"):
        await find_engine("podman")
    assert not log.exists() or "info" not in log.read_text()


async def test_an_old_podman_is_refused_and_the_other_engine_says_why(
    bin_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _program(bin_dir, "podman", _podman(version="3.4.4"))
    _program(bin_dir, "docker", _docker())
    engine = await find_engine(None)
    assert engine.name == "docker"
    assert engine.passed_over == ["podman has version 3.4.4. ziran needs version 4 or newer"]
    (bin_dir / "podman").unlink()
    assert (await find_engine(None)).passed_over == []  # it is only not there


@pytest.mark.parametrize("answers", [_podman(remote=True), _podman(kernel="6.1")])
async def test_podman_elsewhere_without_a_variable_is_refused(
    bin_dir: Path, answers: dict[str, object]
) -> None:
    _program(bin_dir, "podman", answers)
    with pytest.raises(SandboxError, match="another machine"):
        await find_engine(None)


# ── the command ───────────────────────────────────────────────────────


def _run(path: Path, *options: str) -> tuple[int, str]:
    result = CliRunner().invoke(cli, ["sandbox", str(path), *options])
    return result.exit_code, result.output


def test_without_an_engine_the_command_says_what_to_install(bin_dir: Path, tmp_path: Path) -> None:
    code, output = _run(_file(tmp_path, "version: 1\n"), "--check")
    assert code == 1
    assert "podman is not installed" in output and "docker is not installed" in output
    assert "Install rootless Podman or rootless Docker" in output


def test_a_remote_engine_gets_no_command_that_starts_anything(
    bin_dir: Path, tmp_path: Path
) -> None:
    log = _program(bin_dir, "docker", _docker(host="tcp://build:2376"))
    code, output = _run(_file(tmp_path, "version: 1\n"), "--check")
    assert code == 1 and "tcp://build:2376" in output
    assert [line.split()[0] for line in log.read_text().splitlines()] == ["context"]


def test_a_run_without_an_image_asks_no_engine(bin_dir: Path, tmp_path: Path) -> None:
    log = _program(bin_dir, "docker", _docker())
    code, output = _run(_file(tmp_path, "version: 1\n"))
    assert code == 1 and "image and model" in output and "--check" in output
    assert not log.exists()


def test_a_refused_file_asks_no_engine(bin_dir: Path, tmp_path: Path) -> None:
    log = _program(bin_dir, "docker", _docker())
    code, output = _run(_file(tmp_path, "version: 1\nmount: /\n"), "--check")
    assert code == 1 and "mount" in output and not log.exists()


@pytest.mark.parametrize(("change", "code"), [(lambda f: None, 0), (_set("ipv6", ["fe80::1"]), 1)])
def test_the_command_prints_each_check_and_exits_by_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: Any, code: int
) -> None:
    engine = Scripted("podman")
    engine.probe = change
    engine.passed_over = ["docker has version 20"]

    async def found(choice: str | None) -> Engine:
        assert choice == "podman"
        return engine

    monkeypatch.setattr("ziran.interfaces.cli.sandbox.find_engine", found)
    got, output = _run(_file(tmp_path, "version: 1\nengine: podman\n"), "--check")
    assert got == code and "Checking podman 1.2.3, rootless" in output
    assert "Passed over: docker has version 20" in output
    assert all(row in output for row in ROWS)
    assert ("FAILED  no IPv6           fe80::1. Switch" in output) == bool(code)
    assert ("This machine can hold a sandboxed run." in output) != bool(code)
    assert ("This machine cannot hold a sandboxed run" in output) == bool(code)


@pytest.mark.parametrize("moment", ["probe", "removal"])
def test_a_second_ctrl_c_does_not_end_the_removal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, moment: str
) -> None:
    class Impatient(Scripted):
        async def _call(self, *words: str, data: bytes | None = None) -> str:
            if words[1] == "rm":
                os.kill(os.getpid(), signal.SIGINT)
                await asyncio.sleep(0)
            return await super()._call(*words, data=data)

        async def lines(self, role: Any, given: bytes = b"") -> AsyncGenerator[str, None]:
            if role == "agent" and moment == "probe":
                os.kill(os.getpid(), signal.SIGINT)
                await asyncio.sleep(60)
            async for line in super().lines(role, given):
                yield line

    engine = Impatient("docker")

    async def found(choice: str | None) -> Engine:
        return engine

    monkeypatch.setattr("ziran.interfaces.cli.sandbox.find_engine", found)
    before = signal.default_int_handler  # the tests may have been started with it ignored
    was = signal.signal(signal.SIGINT, before)
    code, output = _run(_file(tmp_path, "version: 1\n"), "--check")
    assert code == 1 and output.count("Stopping, and removing what was made") == 1
    assert "Aborted!" in output and "This machine can" not in output
    assert engine.objects == {} and signal.signal(signal.SIGINT, was) is before
