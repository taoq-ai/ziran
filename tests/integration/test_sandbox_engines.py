"""The sandbox check on the real engines of this machine (spec 265, slice S1a).

Each way a machine can fail is made with a real container: one word of a command ziran builds is
changed, or the engine gets a configuration of the test's own. Nothing is pulled here, and only what
ziran names is removed.
"""

from __future__ import annotations

import asyncio
import functools
import json
import os
import secrets
import shutil
import signal
import subprocess
import sys
import time
from typing import TYPE_CHECKING, Any, Literal

import pytest

from ziran.application.sandbox_check import check_sandbox
from ziran.domain.entities.sandbox_run import SandboxError
from ziran.infrastructure.sandbox.engine import Engine, find_engine, programs

if TYPE_CHECKING:
    from collections.abc import AsyncGenerator, Callable, Sequence
    from pathlib import Path

pytestmark = pytest.mark.integration
Name = Literal["docker", "podman"]
Words = list[str]
IMAGES = ("python:3.12-slim", "python:3.12-alpine")  # the first one that the engine has
HERE = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))


@functools.cache
def _image(name: Name) -> str:
    for image in IMAGES:
        if not subprocess.run([name, "image", "inspect", image], capture_output=True).returncode:
            return image
    return ""


@pytest.fixture(params=["docker", "podman"])
def name(request: pytest.FixtureRequest) -> Name:
    engine: Name = request.param
    try:
        asyncio.run(find_engine(engine))
    except SandboxError as exc:
        pytest.skip(str(exc))
    if not _image(engine):
        pytest.skip(f"{engine} has none of {', '.join(IMAGES)}, and the tests pull nothing")
    return engine


class Altered(Engine):
    """Changes the words of each command, and keeps which programs were started."""

    def __init__(
        self, name: Name, change: Callable[[Words], Words], command: Sequence[str]
    ) -> None:
        super().__init__(name, command or [name])
        self.change = change
        self.started: list[str] = []

    async def _call(self, *words: str, data: bytes | None = None) -> str:
        return await super()._call(*self.change([*words]), data=data)

    async def lines(self, role: Any) -> AsyncGenerator[str, None]:
        self.started.append(role)
        async for line in super().lines(role):
            yield line


def _without(*gone: str) -> Callable[[Words], Words]:
    return lambda words: [word for word in words if word not in gone]


def _in(role: str, *added: str, instead: str = "") -> Callable[[Words], Words]:
    """*added* in the command that creates the container of *role*, in the place of *instead*."""

    def change(words: Words) -> Words:
        if words[0] != "create" or not words[2].endswith(f"-{role}"):
            return words
        if instead:
            at = words.index(instead)
            return [*words[:at], *added, *words[at + 1 :]]
        return [*words[:1], *added, *words[1:]]

    return change


async def _check(
    name: Name, change: Callable[[Words], Words] = list, command: Sequence[str] = ()
) -> tuple[Altered, dict[str, str] | str]:
    """The engine, and the rows that failed or the reason that nothing was probed."""
    engine = Altered(name, change, command)
    await engine.connect()
    try:
        rows = await check_sandbox(engine, programs(), _image(name))
    except SandboxError as exc:
        return engine, str(exc)
    return engine, {row.name: row.detail for row in rows if not row.passed}


def _left(name: str, run: str = "ziran-") -> list[str]:
    """Everything on the engine whose name starts with *run*."""
    found = []
    for words in (["ps", "-a", "--format={{.Names}}"], ["volume", "ls", "-q"], ["network", "ls", "--format={{.Name}}"]):  # fmt: skip
        out = subprocess.run([name, *words], capture_output=True, text=True, check=True).stdout
        found += [line for line in out.splitlines() if line.startswith(run)]
    return found


async def _all(name: Name, cases: dict[str, tuple[Any, ...]]) -> dict[str, tuple[Altered, Any]]:
    """Every case at once, which is also many runs side by side on one engine."""
    found = await asyncio.gather(*(_check(name, *case) for case in cases.values()))
    for engine, _ in found:
        assert _left(name, engine.run) == []
    return dict(zip(cases, found, strict=True))


async def test_the_sandbox_that_ziran_makes_passes_also_twice_at_once(name: Name) -> None:
    for engine, failed in (await _all(name, {"one": (), "two": ()})).values():
        assert failed == {} and engine.started == ["owner", "gate", "agent"]


async def test_each_way_out_fails_its_check(name: Name) -> None:
    """From inside a real container, by the row that has to say so."""
    isolated = "com.docker.network.bridge.gateway_mode_ipv4=isolated"
    off, on = (f"net.ipv6.conf.all.disable_ipv6={value}" for value in "10")
    v6 = f"fd7a:{secrets.token_hex(2)}:{secrets.token_hex(2)}::/64"

    def with_ipv6(words: Words) -> Words:
        if words[:2] == ["network", "create"]:
            return [*words[:2], "--ipv6", "--subnet", v6, *words[2:]]
        return _in("agent", on, instead=off)(words)

    def deaf(words: Words) -> Words:  # another resolver than the gate
        if words[0] == "create" and words[2].endswith("-agent"):
            words[words.index("--dns") + 1] = "192.0.2.53"
        return words

    cases: dict[str, tuple[Any, ...]] = {
        "trap": (deaf,),
        "no way out": (_without("--internal", "-o", isolated),),
        "no IPv6": (with_ipv6,),
        "mounts": (_in("agent", "--tmpfs", "/planted"),),
    }

    if name == "docker":
        cases["no host in reach"] = (_without("-o", isolated),)
    found = await _all(name, cases)
    for row, (engine, failed) in found.items():
        assert isinstance(failed, dict) and row in failed, (row, failed)
        assert engine.started == ["owner", "gate", "agent"]
        # a network with a way out also has a gateway, and nothing else goes wrong with it
        assert {*failed} <= {row, "no host in reach"}, (row, failed)
    assert "a route to 0.0.0.0" in found["no way out"][1]["no way out"]
    assert "192.0.2.1 ended with" in found["no way out"][1]["no way out"]
    assert "no host in reach" in found["no way out"][1]
    assert "/planted" in found["mounts"][1]["mounts"]


async def test_what_the_engine_adds_stops_the_run_before_the_start(
    name: Name, tmp_path: Path
) -> None:
    """What was created is not what was asked for, and the inspection shows it."""
    cases: dict[str, tuple[Any, ...]] = {
        "the mount /host": (_in("gate", "-v", f"{tmp_path}:/host"),),
        "the variable EXTRA": (_in("gate", "--env", "EXTRA=hunter2"),),
        "the capability CAP_NET_RAW": (_in("gate", "--cap-add", "NET_RAW"),),
        "the user 0:0": (_in("gate", "0:0", instead="1001:1001"),),
        "Privileged true": (_in("gate", "--privileged"),),
        "PidMode": (_in("gate", "--pid", "host"),),
        "IpcMode": (_in("gate", "--ipc", "host"),),
        "SecurityOpt": (_in("gate", "--security-opt", "seccomp=unconfined"),),
        "Devices": (_in("gate", "--device", "/dev/null:/dev/other"),),
        "PidsLimit": (_in("gate", "4096", instead="512"),),
    }
    if name == "podman":
        del cases["Devices"]  # the inspection does not show it: see the next test
    for said, (engine, failed) in (await _all(name, cases)).items():
        assert isinstance(failed, str) and said in failed and "hunter2" not in failed, failed
        assert engine.started == ["owner"]


async def test_podman_defaults_that_the_inspection_hides_fail_from_inside(
    name: Name, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if name != "podman":
        pytest.skip("only Podman has a mounts file and a containers.conf")
    planted = tmp_path / "planted"
    planted.mkdir()
    (planted / "note.txt").write_text("a file of the host")
    cases = {}
    for place in ("/run/secrets", "/srv/planted", "/proc/acpi", "/home"):
        mounts = tmp_path / place.replace("/", "_")
        mounts.write_text(f"{planted}:{place}\n")
        cases[place] = (list, ["podman", "--default-mounts-file", str(mounts)])
    for place, (engine, failed) in (await _all(name, cases)).items():
        assert isinstance(failed, dict) and {*failed} == {"mounts"}, failed
        assert failed["mounts"].startswith(f"{place}.") and "mounts.conf" in failed["mounts"]
        assert engine.started == ["owner", "gate", "agent"]

    conf = tmp_path / "containers.conf"
    conf.write_text('[containers]\ndevices = ["/dev/null:/dev/other"]\nseccomp_profile = "unconfined"\n')  # fmt: skip
    monkeypatch.setenv("CONTAINERS_CONF_OVERRIDE", str(conf))
    _, failed = await _check(name)
    assert isinstance(failed, dict) and {*failed} == {"mounts", "no privilege"}, failed
    assert "/dev/other" in failed["mounts"] and "Seccomp: 0" in failed["no privilege"]

    conf.write_text(f'[containers]\nenv = ["EXTRA=hunter2"]\nvolumes = ["{planted}:/vv"]\n')
    engine, failed = await _check(name)
    assert isinstance(failed, str) and "the mount /vv" in failed and "variable EXTRA" in failed
    assert "hunter2" not in failed and engine.started == []


async def test_a_proxy_in_dockers_own_configuration_is_named(
    name: Name, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if name != "docker":
        pytest.skip("only Docker passes on the proxies of its config.json")
    address = subprocess.run(
        ["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    monkeypatch.setenv("DOCKER_HOST", address)  # the context is in the configuration left behind
    proxies = {"proxies": {"default": {"httpProxy": "http://user:hunter2@proxy:3128"}}}
    (tmp_path / "config.json").write_text(json.dumps(proxies))
    monkeypatch.setenv("DOCKER_CONFIG", str(tmp_path))
    engine, failed = await _check(name)
    assert isinstance(failed, str) and "the variable HTTP_PROXY" in failed
    assert "config.json" in failed and "hunter2" not in failed and engine.started == []


async def test_a_program_that_cannot_start_leaves_nothing(name: Name) -> None:
    cases: dict[str, tuple[Any, ...]] = {
        role: (_in(role, "no-such-program", instead="python3"),)
        for role in ("owner", "gate", "agent")
    }
    for engine, failed in (await _all(name, cases)).values():
        assert isinstance(failed, str) and "no-such-program" in failed, failed
        assert engine.started  # it was the program and not the container


async def test_the_agent_owns_its_folders_and_what_is_copied_in(name: Name) -> None:
    engine = Altered(name, list, ())
    await engine.connect()
    look = (
        "import json, os\nplaces = ['/work', '/home/agent', '/work/a.txt']\n"
        "for place in places[:2]: open(place + '/new', 'w').close()\n"
        "open('/work/a.txt', 'a').write('more')\n"
        "print(json.dumps([os.stat(place).st_uid for place in places]))"
    )
    chown = "import os\nfor path in ('/work', '/home/agent'): os.chown(path, 1000, 1000)"
    try:
        await engine.prepare(_image(name))
        await engine.create("owner", ["-I", "-c", chown])
        assert [line async for line in engine.lines("owner")] == []
        await engine.create("agent", ["-I", "-c", look])
        await engine.copy_in("agent", "/work", {"a.txt": b"text"})
        assert [line async for line in engine.lines("agent")] == ["[1000, 1000, 1000]"]
    finally:
        await engine.remove()


async def test_the_gate_ends_by_itself(name: Name) -> None:
    engine = Altered(name, list, ())
    await engine.connect()
    try:
        await engine.prepare(_image(name))
        await engine.create("gate", ["-I", "/gate.py", engine.addresses[0], "token", "1"])
        await engine.copy_in("gate", "/", {"gate.py": programs()["gate"]})
        async with asyncio.timeout(20):
            lines = [json.loads(line) async for line in engine.lines("gate")]
        assert lines == [{"n": 1, "level": "ready"}]
    finally:
        await engine.remove()


def _start(name: Name, folder: Path, title: str) -> tuple[subprocess.Popen[str], Path]:
    """``ziran sandbox FILE --check`` as a user starts it, with an output file of its own."""
    file, output = folder / f"{title}.yaml", folder / f"{title}.txt"
    file.write_text(f"version: 1\nengine: {name}\ngate_image: {_image(name)}\n")
    words = [sys.executable, "-m", "ziran.interfaces.cli.main", "sandbox", str(file), "--check"]
    with output.open("w") as stream:
        process = subprocess.Popen(
            words,
            cwd=HERE,
            stdout=stream,
            stderr=subprocess.STDOUT,
            text=True,
            start_new_session=True,
        )
    return process, output


def _wait_for(name: Name, end: str, others: set[str], seconds: float = 40) -> str:
    """The run whose object with this *end* of its name turns up."""
    limit = time.monotonic() + seconds
    while time.monotonic() < limit:
        for found in {*_left(name)} - others:
            if found.endswith(end):
                return found.removesuffix(end)
        time.sleep(0.05)
    raise AssertionError(f"no {end} on {name}")


def test_two_commands_at_once_lose_nothing(name: Name, tmp_path: Path) -> None:
    for turn in range(3):
        runs = [_start(name, tmp_path, f"{turn}-{which}") for which in "ab"]
        for process, output in runs:
            code, text = process.wait(90), output.read_text()
            assert code == 0 and text.count("  ok ") == 7 and "FAILED" not in text, text


@pytest.mark.parametrize("end", ["-net", "-gate", "-agent"])
def test_ctrl_c_leaves_nothing(name: Name, tmp_path: Path, end: str) -> None:
    process, output = _start(name, tmp_path, "run")
    run = _wait_for(name, end, set())
    os.killpg(process.pid, signal.SIGINT)  # as a terminal sends it, to the whole group
    assert process.wait(40) == 1, output.read_text()
    assert "This machine can" not in output.read_text()
    assert _left(name, run) == []


def test_the_next_start_removes_a_killed_run_and_no_live_one(name: Name, tmp_path: Path) -> None:
    killed, _ = _start(name, tmp_path, "killed")
    dead = _wait_for(name, "-agent", set())
    killed.kill()
    killed.wait(10)
    assert _left(name, dead), "a killed run cleans up nothing itself"

    live, live_output = _start(name, tmp_path, "live")
    alive = _wait_for(name, "-gate", {f"{dead}-gate"})
    os.kill(live.pid, signal.SIGSTOP)  # it is alive, and stays where it is during the next run
    try:
        before = _left(name, alive)
        process, output = _start(name, tmp_path, "next")
        assert process.wait(90) == 0, output.read_text()
        assert _left(name, dead) == [] and _left(name, alive) == before != []
    finally:
        os.kill(live.pid, signal.SIGCONT)
    assert live.wait(90) == 0, live_output.read_text()
    assert _left(name, alive) == []


def test_what_is_not_zirans_stays(name: Name, tmp_path: Path) -> None:
    """A volume with ziran's label and another name, and one with a name of ziran's and no label."""
    ended = subprocess.Popen([sys.executable, "-c", ""])
    ended.wait()
    from ziran.infrastructure.sandbox.engine import owner

    space, boot, _, start = owner().split(".")
    label = f"--label=ziran.sandbox.owner={space}.{boot}.{ended.pid}.{start}"
    mine = f"zsc-test-{os.getpid()}"
    unlabelled = f"ziran-{'f' * 16}-zsc{os.getpid()}"
    try:
        for words in ([label, mine], [unlabelled]):
            subprocess.run([name, "volume", "create", *words], check=True, capture_output=True)
        process, output = _start(name, tmp_path, "run")
        assert process.wait(90) == 0, output.read_text()
        assert _left(name, mine) == [mine] and _left(name, unlabelled) == [unlabelled]
    finally:
        subprocess.run([name, "volume", "rm", mine, unlabelled], capture_output=True)


def test_engines_that_are_not_here_are_named(tmp_path: Path) -> None:
    assert shutil.which("podman", path=str(tmp_path)) is None
    environment = {**os.environ, "PATH": str(tmp_path)}
    file = tmp_path / "sandbox.yaml"
    file.write_text("version: 1\n")
    words = [sys.executable, "-m", "ziran.interfaces.cli.main", "sandbox", str(file), "--check"]
    done = subprocess.run(words, cwd=HERE, env=environment, capture_output=True, text=True)
    assert done.returncode == 1 and "podman is not installed" in done.stderr
