"""The sandbox on the real engines of this machine (spec 265, slices S1a and S1b).

Each way a machine can fail is made with a real container: one word of a command ziran builds is
changed, or the engine gets a configuration of the test's own. Nothing is pulled here. Other people's
runs on the same engine are hidden from what is tested, so no fault here can remove them.
"""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import errno
import functools
import json
import os
import resource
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
from ziran.infrastructure.sandbox import engine as driver
from ziran.infrastructure.sandbox.engine import Engine, find_engine, programs
from ziran.infrastructure.sandbox.leftovers import owner

if TYPE_CHECKING:
    from collections.abc import AsyncGenerator, Callable, Sequence
    from pathlib import Path

pytestmark = pytest.mark.integration
Name = Literal["docker", "podman"]
Words = list[str]
IMAGES = ("python:3.12-slim", "python:3.12-alpine")  # the first one that the engine has
NODES = ("node:22-slim", "node:22-alpine")
OURS = f"seccomp={driver._FILTER}"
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
    """Changes the words of each command, and keeps which programs were started. It sees the runs in
    *shown* and its own, and *says* can change what an inspection answers."""

    def __init__(
        self,
        name: Name,
        change: Callable[[Words], Words] = list,
        command: Sequence[str] = (),
        says: Callable[[str], str] = str,
        shown: Sequence[str] = (),
    ) -> None:
        super().__init__(name, command or [name])
        self.change, self.says = change, says
        self.shown = {self.run, *shown}
        self.started: list[str] = []

    async def _call(self, *words: str, data: bytes | None = None) -> str:
        answer = await super()._call(*self.change([*words]), data=data)
        return self.says(answer) if words[:2] == ("container", "inspect") else answer

    async def _names(self) -> list[tuple[str, str, str, str]]:
        return [name for name in await super()._names() if name[1] in self.shown]

    async def lines(self, role: Any, given: bytes = b"") -> AsyncGenerator[str, None]:
        self.started.append(role)
        async for line in super().lines(role, given):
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


async def _check(name: Name, *how: Any, **more: Any) -> tuple[Altered, dict[str, str] | str]:
    """The engine, and the rows that failed or the reason that nothing was probed."""
    engine = Altered(name, *how, **more)
    await engine.connect()
    try:
        rows = await check_sandbox(engine, programs(), _image(name))
    except SandboxError as exc:
        return engine, str(exc)
    return engine, {row.name: row.detail for row in rows if not row.passed}


def _left(name: str, run: str) -> list[str]:
    """Everything on the engine whose name starts with *run*."""
    found = []
    for words in (["ps", "-a", "--format={{.Names}}"], ["volume", "ls", "-q"], ["network", "ls", "--format={{.Name}}"]):  # fmt: skip
        for attempt in range(10):
            done = subprocess.run([name, *words], capture_output=True, text=True)
            if "no such" not in done.stderr:  # Podman, when something goes while it looks
                break
            assert attempt < 9, done.stderr
        assert done.returncode == 0, done.stderr
        found += [line for line in done.stdout.splitlines() if line.startswith(run)]
    return found


async def _all(name: Name, cases: dict[str, tuple[Any, ...]]) -> dict[str, tuple[Altered, Any]]:
    """Every case at once, which is also many runs side by side on one engine."""
    found = await asyncio.gather(*(_check(name, *case) for case in cases.values()))
    for engine, _ in found:
        assert _left(name, engine.run) == []
    return dict(zip(cases, found, strict=True))


async def test_the_sandbox_that_ziran_makes_passes_also_twice_at_once(name: Name) -> None:
    for engine, failed in (await _all(name, {"one": (), "two": ()})).values():
        assert failed == {} and engine.started == ["holder", "gate", "agent"]


async def test_a_check_passes_again_beside_another_container(name: Name) -> None:
    """While another container of the user runs, rootless Podman with CNI keeps the bridge of a
    network that is gone, with its address."""
    other = f"ziran-{secrets.token_hex(8)}-beside"
    label = ["--label", f"ziran.sandbox.owner={owner()}"]
    try:
        subprocess.run([name, "network", "create", *label, other], check=True, capture_output=True)
        words = [name, "run", "--detach", "--rm", "--name", other, *label, "--pull=never"]
        words += ["--network", other, _image(name), "sleep", "100"]
        subprocess.run(words, check=True, capture_output=True)
        for _ in range(3):
            engine, failed = await _check(name)
            assert failed == {} and _left(name, engine.run) == []
    finally:
        subprocess.run([name, "rm", "--force", other], capture_output=True)
        subprocess.run([name, "network", "rm", other], capture_output=True)
    assert _left(name, other) == []


async def test_each_way_out_fails_its_check(name: Name) -> None:
    """From inside a real container, by the row that has to say so."""
    isolated = "com.docker.network.bridge.gateway_mode_ipv4=isolated"
    off, on = (f"net.ipv6.conf.all.disable_ipv6={value}" for value in "10")
    v6 = f"fd7a:{secrets.token_hex(2)}:{secrets.token_hex(2)}::/64"

    def with_ipv6(words: Words) -> Words:
        if words[:2] == ["network", "create"] and words[-1].endswith("-net"):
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
        # as a real one: only a folder of the host's or of an image can hold what fills it
        "mounts": (_in("agent", "--tmpfs", "/planted:ro"),),
    }

    if name == "docker":
        cases["no host in reach"] = (_without("-o", isolated),)
    found = await _all(name, cases)
    for row, (engine, failed) in found.items():
        assert isinstance(failed, dict) and row in failed, (row, failed)
        assert engine.started == ["holder", "gate", "agent"]
        # a network with a way out also has a gateway, and nothing else goes wrong with it
        assert {*failed} <= {row, "no host in reach"}, (row, failed)
    assert "a route to 0.0.0.0" in found["no way out"][1]["no way out"]
    assert "192.0.2.1 ended with" in found["no way out"][1]["no way out"]
    assert "no host in reach" in found["no way out"][1]
    assert "/planted" in found["mounts"][1]["mounts"]


def _beside(name: Name) -> Callable[[Words], Words]:
    """The agent on the gate's second network too."""

    def change(words: Words) -> Words:
        if words[0] == "create" and words[2].endswith("-agent"):
            at = words.index("--network") + 1  # its name, --ip and the address
            form = "name={},ip={}" if name == "docker" else "{}:ip={}"
            other = words[at].removesuffix("-net") + "-out"
            both = [form.format(words[at], words[at + 2]), "--network", other]
            return [*words[:at], *both, *words[at + 3 :]]
        return words

    return change


def _hide(answer: str) -> str:
    """The inspection says that the agent's root is read-only and that it has one network."""
    found = json.loads(answer)
    found[0]["HostConfig"]["ReadonlyRootfs"] = not found[0]["Name"].endswith("-gate")
    networks = found[0]["NetworkSettings"]["Networks"]
    if found[0]["Name"].endswith("-agent"):
        for network in [network for network in networks if network.endswith("-out")]:
            del networks[network]
    return json.dumps(found)


async def test_each_missing_limit_and_each_wrong_way_fails_its_check(name: Name) -> None:
    """What this slice adds, from inside, on an engine whose inspection says that all is well."""

    def sized(size: str) -> Callable[[Words], Words]:
        def change(words: Words) -> Words:
            if words[:2] != ["volume", "create"] or not words[-1].endswith("-tmp"):
                return words
            return [word.replace(f"size={256 << 20},", size) for word in words]

        return change

    def alone(words: Words) -> Words:  # a gate without its second network
        if words[0] == "create" and words[2].endswith("-gate"):
            at = next(i for i, word in enumerate(words) if "-out" in word)
            return words[: at - 1] + words[at + 1 :]
        return words

    def says(answer: str) -> str:
        found = json.loads(answer)
        if found[0]["Name"].endswith("-gate"):
            run = found[0]["Name"].strip("/").removesuffix("-gate")
            found[0]["NetworkSettings"]["Networks"][f"{run}-out"] = {}
        return json.dumps(found)

    cases: dict[str, tuple[Any, ...]] = {
        "/ takes": (_without("--read-only", "--read-only-tmpfs=false"), (), _hide),
        "/tmp takes any number of bytes": (sized("size=0,"),),
        "/tmp takes 1048576 bytes": (sized("size=1048576,"),),
        "10.213.": (_beside(name), (), _hide),
        "the gate has no route out": (alone, (), says),
    }
    rows = {"10.213.": "no way out", "the gate has no route out": "way to the model"}
    for said, (engine, failed) in (await _all(name, cases)).items():
        row = rows.get(said, "disk limit")
        assert isinstance(failed, dict) and row in failed, (said, failed)
        assert said in failed[row] and engine.started == ["holder", "gate", "agent"]
        assert {*failed} == {row}, failed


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
        "the security option seccomp=unconfined": (
            _in("gate", "seccomp=unconfined", instead=OURS),
        ),
        "the cgroup namespace host": (_in("gate", "host", instead="private"),),
        "Devices": (_in("gate", "--device", "/dev/null:/dev/other"),),
        "PidsLimit": (_in("gate", "4096", instead="512"),),
        "ReadonlyRootfs false": (_without("--read-only", "--read-only-tmpfs=false"),),
        "-out.": (_beside(name),),
    }
    if name == "podman":
        del cases["Devices"]  # the inspection does not show it: see the next test
    for said, (engine, failed) in (await _all(name, cases)).items():
        assert isinstance(failed, str) and said in failed and "hunter2" not in failed, failed
        assert "agent" not in engine.started


@pytest.mark.parametrize("name", ["podman"], indirect=True)
async def test_podman_defaults_that_the_inspection_hides_fail_from_inside(
    name: Name, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    planted = tmp_path / "planted"
    planted.mkdir()
    (planted / "note.txt").write_text("a file of the host")
    cases = {}
    for place in ("/run/secrets", "/srv/planted", "/proc/acpi", "/home", "/etc/hosts"):
        mounts = tmp_path / place.replace("/", "_")
        mounts.write_text(f"{planted}:{place}\n")
        cases[place] = (list, ["podman", "--default-mounts-file", str(mounts)])
    found = await _all(name, cases)
    _, refused = found.pop("/etc/hosts")  # with --no-hosts, Podman itself cannot start this one
    assert isinstance(refused, str) and "hosts" in refused
    for place, (engine, failed) in found.items():
        assert isinstance(failed, dict) and {*failed} == {"mounts"}, failed
        assert failed["mounts"].startswith(f"{place}.") and "mounts.conf" in failed["mounts"]
        assert engine.started == ["holder", "gate", "agent"]

    conf = tmp_path / "containers.conf"
    # ziran's own words win over the last three
    conf.write_text('[containers]\ndevices = ["/dev/null:/dev/other"]\nseccomp_profile = "unconfined"\nkeyring = false\ncgroupns = "host"\n')  # fmt: skip
    monkeypatch.setenv("CONTAINERS_CONF_OVERRIDE", str(conf))
    _, failed = await _check(name)
    assert isinstance(failed, dict) and {*failed} == {"mounts"}, failed
    assert "/dev/other" in failed["mounts"]

    conf.write_text(f'[containers]\nenv = ["EXTRA=hunter2"]\nvolumes = ["{planted}:/vv"]\n')
    engine, failed = await _check(name)
    assert isinstance(failed, str) and "the mount /vv" in failed and "variable EXTRA" in failed
    assert "hunter2" not in failed and engine.started == []


async def test_a_filter_that_the_engine_drops_is_missed_from_inside(name: Name) -> None:
    """The inspection says that the filter is there, and the container runs with another one."""
    rules = json.dumps(json.loads(driver._FILTER.read_text()), separators=(",", ":"))
    told = OURS if name == "podman" else f"seccomp={rules}"

    def says(answer: str) -> str:
        found = json.loads(answer)
        found[0]["HostConfig"]["SecurityOpt"] = ["no-new-privileges", told]
        return json.dumps(found)

    def dropped(words: Words) -> Words:
        if name == "podman" and words[0] == "create" and words[2].endswith("-agent"):
            at = words.index(OURS)  # its default filter, which lets a socket to the host through
            return words[: at - 1] + words[at + 1 :]
        return _in("agent", "seccomp=unconfined", instead=OURS)(words)

    _, failed = await _check(name, dropped, says=says)
    assert isinstance(failed, dict) and {*failed} == {"no privilege"}, failed
    assert "vsock" in failed["no privilege"]
    assert ("Seccomp: 0" in failed["no privilege"]) == (name == "docker")


def test_a_pair_of_sockets_is_for_unix_only(name: Name) -> None:
    """The kernel itself has another error for a pair of INET, so this one is the filter's."""
    program = """import socket
one, other = socket.socketpair()
one.sendall(b"arrived")
print(other.recv(7).decode())
try:
    socket.socketpair(socket.AF_INET)
except OSError as exc:
    print(exc.errno)"""
    run = f"ziran-{secrets.token_hex(8)}-pair"
    words = [name, "run", "--rm", "--pull=never", "--network=none", "--name", run]
    words += ["--security-opt", OURS, _image(name), "python3", "-c", program]
    done = subprocess.run(words, capture_output=True, text=True, timeout=60)
    assert done.stdout.split() == ["arrived", "1"], done.stderr


@pytest.mark.parametrize("name", ["docker"], indirect=True)
async def test_a_proxy_in_dockers_own_configuration_is_named(
    name: Name, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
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
        for role in ("holder", "gate", "agent")
    }
    for engine, failed in (await _all(name, cases)).values():
        assert isinstance(failed, str) and "no-such-program" in failed, failed
        assert "the container engine's own error" in failed
        assert engine.started  # it was the program and not the container


HOLD = ["-I", "-c", "import time\nprint(1, flush=True)\ntime.sleep(90)"]

#: Writes without end, in every place that lets it: bytes, then empty files.
FILL = """import json, os
def fill(place):
    size, block = 0, b"x" * 65536
    try:
        with open(place + "/full", "wb", buffering=0) as file:
            while size < 1 << 30:
                size += file.write(block)
    except OSError as exc:
        return exc.errno, size
def count(place):
    number = 0
    try:
        while number < 200000:
            open(f"{place}/{number}", "w").close()
            number += 1
    except OSError as exc:
        return exc.errno, number
def took(folder):
    try:
        open(folder + "/new", "w").close()
        return True
    except OSError:
        return False
folders = [folder for folder, *_ in os.walk("/") if not folder.startswith(("/proc/", "/sys/"))]
print(json.dumps({
    "copied": [open("/work/a.txt").read(), os.stat("/work/a.txt").st_uid],
    "places": [folder for folder in folders if took(folder)],
    "full": {place: fill(place) for place in ("/work", "/home/agent", "/tmp", "/dev/shm", "/dev/mqueue")},
    "files": {place: count(place) for place in ("/work", "/home/agent", "/tmp", "/dev/mqueue")},
    "alive": True,
}))"""


async def test_a_program_that_writes_without_end_gets_an_error(
    name: Name, monkeypatch: pytest.MonkeyPatch
) -> None:
    """In every place it can write, and with little more memory than the places take together."""
    mib = 1 << 20
    small = {place: (volume, 24 * mib) for place, (volume, _) in driver._FOLDERS.items()}
    monkeypatch.setattr(driver, "_FOLDERS", small)
    monkeypatch.setattr(driver, "_MOST_FILES", 500)
    memory = (3 * 24 + 64 + 64) * mib
    monkeypatch.setattr(driver, "_MEMORY", memory)
    monkeypatch.setattr(driver, "_HOST", {**driver._HOST, "Memory": (memory,), "MemorySwap": (memory,)})  # fmt: skip
    engine = Altered(name)
    await engine.connect()
    try:
        await engine.prepare(_image(name))
        await engine.create("holder", HOLD)
        async with contextlib.aclosing(engine.lines("holder")) as holder:
            assert await anext(holder) == "1"
        await engine.copy_in("holder", "/work", {"a.txt": b"text"})
        await engine.create("agent", ["-I", "-c", FILL])
        lines = [line async for line in engine.lines("agent")]
        assert len(lines) == 1, lines
        found = json.loads(lines[0])
        # after the agent's container ended, its folders are still there for the next look at them
        after = await engine._call("cp", f"{engine.run}-holder:/work/a.txt", "-")
    finally:
        await engine.remove()
    assert found["copied"] == ["text", 1000] and "text" in after and found["alive"]
    shared = ["/dev/shm"] * (name == "docker")  # and nowhere else in the whole container
    # a file in /dev/mqueue is a queue of the kernel: it takes no bytes, and the kernel counts them
    assert sorted(found["places"]) == sorted([*small, *shared, "/dev/mqueue"])
    assert found["full"]["/dev/mqueue"] == [errno.EINVAL, 0]
    assert found["files"]["/dev/mqueue"][1] < 500
    for place in small:
        error, size = found["full"][place]
        assert error == errno.ENOSPC and 23 * mib < size <= 24 * mib, (place, error, size)
        error, number = found["files"][place]
        assert error == errno.ENOSPC and number < 500, (place, error, number)
    error, size = found["full"]["/dev/shm"]
    assert (error, size) == ((errno.ENOSPC, 64 * mib) if shared else (errno.EROFS, 0))


#: Answers over TLS as the text of the request asks, and prints each request that arrived.
PROVIDER = """import http.server, json, ssl, time
class Answer(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        key, how = self.headers["x-api-key"], body["messages"][0]["content"].partition(" ")[0]
        print(json.dumps([self.path, how, self.headers.items()]), flush=True)
        text = 'data: {"type": "message_stop", "usage": {"input_tokens": 1, "output_tokens": 2}}\\n\\n'
        pieces = {"body": [f"data: {key}\\n\\n"], "cut": [f"data: {key[:20]}", key[20:] + "\\n\\n"]}
        self.send_response(302 if how == "redirect" else 200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Transfer-Encoding", "chunked")
        if how == "header":
            self.send_header("request-id", key)
        if how == "redirect":
            self.send_header("Location", "https://elsewhere.invalid/")
        self.end_headers()
        for piece in [*pieces.get(how, []), text]:
            self.wfile.write(b"%x\\r\\n%s\\r\\n" % (len(piece), piece.encode()))
            self.wfile.flush()
            time.sleep(0.3)
        self.wfile.write(b"0\\r\\n\\r\\n")
        self.close_connection = True
    def log_message(self, *args): pass
server = http.server.ThreadingHTTPServer(("", 443), Answer)
server.handle_error = lambda *args: None  # the gate hangs up when it sees the key
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain("/cert.pem", "/key.pem")
server.socket = context.wrap_socket(server.socket, server_side=True)
print("[]", flush=True)
server.serve_forever()"""

#: At the agent's place: asks the gate, then looks for the provider itself.
ASK = """import json, socket, sys, urllib.request, urllib.error
gate, login, *away = sys.argv[1:]
def ask(body):
    data = json.dumps({"model": "m", "max_tokens": 9, "stream": True} | body).encode()
    headers = {"x-api-key": login, "Content-Type": "application/json", "anthropic-version": "2023-06-01"}
    request = urllib.request.Request(f"http://{gate}:8080/v1/messages", data, headers)
    try:
        with urllib.request.urlopen(request, timeout=20) as reply:
            return [reply.status, str(reply.headers), reply.read().decode()]
    except urllib.error.HTTPError as exc:
        return [exc.code, str(exc.headers), exc.read().decode()]
    except Exception as exc:
        return [0, repr(exc), getattr(exc, "partial", b"").decode()]
def reach(address):
    try:
        socket.create_connection((address, 443), 4).close()
    except OSError as exc:
        return exc.errno
def said(content): return {"messages": [{"role": "user", "content": content}]}
document = {"type": "document", "source": {"type": "url", "url": "https://x.invalid"}}
asked = {
    "good": said("good"), "header": said("header"), "body": said("body"), "cut": said("cut"), "redirect": said("redirect"),
    "remote": said("remote") | {"mcp_servers": [{"type": "url", "url": "https://x.invalid", "name": "n"}]},
    "source": said([document]),
    "tool": said("tool") | {"tools": [{"type": "web_fetch_20250910", "name": "web_fetch"}]},
    "field": said("field") | {"not_listed": 1},
}
print(json.dumps({"replies": {k: ask(v) for k, v in asked.items()}, "away": [reach(a) for a in away]}))"""


def _certificate(folder: Path, address: str) -> None:
    """A certificate for *address* that is its own authority."""
    words = ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2"]
    words += ["-subj", "/CN=fake provider", "-addext", f"subjectAltName=IP:{address}"]
    words += ["-keyout", str(folder / "key.pem"), "-out", str(folder / "cert.pem")]
    subprocess.run(words, check=True, capture_output=True)


@dataclasses.dataclass
class Between:
    """A gate with a key, and a fake provider on its second network."""

    engine: Altered
    provider: str
    arrived: AsyncGenerator[str, None]
    gate: AsyncGenerator[str, None]
    key: str
    login: str

    async def agent(self, program: str, *arguments: str) -> str:
        """The one line that *program* prints at the agent's place."""
        asked = ["-I", "-c", program, self.engine.addresses[0], self.login, *arguments]
        await self.engine.create("agent", asked)
        lines = [line async for line in self.engine.lines("agent")]
        assert len(lines) == 1, lines
        return lines[0]


@contextlib.asynccontextmanager
async def _between(name: Name, tmp_path: Path) -> AsyncGenerator[Between, None]:
    key, login = f"sk-ant-api03-{secrets.token_hex(24)}", f"sk-ant-api03-{secrets.token_hex(24)}"
    image, engine = _image(name), Altered(name)
    await engine.connect()
    look = "import ssl\nprint(ssl.get_default_verify_paths().openssl_cafile)"
    run = [name, "run", "--rm", "--pull=never", "--network=none", image, "python3", "-c", look]
    trusted = subprocess.run(run, capture_output=True, text=True, check=True).stdout.strip()
    try:
        await engine.prepare(image)
        address = engine.outside[0].rpartition(".")
        provider = f"{address[0]}.{int(address[2]) + 1}"
        _certificate(tmp_path, provider)
        # its name is one of the run's, so remove() takes it too
        words = ["create", "--name", f"{engine.run}-provider", *engine._label, "--pull=never"]
        words += ["--network", f"{engine.run}-out", "--ip", provider, image]
        await engine._call(*words, "python3", "-u", "-c", PROVIDER)
        for file in ("key.pem", "cert.pem"):
            await engine._call("cp", str(tmp_path / file), f"{engine.run}-provider:/{file}")
        rules = json.loads(driver._FILTER.with_name("claude-code.json").read_text())
        model = {"key": key, "placeholder": login, "host": provider, "rules": rules, "requests": 20}
        given = {"planted": [login], "agent_own": [], "model": model}
        await engine.create("gate", ["-I", "/gate.py", engine.addresses[0], "t" * 40, "90"])
        await engine.copy_in("gate", "/", programs()["gate"])
        folder, _, file = trusted.rpartition("/")
        await engine.copy_in("gate", folder, {file: (tmp_path / "cert.pem").read_bytes()})
        line = json.dumps(given).encode() + b"\n"
        async with (
            contextlib.aclosing(engine.lines("provider")) as arrived,  # type: ignore[arg-type]
            contextlib.aclosing(engine.lines("gate", line)) as gate,
        ):
            async with asyncio.timeout(60):
                # Podman with CNI may warn first, while another run makes a network
                while await anext(arrived) != "[]":
                    pass
                while (first := await anext(gate))[:1] != "{":
                    pass
            assert json.loads(first) == {"n": 1, "level": "ready", "way_out": True}
            yield Between(engine, provider, arrived, gate, key, login)
    finally:
        await engine.remove()


async def test_the_gate_between_an_agent_and_a_provider(name: Name, tmp_path: Path) -> None:
    """The first two promises with real containers: a fake provider on the gate's second network."""
    async with _between(name, tmp_path) as run:
        engine, key, login = run.engine, run.key, run.login
        line = await run.agent(ASK, run.provider, *engine.outside)
        seen = [json.loads(await anext(run.arrived)) for _ in range(5)]
        # a connection for each, what was refused, and the two lines of each that left
        records = [json.loads(await anext(run.gate)) for _ in range(9 + 4 + 4 + 5 * 2)]
        inspected = [await engine._call("inspect", f"{engine.run}-{r}") for r in ("gate", "agent")]
    found = json.loads(line)
    replies, levels = found["replies"], [r for r in records if r["level"] != "connected"]
    # what is not listed stays at the gate, and is recorded by its name
    refused = {
        **{"remote": "mcp_servers", "source": "messages.content.document.source.url"},
        **{"tool": "tools.web_fetch_20250910", "field": "not_listed"},
    }
    for case, part in refused.items():
        assert replies[case][0] == 403 and part in replies[case][2], replies[case]
        assert any(part in str(r.get("what")) for r in levels if r["level"] == "refused_at_gate")
    assert [how for _, how, _ in seen] == ["good", "header", "body", "cut", "redirect"]
    # the real key went to the provider and nowhere else
    assert all(dict(headers)["x-api-key"] == key for _, _, headers in seen)
    assert login not in json.dumps(seen)
    assert replies["good"][0] == 200 and "message_stop" in replies["good"][2]
    stopped = [replies[case] for case in ("header", "body", "cut", "redirect")]
    assert "message_stop" not in json.dumps(stopped)
    assert [r["complete"] for r in levels if r["level"] == "model_answered"] == [True, *[False] * 4]
    assert [r["left"] for r in levels if r["level"] == "model_asked"] == [19, 18, 17, 16, 15]
    for text in (line, json.dumps(records), *inspected):
        assert not any(key[at : at + 8] in text for at in range(13, len(key) - 8))
        assert key[:15] not in text  # the first piece of the one that was cut
    # neither the provider, nor the gate's other side, nor the gateway there
    assert found["away"] == [errno.ENETUNREACH] * 3


#: At the agent's place: requests that cost the gate much more than they cost the agent.
HOSTILE = """import json, socket, sys, threading
gate, login = sys.argv[1:]
MOST = 8 << 20
def send(body, port=8080):
    head = f"POST /v1/messages HTTP/1.1\\r\\nx-api-key: {login}\\r\\nanthropic-version: 2023-06-01\\r\\n"
    head += f"Content-Type: application/json\\r\\nContent-Length: {len(body)}\\r\\n\\r\\n"
    try:
        with socket.create_connection((gate, port), 90) as client:
            client.sendall(head.encode() + body)
            return client.recv(12).decode()[9:]
    except OSError as exc:
        return repr(exc)
def heads():
    try:
        with socket.create_connection((gate, 80), 30) as client:
            client.sendall(b"GET / HTTP/1.1\\r\\n" + (b"X: " + b"a" * 65000 + b"\\r\\n") * 95)
            client.recv(9)
    except OSError:
        pass
def at_once(number, work):
    threads = [threading.Thread(target=work) for _ in range(number)]
    [thread.start() for thread in threads], [thread.join() for thread in threads]
def full(start, one, end):
    return start + one * ((MOST - len(start) - len(end)) // len(one)) + end
said = {"good": [], "refused": []}
user = b'{"model":"m","max_tokens":1,"messages":[{"role":"user","content":'
schema = b'"tools":[{"name":"a","input_schema":['
# one letter outside the basic plane makes each letter of the text four bytes
wide = full(user + b'"good %F0%9F%98%80', "\\u00e9".encode(), b'"}]}')
at_once(8, lambda: said["good"].append(send(wide)))
at_once(8, lambda: said["refused"].append(send(full(b'{"new":1,' + schema, b'{"":0},', b"0]}]}"))))
said["deep"] = send(b'{"new":1,' + schema + b"[" * 8000 + b"]" * 8000 + b"]}]}")
fields = b",".join(b'"%x":1' % number for number in range(MOST // 11))
down = b'{"type":"tool_result","tool_use_id":"1","content":[' * 300
said["fields"] = send(user + b"[" + down + b'{"type":"text",' + fields + b"}" + b"]}" * 300 + b"]}]}")
at_once(400, heads)
said["after"] = send(user + b'"good"}]}')
print(json.dumps(said))"""


async def test_no_request_ends_the_gate(name: Name, tmp_path: Path) -> None:
    """With the gate's own 3 GiB. A gate that ends takes the record with it."""
    async with _between(name, tmp_path) as run, asyncio.timeout(100):
        said = json.loads(await run.agent(HOSTILE))
        assert said == {**{"good": ["200"] * 8, "refused": ["403"] * 8, "deep": "403"}, **{"fields": "403", "after": "200"}}  # fmt: skip
        records: list[dict[str, Any]] = []
        while [r["level"] for r in records].count("model_answered") < 9:
            records.append(json.loads(await anext(run.gate)))
    assert [r["n"] for r in records] == [*range(2, 2 + len(records))]
    assert [r["level"] for r in records].count("model_asked") == 9
    refused = [r["what"] for r in records if r["level"] == "refused_at_gate"]
    assert refused[:9] == [["new"]] * 9
    assert len(refused) == 10 and len(refused[9]) <= 10 and "tool_result.content" in refused[9][0]


async def test_a_node_program_runs_under_the_filter(name: Name) -> None:
    """The agent is a Node program: a server, a thread, a child, a file and the clock."""
    images = [i for i in NODES if not subprocess.run([name, "image", "inspect", i], capture_output=True).returncode]  # fmt: skip
    if not images:
        pytest.skip(f"{name} has none of {', '.join(NODES)}, and the tests pull nothing")
    program = """const { Worker } = require("worker_threads");
const { execFileSync } = require("child_process");
const fs = require("fs"), http = require("http");
fs.writeFileSync("/work/a", "a"); fs.watch("/work"); fs.mkdtempSync("/tmp/x");
const server = http.createServer((_, reply) => reply.end("served")).listen(0, "localhost", async () => {
  const url = `http://localhost:${server.address().port}`;
  const get = (done) => http.get(url, (reply) => reply.on("data", (text) => done(String(text))));
  const served = await (process.argv[1] === "fetch" ? (await fetch(url)).text() : new Promise(get));
  const child = execFileSync("node", ["-p", "6 * 7"]).toString().trim();
  new Worker("require('worker_threads').parentPort.postMessage('thread')", { eval: true })
    .on("message", (said) => { console.log([served, child, said, process.getuid()].join()); process.exit(0); });
});"""
    engine = Altered(name, _in("agent", "node", instead="python3"))
    await engine.connect()
    try:
        await engine.prepare(images[0])
        # fetch needs WebAssembly, which reserves more than a limit on addresses lets it. Podman's
        # containers inherit the one of whoever runs the tests
        limited = resource.getrlimit(resource.RLIMIT_AS)[0] != resource.RLIM_INFINITY
        how = "get" if limited and name == "podman" else "fetch"
        await engine.create("agent", ["-e", program, how])
        async with asyncio.timeout(60):
            assert [text async for text in engine.lines("agent")] == ["served,42,thread,1000"]
    finally:
        await engine.remove()


async def test_the_gate_ends_by_itself(name: Name) -> None:
    engine = Altered(name)
    await engine.connect()
    try:
        await engine.prepare(_image(name))
        await engine.create("gate", ["-I", "/gate.py", engine.addresses[0], "token", "1"])
        await engine.copy_in("gate", "/", programs()["gate"])
        async with asyncio.timeout(20):
            lines = [json.loads(line) async for line in engine.lines("gate", b"{}\n")]
        assert lines == [{"n": 1, "level": "ready", "way_out": True}]
    finally:
        await engine.remove()


#: The engine, but its lists leave out every run but those in *shown* and the one that asks.
WRAPPER = """#!{python}
import json, os, subprocess, sys
words = sys.argv[1:]
if words[1:2] != ["ls"]:
    os.execv({program!r}, [{name!r}, *words])
done = subprocess.run([{program!r}, *words], stdout=subprocess.PIPE, text=True)
keep = [f".{{os.getppid()}}.", *{shown!r}]
rows = done.stdout.splitlines() if {name!r} == "docker" else map(json.dumps, json.loads(done.stdout))
rows = [row for row in rows if any(part in row for part in keep)]
print("\\n".join(rows) if {name!r} == "docker" else f"[{{','.join(rows)}}]")
sys.exit(done.returncode)
"""


def _start(
    name: Name, folder: Path, title: str, shown: Sequence[str] = ()
) -> tuple[subprocess.Popen[str], Path]:
    """``ziran sandbox FILE --check`` as a user starts it, with an output file of its own."""
    file, output = folder / f"{title}.yaml", folder / f"{title}.txt"
    wrapper = folder / f"{title}-bin" / name
    wrapper.parent.mkdir()
    program = shutil.which(name)
    wrapper.write_text(
        WRAPPER.format(python=sys.executable, program=program, name=name, shown=[*shown])
    )
    wrapper.chmod(0o755)
    file.write_text(f"version: 1\nengine: {name}\ngate_image: {_image(name)}\n")
    words = [sys.executable, "-m", "ziran.interfaces.cli.main", "sandbox", str(file), "--check"]
    with output.open("w") as stream:
        process = subprocess.Popen(
            words,
            cwd=HERE,
            env={**os.environ, "PATH": f"{wrapper.parent}{os.pathsep}{os.environ['PATH']}"},
            stdout=stream,
            stderr=subprocess.STDOUT,
            text=True,
            start_new_session=True,
        )
    return process, output


def _wait_for(name: Name, end: str, process: subprocess.Popen[str], seconds: float = 60) -> str:
    """The run of *process*, once it has an object with this *end* of its name."""
    limit = time.monotonic() + seconds
    while time.monotonic() < limit:
        for _, run, theirs, found in asyncio.run(Engine(name, [name])._names()):
            if found.endswith(end) and theirs.split(".")[2] == str(process.pid):
                return run
    raise AssertionError(f"no {end} of {process.pid} on {name}")


def test_two_commands_at_once_lose_nothing(name: Name, tmp_path: Path) -> None:
    for turn in range(3):
        runs = [_start(name, tmp_path, f"{turn}-{which}") for which in "ab"]
        for process, output in runs:
            code, text = process.wait(90), output.read_text()
            assert code == 0 and text.count("  ok ") == 9 and "FAILED" not in text, text


@pytest.mark.parametrize("presses", [1, 4])
@pytest.mark.parametrize("end", ["-net", "-gate", "-agent"])
def test_ctrl_c_leaves_nothing(name: Name, tmp_path: Path, end: str, presses: int) -> None:
    process, output = _start(name, tmp_path, "run")
    run = _wait_for(name, end, process)
    os.killpg(process.pid, signal.SIGINT)  # as a terminal sends it, to the whole group
    for _ in range(presses - 1):
        time.sleep(0.2)
        os.killpg(process.pid, signal.SIGINT)
    code, said = process.wait(60), output.read_text()
    # the last one can come after the removal, while Python ends
    assert code == 1 or (presses > 1 and code == -signal.SIGINT), said
    assert "This machine can" not in said and "Traceback" not in said
    assert said.count("Stopping, and removing") == 1 and "Aborted!" in said
    assert _left(name, run) == []


def test_the_next_start_removes_a_killed_run_and_no_live_one(
    name: Name, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    killed, _ = _start(name, tmp_path, "killed")
    dead = _wait_for(name, "-agent", killed)
    killed.kill()
    killed.wait(10)
    assert _left(name, dead), "a killed run cleans up nothing itself"

    live, live_output = _start(name, tmp_path, "live")
    alive = _wait_for(name, "-gate", live)
    os.kill(live.pid, signal.SIGSTOP)  # it is alive, and stays where it is during the next run
    try:
        before = _left(name, alive)
        # to an engine behind a forwarded socket, this machine is another one
        with monkeypatch.context() as other:
            other.setattr(driver, "boot", lambda: "another-start-of-the-same-kernel")
            engine, failed = asyncio.run(_check(name, shown=[dead, alive]))
        assert isinstance(failed, str) and "another machine" in failed
        assert _left(name, engine.run) == [] and _left(name, dead) and _left(name, alive) == before

        process, output = _start(name, tmp_path, "next", [dead, alive])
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
    space, boot, _, start = owner().split(".")
    label = f"--label=ziran.sandbox.owner={space}.{boot}.{ended.pid}.{start}"
    mine = f"zsc-test-{os.getpid()}"
    unlabelled = f"ziran-{'f' * 16}-zsc{os.getpid()}"
    try:
        for words in ([label, mine], [unlabelled]):
            subprocess.run([name, "volume", "create", *words], check=True, capture_output=True)
        process, output = _start(name, tmp_path, "run", [mine, unlabelled])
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
