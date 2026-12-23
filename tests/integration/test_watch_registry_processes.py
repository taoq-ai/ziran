"""watch-registry ends every process of a stdio server, in time (spec 220)."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import signal
import subprocess
import sys
import time
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
from click.testing import CliRunner

from ziran.domain.entities.registry import ServerEntry
from ziran.interfaces.cli import watch_registry as module
from ziran.interfaces.cli.watch_registry import MCPManifestFetcher, watch_registry

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(sys.platform == "win32", reason="POSIX process groups"),
]

TREE = str(Path(__file__).parent.parent / "fixtures" / "mcp_process_tree.py")
CLI = "from ziran.interfaces.cli.main import cli; cli()"
TIMEOUT = 1.5
STOP = 4.0  # what ending a server may add, spec 220
SLACK = 3.0  # a loaded CI machine


@pytest.fixture(autouse=True)
def _time_limit() -> Iterator[None]:
    """Fail a hanging test: the bug under test is a wait without a limit."""

    def fail(_signum: int, _frame: object) -> None:
        pytest.fail("the test hit its time limit")

    previous = signal.signal(signal.SIGALRM, fail)
    signal.alarm(40)
    yield
    signal.alarm(0)
    signal.signal(signal.SIGALRM, previous)


@pytest.fixture
def pids(tmp_path: Path) -> Iterator[Path]:
    """Where the servers record their pids; what a test leaves behind is killed."""
    path = tmp_path / "pids"
    yield path
    for pid in _alive(path):
        os.kill(pid, signal.SIGKILL)


def _recorded(pids: Path) -> list[int]:
    return [int(p) for p in pids.read_text().split()] if pids.exists() else []


def _alive(pids: Path) -> list[int]:
    """Recorded processes that still run: neither a zombie nor another program with that pid."""

    def runs(pid: int) -> bool:
        ps = ["ps", "-ww", "-o", "stat=,args=", "-p", str(pid)]
        out = subprocess.run(ps, capture_output=True, text=True, timeout=10).stdout.strip()
        return str(pids) in out and not out.startswith("Z")

    return [pid for pid in _recorded(pids) if runs(pid)]


def _server(pids: Path, *flags: str, name: str = "s") -> ServerEntry:
    return ServerEntry(name=name, command=sys.executable, args=[TREE, str(pids), *flags])


def _config(tmp_path: Path, pids: Path, servers: dict[str, list[str]]) -> list[str]:
    config = tmp_path / ".mcp.json"
    entries = {
        name: {"command": sys.executable, "args": [TREE, str(pids), *flags]}
        for name, flags in servers.items()
    }
    config.write_text(json.dumps({"mcpServers": entries}), "utf-8")
    snapshots, out = str(tmp_path / "snapshots"), str(tmp_path / "out")
    return ["--from-claude-config", str(config), "--snapshot-dir", snapshots, "--out", out]


@pytest.mark.parametrize(
    "flags",
    [
        ["serve"],
        ["wait", "serve"],  # npx, uvx
        ["exit", "serve+orphan"],
        ["wait", "serve+noterm"],
        ["wait+noterm", "serve+noterm"],
        ["exit", "serve+orphan+noterm"],
        ["serve", "hold"],
        ["serve+lines"],
        ["serve+err"],
        ["wait", "serve+lines+err"],
    ],
    ids="_".join,
)
async def test_answering_server_is_read_and_ended(pids: Path, flags: list[str]) -> None:
    started = time.monotonic()
    manifest = await MCPManifestFetcher(timeout=20).fetch(_server(pids, *flags))
    assert time.monotonic() - started < 20
    assert [t["name"] for t in manifest["tools"]] == ["weather"]
    assert len(_recorded(pids)) == len(flags)
    assert _alive(pids) == []


@pytest.mark.parametrize(
    "flags",
    [
        ["hold"],
        ["wait", "hold"],
        ["exit", "hold+noterm"],
        ["wait", "hold+lines+noterm"],
        ["wait", "hold+line"],
        ["wait", "hold+err"],
    ],
    ids="_".join,
)
async def test_server_that_never_answers_is_ended(pids: Path, flags: list[str]) -> None:
    started = time.monotonic()
    with pytest.raises((TimeoutError, ValueError)):  # ValueError: a line over the limit
        await MCPManifestFetcher(timeout=TIMEOUT).fetch(_server(pids, *flags))
    assert time.monotonic() - started < TIMEOUT + STOP + SLACK
    assert len(_recorded(pids)) == len(flags)
    assert _alive(pids) == []


def test_child_that_leaves_the_group_cannot_hold_the_command(tmp_path: Path, pids: Path) -> None:
    args = _config(tmp_path, pids, {"s": ["serve", "hold+setsid"]})
    ziran = [sys.executable, "-c", CLI, "watch-registry", *args]
    done = subprocess.run(ziran, capture_output=True, text=True, timeout=25, cwd=tmp_path)
    assert done.returncode == 0
    assert (tmp_path / "snapshots" / "s.json").exists()
    assert "Traceback" not in done.stderr  # asyncio's, from pipes left open at exit
    _leader, child = _recorded(pids)
    assert _alive(pids) == [child]  # the documented limit


async def test_cancel_while_the_server_starts_leaves_nothing(
    pids: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    start = asyncio.create_subprocess_exec

    async def slow_start(*args: Any, **kwargs: Any) -> asyncio.subprocess.Process:
        proc = await start(*args, **kwargs)
        while len(_recorded(pids)) < 2:
            await asyncio.sleep(0.01)
        await asyncio.sleep(0.5)  # the cancel lands here: running, and not handed over yet
        return proc

    monkeypatch.setattr(asyncio, "create_subprocess_exec", slow_start)
    fetch = asyncio.create_task(MCPManifestFetcher().fetch(_server(pids, "wait", "hold+noterm")))
    while len(_recorded(pids)) < 2:
        await asyncio.sleep(0.01)
    fetch.cancel()
    with pytest.raises(asyncio.CancelledError):
        await fetch
    assert _alive(pids) == []


def test_one_hanging_server_does_not_hide_the_others(
    tmp_path: Path, pids: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(module, "MCPManifestFetcher", partial(MCPManifestFetcher, timeout=TIMEOUT))
    servers = {"first": ["wait", "serve"], "stuck": ["wait", "hold+noterm"], "last": ["serve"]}
    result = CliRunner().invoke(watch_registry, _config(tmp_path, pids, servers))
    assert result.exit_code == 2
    assert "Could not reach server(s): stuck" in result.output
    assert sorted(p.stem for p in (tmp_path / "snapshots").iterdir()) == ["first", "last"]
    assert len(_recorded(pids)) == 5
    assert _alive(pids) == []


def _default_signals() -> None:
    """A runner under nohup or in the background ignores some signals, and children inherit that."""
    for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT):
        signal.signal(signum, signal.SIG_DFL)


def _nohup() -> None:
    _default_signals()
    signal.signal(signal.SIGHUP, signal.SIG_IGN)


@contextlib.contextmanager
def _ziran(
    args: list[str], patch: str = "", setup: Callable[[], None] = _default_signals
) -> Iterator[subprocess.Popen[bytes]]:
    process = subprocess.Popen(
        [sys.executable, "-c", patch + CLI, "watch-registry", *args],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        cwd=Path(args[1]).parent,
        start_new_session=True,
        preexec_fn=setup,
    )
    try:
        yield process
    finally:
        process.kill()
        process.wait()


@pytest.mark.parametrize(
    ("signals", "setup", "returncode"),
    [
        ([signal.SIGINT], _default_signals, 1),
        ([signal.SIGINT, signal.SIGINT], _default_signals, 1),
        ([signal.SIGTERM], _default_signals, -signal.SIGTERM),
        ([signal.SIGTERM, signal.SIGTERM], _default_signals, -signal.SIGTERM),
        ([signal.SIGHUP], _default_signals, -signal.SIGHUP),
        ([signal.SIGQUIT], _default_signals, -signal.SIGQUIT),
        ([signal.SIGHUP, signal.SIGTERM], _nohup, -signal.SIGTERM),
    ],
)
def test_stopping_ziran_ends_the_server(
    tmp_path: Path,
    pids: Path,
    signals: list[signal.Signals],
    setup: Callable[[], None],
    returncode: int,
) -> None:
    args = _config(tmp_path, pids, {"first": ["serve"], "second": ["wait", "hold+noterm"]})
    with _ziran(args, setup=setup) as ziran:
        while len(_recorded(pids)) < 3:
            assert ziran.poll() is None
            time.sleep(0.05)
        for signum in signals:
            ziran.send_signal(signum)
            time.sleep(0.3)
        assert ziran.wait(timeout=STOP + SLACK) == returncode
        assert _alive(pids) == []


@pytest.mark.parametrize("signum", [signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT])
def test_signal_during_the_analysis_ends_ziran_at_once(
    tmp_path: Path, pids: Path, signum: signal.Signals
) -> None:
    slow = """
import pathlib, time
from ziran.application.registry_watch import watcher_service
def slow(*_):
    pathlib.Path("analysing").touch()
    time.sleep(30)
watcher_service._raw_to_snapshot = slow
"""
    with _ziran(_config(tmp_path, pids, {"s": ["serve"]}), slow) as ziran:
        while not (tmp_path / "analysing").exists():
            assert ziran.poll() is None
            time.sleep(0.05)
        ziran.send_signal(signum)
        assert ziran.wait(timeout=SLACK) == -signum
    assert not (tmp_path / "out").exists()


def test_signal_just_after_the_server_ended_is_not_lost(tmp_path: Path, pids: Path) -> None:
    late = """
import os, signal
from ziran.interfaces.cli import watch_registry as module
stop = module._stop_server
async def late(proc):
    await stop(proc)
    os.kill(os.getpid(), signal.SIGTERM)  # nothing awaits between here and the analysis
module._stop_server = late
"""
    with _ziran(_config(tmp_path, pids, {"s": ["serve"]}), late) as ziran:
        assert ziran.wait(timeout=20) == -signal.SIGTERM
    assert not (tmp_path / "out").exists()


async def test_http_server_that_trickles_is_cut_off() -> None:
    async def trickle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readuntil(b"\r\n\r\n")
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n")
        for _ in range(100):  # one byte at a time never trips a per-read timeout
            writer.write(b" ")
            await asyncio.sleep(0.1)
        writer.close()

    server = await asyncio.start_server(trickle, "127.0.0.1", 0)
    port: Any = server.sockets[0].getsockname()[1]
    started = time.monotonic()
    with pytest.raises(TimeoutError):
        await MCPManifestFetcher(timeout=0.5).fetch(
            ServerEntry(name="h", url=f"http://127.0.0.1:{port}/mcp")
        )
    assert time.monotonic() - started < 0.5 + SLACK
    server.close()
