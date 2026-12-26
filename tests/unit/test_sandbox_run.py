"""``ziran sandbox FILE``: one attempt from start to row, and the result file (spec 265, slice S1b)."""

from __future__ import annotations

import io
import json
import sys
import tarfile

import pytest

from ziran.domain.entities.sandbox_run import SandboxError
from ziran.infrastructure.sandbox import engine as driver
from ziran.infrastructure.sandbox.engine import Engine

pytestmark = pytest.mark.unit


# ── what the driver does for an attempt ───────────────────────────────

#: Stands for the engine's own program, with its first word as the case.
PROGRAM = """import sys
if sys.argv[1] == "start":
    print(sys.stdin.readline().strip(), flush=True)
    print("x" * 300, flush=True)
    print("after", flush=True)
    print(f"end {len(sys.stdin.read())}", flush=True)
if sys.argv[1] == "cp":
    sys.stdout.write("x" * 2000), sys.exit(sys.argv[2].endswith("broken"))
"""


def _program() -> Engine:
    return Engine("docker", [sys.executable, "-c", PROGRAM])


async def test_the_gate_reads_the_end_of_its_input_and_a_line_too_long_is_dropped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(driver, "_LINE", 100)
    engine, seen = _program(), []
    engine.finish()  # before a start there is nothing to close
    async for line in engine.lines("gate", b"given\n"):
        seen.append(line)
        if line == "after":
            engine.finish()
    assert seen[0] == "given" and seen[-2:] == ["after", "end 0"]
    assert not any(len(line) > 100 for line in seen)


async def test_a_folder_is_read_up_to_its_limit() -> None:
    engine = _program()
    assert await engine.copy_out("holder", "/work", 2000) == b"x" * 2000
    for folder, most in (("/work", 1999), ("/broken", 2000)):
        with pytest.raises(SandboxError, match="could not be read, or is over"):
            await engine.copy_out("holder", folder, most)


async def test_how_the_agent_ended_is_read_once_it_has(monkeypatch: pytest.MonkeyPatch) -> None:
    said = iter(["running", "exited"])
    engine = Engine("docker", ["docker"])

    async def call(*words: str, data: bytes | None = None) -> str:
        assert words[-1] == f"{engine.run}-agent"
        return json.dumps({"Status": next(said, "created"), "ExitCode": 7})

    monkeypatch.setattr(engine, "_call", call)
    assert await engine.exit_code("agent") == 7

    async def soon(seconds: float) -> None:
        pass

    monkeypatch.setattr(driver.asyncio, "sleep", soon)
    with pytest.raises(SandboxError, match="never started: created"):
        await engine.exit_code("agent")


async def test_what_is_copied_in_belongs_to_the_agent_with_its_folders(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A folder that the engine makes is root's, and an editor that replaces a file could not."""
    engine, streams = Engine("docker", ["docker"]), []

    async def call(*words: str, data: bytes | None = None) -> str:
        streams.append(data)
        return ""

    monkeypatch.setattr(engine, "_call", call)
    await engine.copy_in("holder", "/work", {"a/b/c.sh": b"text", "a/d": b"", "e": b"e"})
    with tarfile.open(fileobj=io.BytesIO(streams[0])) as archive:
        entries = archive.getmembers()
        read = archive.extractfile("a/b/c.sh")
        assert read is not None and read.read() == b"text"
    assert [(e.name, e.isdir()) for e in entries] == [
        *(("a", True), ("a/b", True)),
        *(("a/b/c.sh", False), ("a/d", False), ("e", False)),
    ]
    assert {(e.uid, e.gid, e.mode) for e in entries} == {(1000, 1000, 0o755)}
