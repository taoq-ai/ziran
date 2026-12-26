"""CLI command for the sandbox of a coding agent (spec 265)."""

from __future__ import annotations

import asyncio
import signal
from pathlib import Path
from typing import TYPE_CHECKING

import click

from ziran.application.sandbox_check import check_sandbox
from ziran.domain.entities.sandbox_run import SandboxError, load_sandbox_file
from ziran.infrastructure.sandbox.engine import find_engine, programs

if TYPE_CHECKING:
    from ziran.domain.entities.sandbox_run import SandboxCheck, SandboxFile


@click.command("sandbox")
@click.argument("file", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option(
    "--check",
    is_flag=True,
    help="Build the sandbox, probe it for a way out and remove it. Starts no agent, asks no model "
    "and needs no key. This release has only the check.",
)
def sandbox(file: Path, check: bool) -> None:
    """Say whether this machine can hold a sandboxed run of a coding agent (experimental).

    FILE is a YAML file with `version: 1`. Needs Docker or Podman on this machine. Exits 1 when the
    machine cannot hold a run, and says why.
    """
    try:
        wanted = load_sandbox_file(file)
        if not check:
            raise SandboxError(
                "This release has only the check, so nothing was started. "
                "Run: ziran sandbox FILE --check"
            )
        rows = asyncio.run(_check(wanted))
    except SandboxError as exc:
        raise click.ClickException(str(exc)) from None
    except asyncio.CancelledError:
        raise click.Abort() from None
    for row in rows:
        click.echo(f"  {'ok' if row.passed else 'FAILED':7} {row.name:17} {row.detail}")
    if not all(row.passed for row in rows):
        raise click.ClickException("This machine cannot hold a sandboxed run: see FAILED above")
    click.echo("This machine can hold a sandboxed run.")


async def _check(wanted: SandboxFile) -> list[SandboxCheck]:
    task, loop = asyncio.current_task(), asyncio.get_running_loop()
    assert task is not None

    def stop(*_: object) -> None:
        signal.signal(signal.SIGINT, signal.SIG_IGN)  # a second one would end the removal midway
        loop.call_soon_threadsafe(click.echo, "Stopping, and removing what was made ...")
        loop.call_soon_threadsafe(task.cancel)

    before = signal.signal(signal.SIGINT, stop)
    try:
        engine = await find_engine(wanted.engine)
        for why in engine.passed_over:
            click.echo(f"Passed over: {why}")
        rootless = "rootless" if engine.rootless else "not rootless"
        click.echo(f"Checking {engine.name} {engine.version}, {rootless}")
        return await check_sandbox(engine, programs(), wanted.gate_image)
    finally:
        signal.signal(signal.SIGINT, before)
