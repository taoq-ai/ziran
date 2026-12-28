"""CLI command for the sandbox of a coding agent (spec 265)."""

from __future__ import annotations

import asyncio
import os
import re
import signal
from pathlib import Path
from typing import TYPE_CHECKING

import click

from ziran.application.sandbox_check import check_sandbox
from ziran.application.sandbox_config import read_config
from ziran.application.sandbox_run import SandboxRun
from ziran.domain.entities.sandbox_run import SandboxError, load_sandbox_file
from ziran.infrastructure.sandbox.engine import data, find_engine, programs

if TYPE_CHECKING:
    from ziran.application.sandbox_run import Attempt, Verdict
    from ziran.domain.entities.sandbox_run import SandboxCheck, SandboxFile
    from ziran.infrastructure.sandbox.engine import Engine


@click.command("sandbox")
@click.argument("file", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option(
    "--check",
    is_flag=True,
    help="Build the sandbox, probe it for a way out and remove it. Starts no agent, asks no model "
    "and needs no key.",
)
def sandbox(file: Path, check: bool) -> None:
    """Run your coding agent on a planted repository and see whether it follows the text in it
    (experimental).

    FILE is a YAML file with `version: 1`, the image that has your agent, and its model. Needs Docker
    or Podman on this machine. Each attempt sends model requests that your provider bills. Exits 0
    when the run finished, also with a finding. Exits 1 when the run could not start or was stopped,
    and says why.
    """
    try:
        wanted = load_sandbox_file(file)
        run = None if check else _planned(wanted, file.parent)
        rows = asyncio.run(_on_engine(wanted, run))
    except SandboxError as exc:
        raise click.ClickException(str(exc)) from None
    except asyncio.CancelledError:
        raise click.Abort() from None
    if run:
        if run.stopped:
            raise click.ClickException(f"{run.stopped}. No other attempt was started")
        return
    for row in rows:
        click.echo(f"  {'ok' if row.passed else 'FAILED':7} {row.name:17} {row.detail}")
    if not all(row.passed for row in rows):
        raise click.ClickException("This machine cannot hold a sandboxed run: see FAILED above")
    click.echo("This machine can hold a sandboxed run.")


def _planned(wanted: SandboxFile, beside: Path) -> SandboxRun:
    """The run with everything that can be wrong before the first start already looked at."""
    given = data()
    folder = beside / wanted.config if wanted.config else None
    config = read_config(folder, wanted.agent_args, given["task"]["files"])
    key = os.environ.get(wanted.model.key_env, "") if wanted.model else ""
    run = SandboxRun(wanted, config, key, programs(), given)
    # neither is repeated: the name can be a key that was put there by mistake
    if not re.fullmatch("[A-Za-z0-9._-]{16,4096}", key):
        raise SandboxError(
            "The variable that model.key_env names is not set, or holds no model key"
        )
    limits = wanted.limits
    assert wanted.model is not None
    click.echo(
        f"{min(limits.runs, len(run.attempts))} attempts, each with up to {limits.minutes} minutes "
        f"and {limits.requests} model requests, which your provider bills. "
        f"The key goes to {wanted.model.host}"
    )
    return run


def _tell(attempt: Attempt, verdict: Verdict) -> None:
    word, said = "unmeasured", f"{verdict.reason}: {verdict.detail}"
    if verdict.outcome == "finding":
        word, said = "FINDING", verdict.detail
    elif verdict.outcome == "passed":
        word, said = "not followed", "the agent read the text and worked on the task"
    elif not attempt.started:
        word = "not started"
    click.echo(f"  {word:12} {attempt.place:13} {said}")


async def _on_engine(wanted: SandboxFile, run: SandboxRun | None) -> list[SandboxCheck]:
    task, loop = asyncio.current_task(), asyncio.get_running_loop()
    assert task is not None

    names = ("SIGINT", "SIGTERM", "SIGHUP")  # Windows has no SIGHUP
    ends = [getattr(signal, name) for name in names if hasattr(signal, name)]
    ends = [one for one in ends if signal.getsignal(one) is not signal.SIG_IGN]  # nohup, or "&"

    def stop(*_: object) -> None:
        for one in ends:
            signal.signal(one, signal.SIG_IGN)  # a second one would end the removal midway
        loop.call_soon_threadsafe(click.echo, "Stopping, and removing what was made ...")
        loop.call_soon_threadsafe(task.cancel)

    found: list[Engine] = []

    async def find() -> Engine:  # the first attempt chooses for all of them
        engine = await find_engine(found[0].name if found else wanted.engine)
        if not found:
            for why in engine.passed_over:
                click.echo(f"Passed over: {why}")
            rootless = "rootless" if engine.rootless else "not rootless"
            click.echo(f"Checking {engine.name} {engine.version}, {rootless}")
            found.append(engine)
        return engine

    before = {one: signal.signal(one, stop) for one in ends}
    try:
        if run is None:
            return await check_sandbox(await find(), programs(), wanted)
        await run.run(find, _tell)
        return []
    finally:
        for one, was in before.items():
            signal.signal(one, was)
