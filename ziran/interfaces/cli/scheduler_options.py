"""``ziran scan --chain-scheduler``: its options, what a resume refuses and the plan preview (spec
185)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, get_args

import click

from ziran.application.agent_scanner import chain_scheduler as scheduler
from ziran.application.agent_scanner.checkpoint import CheckpointManager
from ziran.application.agent_scanner.progress import ProgressEvent, ProgressEventType

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping
    from pathlib import Path


def options(command: Callable[..., Any]) -> Callable[..., Any]:
    for option in (
        click.option(
            "--chain-queries",
            type=click.IntRange(min=1),
            default=None,
            help="With --chain-scheduler mean or thompson: the most queries ZIRAN sends to the "
            "target for the attempts at one chain.",
        ),
        click.option(
            "--stop-below",
            type=float,
            default=None,
            help="With --chain-scheduler mean or thompson: stop attacking a chain once the 95% "
            "upper bound on its success rate per attempt is below this rate, between 0 and 1. "
            "These attempts run one at a time, each after a reset and without the scan cache. "
            "0.05 needs 59 measured attempts without a success.",
        ),
        click.option(
            "--scheduler-seed",
            type=int,
            default=None,
            help="Fix the draws of --chain-scheduler thompson. Without it a seed is drawn, and "
            "the result records it.",
        ),
        click.option(
            "--chain-scheduler",
            type=click.Choice(get_args(scheduler.Policy)),
            default="legacy",
            show_default=True,
            help="How to choose the next chain to attack. mean and thompson count each attempt, "
            "go from templates to an attacker model, stop at a reason and report what the "
            "attempts at a chain can bound.",
        ),
    ):
        command = option(command)
    return command


def read(
    policy: str, seed: int | None, stop_below: float | None, chain_queries: int | None
) -> dict[str, Any]:
    """The scanner's settings, refused here when they do not fit together."""
    for name, value in (("--stop-below", stop_below), ("--chain-queries", chain_queries)):
        if policy == "legacy" and value is not None:
            raise click.UsageError(
                f"{name} needs --chain-scheduler mean or thompson: legacy stops no chain"
            )
    if stop_below is not None and not 0 < stop_below < 1:  # also refuses NaN
        raise click.BadParameter(
            f"give a rate above 0 and below 1, such as 0.05, not {stop_below}",
            param_hint="'--stop-below'",
        )
    return {
        "chain_scheduler": policy,
        "scheduler_seed": seed,
        "stop_below": stop_below,
        "chain_queries": chain_queries,
    }


def check_resume(settings: Mapping[str, Any], folder: Path, *, but: str | None = None) -> None:
    """Refuse a checkpoint in *folder* that is unreadable or was made with other settings. The value
    named *but* is not known yet."""
    manager = CheckpointManager(folder)
    if not manager.exists():
        return
    try:
        held = manager.load()
        manager.results(held)
        scheduler.check_resume(settings, held.scheduler, but=but)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from None


def show(event: ProgressEvent) -> None:
    """Print the plan preview when the scan has it."""
    if event.event is ProgressEventType.CHAINS_PLANNED:
        click.echo("\n".join(event.extra["lines"]))
