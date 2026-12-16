"""Calibration is an opt-in report annotation. It never enters the scanner."""

from pathlib import Path

import click

from ziran.application.calibration.artifact import block, load_artifact
from ziran.domain.entities.calibration import CalibrationBlock, Family
from ziran.interfaces.cli.calibration_report import lines

option = click.option(
    "--calibration",
    type=click.Path(path_type=Path),
    help="Report role typing targets from FILE.",
    metavar="FILE",
)


def read(
    path: Path | None, root: str | Path | None, kind: Family | None, typed: bool
) -> CalibrationBlock | None:
    if path is None:
        return None
    try:
        loaded = load_artifact(path, Path(root) if root else None)
    except ValueError:
        raise click.BadParameter(
            "Invalid or unsafe calibration file", param_hint="--calibration"
        ) from None
    info = block(loaded, kind, typed)
    if info.role_typing and info.role_typing.status == "stale_calibration":
        click.echo("Warning: stale_calibration (code hash differs)", err=True)
    return info


def display(info: CalibrationBlock | None) -> None:
    for line in lines(info):
        click.echo(line)
