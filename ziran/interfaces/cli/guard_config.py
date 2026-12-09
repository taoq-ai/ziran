"""Read operator guard configuration for CLI chain consumers."""

import click

from ziran.domain.entities.guard import Guard
from ziran.infrastructure.config.detectors import DetectorConfigError, load_operator_guards


def operator_guards() -> list[Guard]:
    try:
        return load_operator_guards()
    except DetectorConfigError:
        click.echo("Warning: guards not read from .ziran/detectors.yaml", err=True)
        return []
