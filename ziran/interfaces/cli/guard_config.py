"""Read operator guard configuration for CLI chain consumers."""

from pathlib import Path

import click

from ziran.domain.entities.guard import Guard
from ziran.infrastructure.config.detectors import (
    DEFAULT_CONFIG_PATH,
    DetectorConfigError,
    load_operator_guards,
)


def operator_guards(*, excluded_root: Path | None = None) -> list[Guard]:
    if excluded_root is not None:
        root = excluded_root.resolve()
        path = DEFAULT_CONFIG_PATH
        if path.absolute().is_relative_to(root) or path.resolve().is_relative_to(root):
            return []
    try:
        return load_operator_guards()
    except DetectorConfigError as exc:
        click.echo(f"Warning: guards not read from .ziran/detectors.yaml ({exc})", err=True)
        return []
