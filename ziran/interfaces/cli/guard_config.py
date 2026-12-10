"""Read operator guard configuration for CLI chain consumers."""

from pathlib import Path

import click

from ziran.domain.entities.guard import Guard
from ziran.infrastructure.config.detectors import (
    DEFAULT_CONFIG_PATH,
    DetectorConfigError,
    load_operator_guards,
)


def operator_config_allowed(excluded_root: Path | None) -> bool:
    if excluded_root is None:
        return True
    root = excluded_root.resolve()
    path = DEFAULT_CONFIG_PATH
    return not (path.absolute().is_relative_to(root) or path.resolve().is_relative_to(root))


def operator_guards() -> list[Guard]:
    try:
        return load_operator_guards()
    except DetectorConfigError as exc:
        click.echo(f"Warning: guards not read from .ziran/detectors.yaml ({exc})", err=True)
        return []
