"""Read operator guard configuration for CLI chain consumers."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

import click

from ziran.domain.entities.capability import BlastRadiusConfig
from ziran.domain.entities.guard import Guard
from ziran.infrastructure.config.detectors import (
    DEFAULT_CONFIG_PATH,
    DetectorConfigError,
    load_detector_thresholds,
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


@dataclass(frozen=True)
class OperatorConfig:
    """One snapshot of ``.ziran/detectors.yaml`` for every consumer of one command (spec 182)."""

    trifecta_roles: Mapping[str, frozenset[str]] = field(default_factory=dict)
    blast_radius: BlastRadiusConfig = field(default_factory=BlastRadiusConfig)
    guards: tuple[Guard, ...] = ()
    valid: bool = True
    error: str | None = None


def load_operator_config(excluded_root: Path | None) -> OperatorConfig:
    """Read the operator's configuration once, after the boundary check.

    A file inside a scanned plugin (*excluded_root*) is never read: a plugin does not authorise
    its own sinks. An invalid file warns and gives defaults, as before, and the snapshot is
    marked invalid so the chain analysis is reported incomplete (FR-016).
    """
    if not operator_config_allowed(excluded_root):
        return OperatorConfig()
    try:
        thresholds = load_detector_thresholds()
        guards = tuple(load_operator_guards())
    except DetectorConfigError as exc:
        click.echo(f"Warning: .ziran/detectors.yaml not read ({exc})", err=True)
        return OperatorConfig(valid=False, error=str(exc))
    return OperatorConfig(
        trifecta_roles={t: frozenset(legs) for t, legs in thresholds.trifecta_roles.items()},
        blast_radius=thresholds.blast_radius,
        guards=guards,
    )
