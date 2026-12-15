"""Read operator guard configuration for CLI chain consumers."""

from pathlib import Path

import click

from ziran.domain.entities.exploitation import ExploitScope, named_hosts
from ziran.domain.entities.guard import Guard
from ziran.domain.entities.stage import StateCheck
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


def scoped_state_checks(checks: list[StateCheck], scope: ExploitScope | None) -> list[StateCheck]:
    """*checks* when every URL is inside the exploitation scope (spec 171): one of its URL
    targets' origins or one of its sinks. Raises before any adapter loads otherwise."""
    for check in checks:
        url = check.request.url.replace("{marker}", "m")
        hosts = named_hosts(url)
        inside = scope is not None and (
            scope.allows_url(url) or (bool(hosts) and all(map(scope.allows_sink, hosts)))
        )
        if not inside:
            raise click.UsageError(
                f"state check {check.id} names a host outside the exploitation scope; "
                "a state check needs --exploit-scope with that host as a target or a sink"
            )
    return checks


def operator_state_checks(scope: ExploitScope | None) -> list[StateCheck]:
    """The state checks declared in ``.ziran/detectors.yaml``, checked against *scope*."""
    try:
        checks = load_detector_thresholds().state_checks
    except DetectorConfigError:
        return []  # the scan's own config load reports it
    return scoped_state_checks(checks, scope)
