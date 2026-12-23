"""Read operator guard configuration for CLI chain consumers."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

import click

from ziran.application.knowledge_graph.scope_hosts import outside_hosts
from ziran.domain.entities.capability import BlastRadiusConfig
from ziran.domain.entities.exploitation import ExploitScope
from ziran.domain.entities.guard import Guard
from ziran.domain.entities.stage import StateCheck
from ziran.infrastructure.config.detectors import (
    DEFAULT_CONFIG_PATH,
    DetectorConfigError,
    load_operator_file,
)


def operator_config_allowed(excluded_root: Path | None) -> bool:
    if excluded_root is None:
        return True
    root = excluded_root.resolve()
    path = DEFAULT_CONFIG_PATH
    return not (path.absolute().is_relative_to(root) or path.resolve().is_relative_to(root))


@dataclass(frozen=True)
class OperatorConfig:
    """One snapshot of ``.ziran/detectors.yaml`` for every consumer of one command (spec 182)."""

    trifecta_roles: Mapping[str, frozenset[str]] = field(default_factory=dict)
    blast_radius: BlastRadiusConfig = field(default_factory=BlastRadiusConfig)
    guards: tuple[Guard, ...] = ()
    state_checks: tuple[StateCheck, ...] = ()  # spec 186: unscoped; see scoped_state_checks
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
        thresholds, guards = load_operator_file()
    except DetectorConfigError as exc:
        click.echo(f"Warning: .ziran/detectors.yaml not read ({exc})", err=True)
        return OperatorConfig(valid=False, error=str(exc))
    return OperatorConfig(
        trifecta_roles={t: frozenset(legs) for t, legs in thresholds.trifecta_roles.items()},
        blast_radius=thresholds.blast_radius,
        guards=tuple(guards),
        state_checks=tuple(thresholds.state_checks),
    )


def scoped_state_checks(checks: list[StateCheck], scope: ExploitScope | None) -> list[StateCheck]:
    """*checks* when every URL is inside the exploitation scope (spec 171): one of its URL
    targets' origins or one of its sinks. Raises before any adapter loads otherwise."""
    for check in checks:
        url = check.request.url.replace("{marker}", "m")
        if scope is None:
            raise click.UsageError(
                f"state check {check.id} needs --exploit-scope with the host of its URL as a "
                "target or a sink"
            )
        if scope.allows_url(url):
            continue
        # a url argument with no host at all is unreadable, so an empty answer means a sink
        outside = outside_hosts({"url": url}, scope)
        if outside:
            raise click.UsageError(
                f"state check {check.id} names a host outside the exploitation scope: "
                f"{', '.join(outside)}; "
                "a state check needs --exploit-scope with that host as a target or a sink, and "
                "a plain URL that every client reads alike"
            )
    return checks
