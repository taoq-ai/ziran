"""Calibration is an opt-in report annotation. It never enters the scanner."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

import click

from ziran.application.calibration.artifact import Annotation, block, load_artifact
from ziran.interfaces.cli.calibration_report import lines

if TYPE_CHECKING:
    from ziran.application.static_analysis.analyzer import AnalysisReport
    from ziran.domain.entities.calibration import CalibrationBlock, Family
    from ziran.domain.entities.ci import GateResult
    from ziran.domain.entities.phase import CampaignResult

option = click.option(
    "--calibration",
    type=click.Path(path_type=Path),
    help="Report role typing targets from FILE.",
    metavar="FILE",
)


def read(
    path: Path | None, root: str | Path | None, kind: Family | None, typed: bool
) -> Annotation:
    if path is None:
        return Annotation(None, None)
    try:
        loaded = load_artifact(path, Path(root) if root else None)
    except ValueError as exc:
        raise click.BadParameter(type(exc).__name__, param_hint="--calibration") from None
    info = block(loaded, kind, typed)
    if info.role_typing and info.role_typing.status == "stale_calibration":
        click.echo("Warning: stale_calibration (code hash differs)", err=True)
    return Annotation(info, loaded[0].flags)


def display(info: CalibrationBlock | None) -> None:
    for line in lines(info):
        click.echo(line)


def chain_count(report: AnalysisReport) -> int:
    if not report.calibration or not report.calibration.flags:
        return 0
    return sum(bool(f.vulnerability_type) for f in report.findings + report.possible_findings)


def audit_scope(report: AnalysisReport, before: int) -> None:
    report.calibration = filtered(report.calibration, before > chain_count(report))


def filtered(info: CalibrationBlock | None, removed: bool) -> CalibrationBlock | None:
    if info and info.flags and removed:
        return info.model_copy(update={"scope": "before_filters"})
    return info


def suppressions(result: CampaignResult, gate: GateResult) -> None:
    if result.calibration and result.calibration.flags:
        result.calibration = filtered(result.calibration, bool(gate.suppressed_chains()))
        display(result.calibration)


def annotate_scan(result: CampaignResult, annotation: Annotation) -> CalibrationBlock | None:
    """Annotate only the final serialized analysis, after observations and steering."""
    if not annotation.part:
        return annotation.info
    return annotation.apply(
        result.dangerous_tool_chains + result.possible_tool_chains,
        result.metadata.get("chain_analysis", {}).get("complete", True),
        result.tool_inventories,
        aliases=result._chain_aliases,
    )
