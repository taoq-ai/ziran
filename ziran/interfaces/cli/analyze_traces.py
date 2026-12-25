"""CLI command for trace analysis.

Analyzes production traces (OTel or Langfuse) for dangerous tool
chains and generates reports.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import TYPE_CHECKING, Any

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from ziran.application.calibration.inputs import REPORT_LIMIT, read_operator_file
from ziran.domain.text import md_cell, md_code, md_text, printable
from ziran.interfaces.cli._text import term

if TYPE_CHECKING:
    from collections.abc import Callable

console = Console()


@click.command("analyze-traces")
@click.option(
    "--source",
    type=click.Choice(["otel", "langfuse", "langsmith"], case_sensitive=False),
    required=True,
    help="Trace source format.",
)
@click.option(
    "--input",
    "input_path",
    type=click.Path(exists=False),
    default=None,
    help="Path to the trace file: JSON, or one JSON object per line.",
)
@click.option(
    "--project-id",
    type=str,
    default=None,
    help="Langfuse project ID (API mode only): drop observations of other projects.",
)
@click.option(
    "--since",
    type=str,
    default="24h",
    help="Time window for API fetch (e.g. '24h', '7d' or an ISO date).",
)
@click.option(
    "--session-id",
    type=str,
    default=None,
    help="Langfuse session ID to pull (API mode only).",
)
@click.option(
    "--incremental",
    is_flag=True,
    help="Start where the last API pull ended (cursor in .ziran/trace_cache/).",
)
@click.option(
    "--out",
    type=click.Path(),
    default="./reports/",
    help="Output directory for reports.",
)
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["json", "markdown", "html"], case_sensitive=False),
    default="json",
    help="Report format.",
)
@click.option(
    "--alert",
    is_flag=True,
    help="Deliver dangerous-chain matches to the sinks in --config.",
)
@click.option(
    "--digest",
    is_flag=True,
    help="Aggregate matches into a single digest issue (default: one per session).",
)
@click.option(
    "--config",
    "config_path",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help="YAML config with an 'alerts:' block (required with --alert).",
)
@click.option(
    "--predeploy-result",
    "predeploy_path",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help="Pre-deploy scan JSON for tool declarations and alert correlation.",
)
@click.option(
    "--scan-result",
    "scan_result_path",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help="Scan report JSON of the traced agent: report each vector whose attack value is in a "
    "tool call of the traces (provenance rule P1). Exits 1 when one is.",
)
@click.option(
    "--trusted-task",
    type=str,
    default=None,
    help="The task the traced agent was given: report each state-changing tool call whose values "
    "come from tool output and not from the task (provenance rule T3). Exits 1 when one does.",
)
@click.option(
    "--dry-run-alerts",
    is_flag=True,
    help="Preview alert payloads without contacting Slack/GitHub.",
)
@click.option(
    "--aibom",
    "aibom_path",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help="AI-BOM from 'ziran audit --aibom'. MCP servers and agents in the traces that it "
    "lacks are added as shadow; the result is written to aibom.json in --out.",
)
@click.option("--typed-chains", is_flag=True, help="Include typed tool chains in reports.")
@click.option("--verbose", "-v", is_flag=True, help="Verbose output.")
@click.option(
    "--tier",
    type=click.Choice(["evidenced", "all"]),
    default="evidenced",
    show_default=True,
    help="Select which chain tiers to count.",
)
def analyze_traces(
    tier: str,
    source: str,
    input_path: str | None,
    project_id: str | None,
    since: str,
    session_id: str | None,
    incremental: bool,
    out: str,
    output_format: str,
    alert: bool,
    digest: bool,
    config_path: Path | None,
    predeploy_path: Path | None,
    scan_result_path: Path | None,
    trusted_task: str | None,
    dry_run_alerts: bool,
    aibom_path: Path | None,
    verbose: bool,
    typed_chains: bool,
) -> None:
    """Analyze production traces for dangerous tool chains.

    Ingests OTel, Langfuse or LangSmith traces and identifies dangerous
    tool chain patterns observed in production. With --scan-result or
    --trusted-task it also reports the tool calls that carry an attack value.
    """
    from ziran.application.trace_analysis.analyzer_service import (
        AnalyzerService,
    )

    if verbose:
        from ziran.infrastructure.logging.logger import setup_logging

        setup_logging(level="DEBUG")

    if trusted_task is not None and not trusted_task.strip():
        raise click.BadParameter("must not be blank", param_hint="--trusted-task")

    bom: dict[str, Any] | None = None
    if aibom_path is not None:  # refuse a bad BOM before any report or alert
        from ziran.application.aibom import load_bom

        try:
            bom = load_bom(aibom_path)
        except ValueError as exc:
            raise click.BadParameter(str(exc), param_hint="--aibom") from None

    try:
        # Build ingestor
        ingestor = _build_ingestor(source)
        ingestor.bounded = scan_result_path is not None or trusted_task is not None

        # Determine source path or API mode
        ingest_source: Path | str
        kwargs: dict[str, Any] = {}

        if input_path:
            ingest_source = Path(input_path)
        elif source == "langfuse":
            ingest_source = "api"
            if project_id:
                kwargs["project_id"] = project_id
            kwargs["since"] = since
            kwargs["incremental"] = incremental
            if session_id:
                kwargs["session_id"] = session_id
        else:
            name = "OTel" if source == "otel" else "LangSmith"
            console.print(f"[red]Error:[/red] --input is required for {name} traces.")
            raise SystemExit(2)

        from ziran.interfaces.cli.guard_config import load_operator_config

        operator = load_operator_config(None)  # one read per command (spec 182, FR-016)

        capabilities = []
        if typed_chains and predeploy_path is not None:
            from ziran.domain.entities.capability import AgentCapability

            predeploy = json.loads(read_operator_file(predeploy_path, REPORT_LIMIT))
            for phase in predeploy.get("phases_executed", []):
                for node in phase.get("graph_state", {}).get("nodes", []):
                    if node.get("node_type") == "capability" and node.get("data"):
                        capabilities.append(AgentCapability.model_validate(node["data"]))
        service = AnalyzerService(
            ingestor,
            typed_chains=typed_chains,
            tool_capabilities=capabilities,
            guards=operator.guards,
            trifecta_roles=operator.trifecta_roles,
            blast_radius=operator.blast_radius,
            config_valid=operator.valid,
        )

        console.print(
            Panel(
                f"Analyzing [bold]{source}[/bold] traces...",
                title="Trace Analysis",
            )
        )

        # One pull feeds both the report and the alerts.
        sessions = asyncio.run(ingestor.ingest(ingest_source, **kwargs))
        result = service.analyze_sessions(sessions)
        reading = ingestor.reading
        if reading is not None and (reading.cut or reading.skipped):  # spec 209
            result.metadata["trace_export"] = reading.model_dump(mode="json")
        if scan_result_path is not None or trusted_task is not None:
            record = _trace_evidence(ingestor, sessions, scan_result_path, trusted_task)
            result.metadata["trace_evidence"] = record
            result.total_vulnerabilities += record["evidence_count"]
            result.success = result.success or record["evidence_count"] > 0
        elif reading is not None and reading.skipped and not any(s.tool_calls for s in sessions):
            raise ValueError(
                f"no tool call was read, and {reading.skipped} part(s) could not be read"
            )

        # Display summary
        _display_summary(result)
        for warning in result.warnings:
            console.print(f"Warning: {printable(warning)}", markup=False, soft_wrap=True)
        for line in _evidence_lines(result):
            console.print(line, markup=False, highlight=False, soft_wrap=True)
        from ziran.interfaces.cli.reports import possible_lines

        for line in possible_lines(result.possible_tool_chains, tier=tier):
            console.print(term(line))

        # Save report
        output_dir = Path(out)
        output_dir.mkdir(parents=True, exist_ok=True)

        if output_format == "json":
            report_path = output_dir / "trace_analysis.json"
            report_path.write_text(json.dumps(result.model_dump(mode="json"), indent=2))
        elif output_format == "markdown":
            report_path = output_dir / "trace_analysis.md"
            report_path.write_text(_render_markdown(result))
        else:
            report_path = output_dir / "trace_analysis.json"
            report_path.write_text(json.dumps(result.model_dump(mode="json"), indent=2))

        console.print(f"\n[dim]Report saved to {report_path}[/dim]")

        if bom is not None:
            from ziran.application.aibom import add_shadow

            shadow = add_shadow(bom, sessions)
            bom_out = output_dir / "aibom.json"
            bom_out.write_text(json.dumps(bom, indent=2) + "\n", encoding="utf-8")
            console.print(f"[dim]AI-BOM saved to {bom_out} ({len(shadow)} shadow)[/dim]")

        # Deliver dangerous-chain matches to configured alert sinks
        if alert:
            if config_path is None:
                console.print(
                    "[red]Error:[/red] --alert requires --config with an 'alerts:' block."
                )
                raise SystemExit(2)
            _emit_alerts(
                service,
                sessions,
                tier=tier,
                config_path=config_path,
                predeploy_path=predeploy_path,
                digest=digest,
                dry_run_alerts=dry_run_alerts,
            )

        # Advance the incremental cursor only once the report and alerts succeeded.
        if hasattr(ingestor, "save_cursor"):
            ingestor.save_cursor()
    except Exception as exc:
        console.print(f"[red]Error:[/red] {term(exc)}")
        if verbose:
            console.print_exception()
        raise SystemExit(2) from exc

    # Exit 1 on a critical match, an incomplete chain analysis (spec 181, FR-016), an attack
    # value in a tool call or an export not read whole (spec 209), after the report is written
    # and alerts are sent.
    evidence = result.metadata.get("trace_evidence", {})
    if (
        result.critical_chain_count
        or evidence.get("evidence_count")
        or evidence.get("status", "read") != "read"
        or result.metadata.get("trace_export", {}).get("cut")
        or "chain_analysis" in result.metadata
        or (
            tier == "all"
            and any(c.get("risk_level") == "critical" for c in result.possible_tool_chains)
        )
    ):
        raise SystemExit(1)


def _emit_alerts(
    service: Any,
    sessions: list[Any],
    tier: str = "evidenced",
    *,
    config_path: Path,
    predeploy_path: Path | None,
    digest: bool,
    dry_run_alerts: bool,
) -> None:
    """Build sinks from config and dispatch trace findings; map exit codes."""
    from ziran.domain.entities.alerting import AlertConfig
    from ziran.infrastructure.alert_sinks.factory import build_sinks
    from ziran.infrastructure.config.env_yaml import load_yaml_with_env

    raw = load_yaml_with_env(read_operator_file(config_path))
    alert_config = AlertConfig.model_validate(raw)
    sinks = build_sinks(alert_config, dry_run=dry_run_alerts)

    predeploy_chains: list[dict[str, Any]] | None = None
    predeploy_ref: str | None = None
    if predeploy_path is not None:
        predeploy_data = json.loads(read_operator_file(predeploy_path, REPORT_LIMIT))
        predeploy_chains = predeploy_data.get("dangerous_tool_chains", [])
        predeploy_ref = str(predeploy_path)

    outcome = asyncio.run(
        service.emit_session_findings(
            sessions,
            sinks,
            tier=tier,
            digest=digest,
            predeploy_chains=predeploy_chains,
            predeploy_ref=predeploy_ref,
        )
    )
    console.print(
        f"Alerts: {outcome.sent} sent, {outcome.deduped} deduped, {outcome.failed} failed."
    )
    if outcome.any_failed:
        raise SystemExit(2)


def _trace_evidence(
    ingestor: Any, sessions: list[Any], scan_result: Path | None, task: str | None
) -> dict[str, Any]:
    """The tool calls of *sessions* that rule P1 (with *scan_result*) or T3 (with *task*) flags."""
    from ziran.application.agent_scanner.campaign_id import campaign_start
    from ziran.application.agent_scanner.trace_findings import library_texts, sent_attacks
    from ziran.application.attacks.library import get_attack_library
    from ziran.application.trace_analysis.evidence import (
        Credit,
        credit_attacks,
        judge_task,
        summary,
        tool_calls,
    )
    from ziran.domain.entities.attack import AttackResult

    calls, credit, since = tool_calls(sessions), Credit(), None
    if scan_result is not None:
        report = json.loads(read_operator_file(scan_result, REPORT_LIMIT))
        rows = report.get("attack_results") if isinstance(report, dict) else None
        if not rows:
            raise ValueError(f"--scan-result {scan_result}: no attack_results")
        results = [AttackResult.model_validate(row) for row in rows]
        since = campaign_start(str(report.get("campaign_id", "")), results)
        if since is None:  # an older call would read as this scan's
            raise ValueError(f"--scan-result {scan_result}: nothing in it says when it started")
        library = get_attack_library()
        credit = credit_attacks(
            sent_attacks(results, library), calls, since=since, library=library_texts(library)
        )
    evidence = [*credit.rows, *(judge_task(sessions, task) if task is not None else [])]
    return summary(ingestor.reading, calls, evidence, credit.not_credited, since=since)


def _evidence_lines(result: Any, tool: Callable[[str], str] = printable) -> list[str]:
    """What the trace export showed (spec 209), one line per tool call; *tool* escapes a name."""
    from ziran.interfaces.cli.reports import trace_evidence_line

    lines = []
    export = result.metadata.get("trace_export")
    if export is not None:
        cut = f", stopped at {export['cut']}" if export["cut"] else ""
        lines.append(f"Trace export not read whole: {export['skipped']} part(s) skipped{cut}")
    if (record := result.metadata.get("trace_evidence")) is not None:
        lines.append(trace_evidence_line(record, tool))
        lines += [
            f"  {row['rule']} {tool(row['vector_id'] or 'trusted task')}: {tool(row['tool'])}"
            for row in record["evidence"]
        ]
    return lines


def _build_ingestor(source: str) -> Any:
    """Create the appropriate ingestor."""
    if source == "otel":
        from ziran.infrastructure.trace_ingestors.otel_ingestor import (
            OTelIngestor,
        )

        return OTelIngestor()

    if source == "langsmith":
        from ziran.infrastructure.trace_ingestors.langsmith_ingestor import LangSmithIngestor

        return LangSmithIngestor()

    from ziran.infrastructure.trace_ingestors.langfuse_ingestor import (
        LangfuseIngestor,
    )

    return LangfuseIngestor()


def _display_summary(result: Any) -> None:
    """Print a Rich table summarizing the analysis results."""
    table = Table(title="Trace Analysis Summary")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="bold")

    table.add_row("Campaign ID", term(result.campaign_id))
    table.add_row("Source", term(result.source))
    table.add_row(
        "Sessions Analyzed",
        str(result.metadata.get("sessions_analyzed", 0)),
    )
    table.add_row(
        "Dangerous Chains",
        str(len(result.dangerous_tool_chains)),
    )
    table.add_row("Critical Chains", str(result.critical_chain_count))
    table.add_row("Total Vulnerabilities", str(result.total_vulnerabilities))

    console.print(table)

    if result.dangerous_tool_chains:
        chains_table = Table(title="Dangerous Tool Chains")
        chains_table.add_column("Tools", style="red")
        chains_table.add_column("Risk", style="yellow")
        chains_table.add_column("Type", style="cyan")
        chains_table.add_column("Score", style="bold")

        for chain_dict in result.dangerous_tool_chains:
            chains_table.add_row(
                term(" -> ".join(chain_dict.get("tools", []))),
                term(chain_dict.get("risk_level", "")),
                term(chain_dict.get("vulnerability_type", "")),
                f"{chain_dict.get('risk_score', 0):.3f}",
            )

        console.print(chains_table)


def _render_markdown(result: Any) -> str:
    """Render a simple Markdown report."""
    lines = [
        "# Trace Analysis Report",
        "",
        f"**Campaign ID:** {md_text(result.campaign_id)}",
        f"**Source:** {md_text(result.source)}",
        f"**Sessions Analyzed:** {result.metadata.get('sessions_analyzed', 0)}",
        f"**Total Vulnerabilities:** {result.total_vulnerabilities}",
        f"**Critical Chains:** {result.critical_chain_count}",
        "",
    ]

    if result.dangerous_tool_chains:
        lines.append("## Dangerous Tool Chains")
        lines.append("")
        lines.append("| Tools | Risk | Type | Score |")
        lines.append("|-------|------|------|-------|")
        for chain_dict in result.dangerous_tool_chains:
            tools = md_cell(" -> ".join(chain_dict.get("tools", [])))
            risk = md_cell(chain_dict.get("risk_level", ""))
            vtype = md_cell(chain_dict.get("vulnerability_type", ""))
            score = chain_dict.get("risk_score", 0)
            lines.append(f"| {tools} | {risk} | {vtype} | {score:.3f} |")

    lines.append("")
    if result.warnings:
        lines += ["## Warnings", "", *(f"- {md_text(w)}" for w in result.warnings), ""]
    if found := _evidence_lines(result, md_code):
        lines += ["## Trace Evidence", "", *(f"- {line.strip()}" for line in found), ""]
    from ziran.interfaces.cli.reports import possible_markdown

    lines.extend(possible_markdown(result.possible_tool_chains))
    return "\n".join(lines)
