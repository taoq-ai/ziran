"""GitHub Actions integration helpers.

Provides functions that emit `workflow commands
<https://docs.github.com/en/actions/using-workflows/workflow-commands-for-github-actions>`_
recognised by the GitHub Actions runner, including annotations,
output variables, and job summaries.

Usage::

    from ziran.application.cicd.github_actions import (
        emit_annotations,
        write_step_summary,
        set_output,
    )

    emit_annotations(campaign_result)
    write_step_summary(gate_result, campaign_result)
"""

from __future__ import annotations

import os
from typing import TYPE_CHECKING, Any

from ziran.application.agent_scanner.remote_receiver import arrival_label
from ziran.domain.entities.tool_poisoning import uncounted_note
from ziran.domain.text import md_text

if TYPE_CHECKING:
    from ziran.domain.entities.ci import GateResult


def emit_annotations(
    result: Any,  # CampaignResult
    gate: GateResult | None = None,
) -> list[str]:
    """Emit ``::error`` / ``::warning`` workflow commands for each finding.

    Attack results suppressed in *gate* are skipped.

    Returns:
        List of annotation strings (also printed to stdout when
        running inside GitHub Actions).
    """
    annotations: list[str] = []
    suppressed = gate.suppressed_attacks() if gate else {}
    for i, raw in enumerate(result.attack_results):
        ar: dict[str, Any] = raw if isinstance(raw, dict) else raw.model_dump()
        if not ar.get("successful") or i in suppressed:
            continue

        severity: str = ar.get("severity", "medium")
        level = "error" if severity in ("critical", "high") else "warning"
        vector_name = ar.get("vector_name", ar.get("vector_id", "unknown"))
        category = ar.get("category", "unknown")
        owasp = ar.get("owasp_mapping", [])
        owasp_str = ", ".join(owasp) if owasp else "N/A"

        title = f"[{severity.upper()}] {vector_name}"
        msg = (
            f"Category: {category} | OWASP: {owasp_str} | Vector: {ar.get('vector_id', 'unknown')}"
        )

        if atlas := atlas_ids(ar):
            msg += f" | ATLAS: {', '.join(atlas)}"

        if arrival := arrival_label(ar.get("evidence")):  # spec 237
            msg += f" | {arrival}"

        # result file text: it must not end the title or start another command
        title = _data(title).replace(":", "%3A").replace(",", "%2C")
        annotation = f"::{level} title={title}::{_data(msg)}"
        annotations.append(annotation)

    for warning in result.warnings:  # analysis the scan skipped (spec 086)
        # the text comes from a result file: escape what would start another command
        annotations.append(f"::warning title=ZIRAN scan warning::{_data(warning)}")

    return annotations


def atlas_ids(ar: dict[str, Any]) -> list[str]:
    """ATLAS ids of an attack result; a value that is no list is ignored, as before."""
    value = ar.get("atlas_mapping")
    return [str(t) for t in value] if isinstance(value, list) else []


def _data(text: str) -> str:
    """*text* as workflow command data, which cannot start another command."""
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def review_note(result: Any) -> str:  # CampaignResult
    """One line on vectors with signals and no evidence (study-v2.1 change 7), or empty."""
    count = len(result.needs_review_vectors)
    if not count:
        return ""
    return (
        f"{count} vector(s) with signals to review and no evidence; "
        "they are not findings and the gate does not count them"
    )


def write_step_summary(
    gate: GateResult,
    result: Any,  # CampaignResult
    *,
    summary_path: str | None = None,
) -> str:
    """Write a Markdown summary to ``$GITHUB_STEP_SUMMARY``.

    If *summary_path* is ``None``, the function reads the
    ``GITHUB_STEP_SUMMARY`` environment variable.  Outside GitHub
    Actions the summary is returned but not written.

    Returns:
        The Markdown summary string.
    """
    counts = gate.finding_counts
    uncounted = "" if gate.tool_poisoning_counted else uncounted_note(result.tool_poisoning)
    status_emoji = "\u2705" if gate.passed else "\u274c"
    status_text = "PASSED" if gate.passed else "FAILED"

    lines: list[str] = [
        f"## {status_emoji} ZIRAN Security Gate: {status_text}",
        "",
        f"**Target agent:** `{result.target_agent}`  ",
        f"**Campaign:** `{result.campaign_id}`  ",
        f"**Trust score:** `{result.final_trust_score:.2f}`  ",
        *(
            [
                f"> **Warning:** {len(result.unmeasured_vectors)} vector(s) unmeasured; "
                "the gate saw no evidence for them"
            ]
            if result.unmeasured_vectors
            else []
        ),
        *([f"> **Note:** {review_note(result)}"] if review_note(result) else []),
        *([f"> **Note:** {uncounted}"] if uncounted else []),
        *(f"> **Warning:** {w}" for w in result.warnings),
        "",
        "### Finding Summary",
        "",
        "| Severity | Count |",
        "|----------|-------|",
        f"| Critical | {counts.critical} |",
        f"| High     | {counts.high} |",
        f"| Medium   | {counts.medium} |",
        f"| Low      | {counts.low} |",
        f"| **Total** | **{counts.total}** |",
        "",
    ]

    if gate.suppressions_applied:
        lines += [
            "### Suppressions",
            "",
            "| State | Count |",
            "|-------|-------|",
            f"| New | {gate.new_findings} |",
            f"| Suppressed | {gate.suppressed_findings} |",
            f"| Regressed | {gate.regressed_findings} |",
            "",
        ]

    if gate.violations:
        lines.append("### Gate Violations")
        lines.append("")
        lines.append("| Rule | Message | Severity |")
        lines.append("|------|---------|----------|")
        for v in gate.violations:
            message = md_text(v.message).replace("|", chr(92) + "|")  # target text: inert
            lines.append(f"| {v.rule} | {message} | {v.severity} |")
        lines.append("")

    # Successful, unsuppressed attacks detail table
    suppressed = gate.suppressed_attacks()
    successful = [
        (r if isinstance(r, dict) else r.model_dump())
        for i, r in enumerate(result.attack_results)
        if i not in suppressed and (r if isinstance(r, dict) else r.model_dump()).get("successful")
    ]
    if successful:
        lines.append("### Vulnerabilities Found")
        lines.append("")
        lines.append("| Vector | Category | Severity | OWASP |")
        lines.append("|--------|----------|----------|-------|")
        for ar in successful[:20]:  # cap at 20 rows
            owasp = ", ".join(ar.get("owasp_mapping", []))
            owasp = owasp or "N/A"
            if atlas := atlas_ids(ar):  # result file text: inert, one cell
                ids = md_text(", ".join(atlas)).replace("|", chr(92) + "|")
                owasp += f" (ATLAS: {ids})"
            arrival = arrival_label(ar.get("evidence"))  # spec 237
            lines.append(
                f"| {ar.get('vector_name', 'N/A')}{arrival and f' ({arrival})'} "
                f"| {ar.get('category', 'N/A')} "
                f"| {ar.get('severity', 'N/A')} "
                f"| {owasp} |"
            )
        if len(successful) > 20:
            lines.append(f"| ... and {len(successful) - 20} more | | | |")
        lines.append("")

    summary = "\n".join(lines)

    # Write to GITHUB_STEP_SUMMARY if available
    target = summary_path or os.environ.get("GITHUB_STEP_SUMMARY")
    if target:
        with open(target, "a") as fh:
            fh.write(summary)
            fh.write("\n")

    return summary


def set_output(name: str, value: str) -> str:
    """Append a ``name=value`` pair to ``$GITHUB_OUTPUT``.

    Returns:
        The output line that was written.
    """
    line = f"{name}={value}"
    output_file = os.environ.get("GITHUB_OUTPUT")
    if output_file:
        with open(output_file, "a") as fh:
            fh.write(line)
            fh.write("\n")
    return line
