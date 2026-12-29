"""Report generation — JSON and Markdown formatters.

Transforms CampaignResult into human-readable reports and
machine-parseable JSON output.
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, TypeVar, get_args

from pydantic import ValidationError

from ziran.application.agent_scanner.attempt_view import by_hand_first, finding_facts
from ziran.application.agent_scanner.remote_receiver import arrival_label
from ziran.application.agent_scanner.replay_view import denied_line, replay_lines
from ziran.application.agent_scanner.stage_summary import rates, read_measure
from ziran.application.cicd.sarif import safe_stage_projection
from ziran.application.detectors.provenance import readable_args
from ziran.application.knowledge_graph.chain_evidence import safe_id
from ziran.application.purpose_profile import profile_lines, recorded_profile
from ziran.application.role_probe import held_line, reached
from ziran.application.trace_analysis.evidence import only_in_trace, uncredited
from ziran.application.utility.safe_controls import control_lines, over_refusal, summary_line
from ziran.domain.entities.attack import (
    AGENT_SPECIFIC_TECHNIQUES,
    ATLAS_TACTIC_DESCRIPTIONS,
    ATLAS_TECHNIQUE_DESCRIPTIONS,
    ATLAS_TECHNIQUE_TO_TACTIC,
    BUSINESS_IMPACT_DESCRIPTIONS,
    CORROBORATION_RANK,
    HARM_CATEGORY_DESCRIPTIONS,
    OWASP_LLM_DESCRIPTIONS,
    AtlasTactic,
    AtlasTechnique,
    AttackCategory,
    BusinessImpact,
    HarmCategory,
    OwaspLlmCategory,
    get_business_impacts,
    is_unmeasured,
)
from ziran.domain.entities.attack_profile import AttackerBudget
from ziran.domain.entities.capability import (
    BlastRadius,
    BlastReach,
    ChainStatus,
    DataTag,
)
from ziran.domain.entities.compliance import (
    ComplianceFramework,
    checked_ids,
    framework_ids,
    natural_key,
)
from ziran.domain.entities.exploitation import DISCLOSURE_LINKS, DISCLOSURE_NOTE, record_rows
from ziran.domain.entities.goal import GoalRow, goal_rows
from ziran.domain.entities.stage import STAGES
from ziran.domain.entities.tool_poisoning import NOTE as POISONING_NOTE
from ziran.domain.entities.tool_poisoning import tool_poisoning_lines
from ziran.domain.text import md_cell as _md_cell
from ziran.domain.text import md_code as _md_code
from ziran.domain.text import md_text as _md_text
from ziran.domain.text import printable
from ziran.interfaces.cli import attempt_report, calibration_report

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from ziran.domain.entities.detection import JudgeCalls
    from ziran.domain.entities.phase import CampaignResult

BLAST_RADIUS_INTRO = (
    "Each chain's radius is what its last tool, and the tools of every chain ending there, "
    "reach. Demonstrated: the campaign's tool calls touched it. "
    "Reachable: the graph reaches it, but no call touched it."
)
_BLAST_KINDS = (
    ("data_sources", "Data sources"),
    ("egress", "Egress tools"),
    ("exec", "Exec tools"),
    ("high_impact", "High-impact tools"),
    ("agents", "Downstream agents"),
)


def _blast_part(part: BlastReach, demonstrated: bool, esc: Callable[[str], str]) -> list[str]:
    """The lines of one part of a radius; every id and owner goes through *esc*."""

    def ids(kind: str) -> str:
        listed: list[str] = getattr(part, kind)
        more = part.counts.get(kind, 0) - len(listed)
        return ", ".join(map(esc, listed)) + (f" and {more} more" if more > 0 else "")

    def tag(t: DataTag) -> str:
        words: list[str] = [t.data_class]
        if t.records is not None:
            words.append(f"{t.records} records")
        if t.owner:
            words.append(f"owner {esc(t.owner)}")
        return ", ".join(words)

    lines = [f"External egress: yes: {ids('external')}" if part.external else "External egress: no"]
    for kind, label in _BLAST_KINDS:
        if getattr(part, kind):
            if demonstrated and kind == "data_sources":
                label += " (a tool that can reach it ran, not proof that data was read)"
            lines.append(f"{label}: {ids(kind)}")
    if part.tags:
        lines.append("Tags: " + "; ".join(f"{esc(n)} ({tag(t)})" for n, t in part.tags.items()))
    return lines


def blast_radius_blocks(
    chains: list[dict[str, Any]], radii: dict[str, Any], esc: Callable[[str], str]
) -> list[tuple[str, list[tuple[str, list[str]]]]]:
    """One block per distinct last tool with a radius (spec 091), in first-chain order.

    Each block is its escaped heading and its two parts' lines; the report size grows with the
    tool count, not the chain count.
    """
    lasts = Counter(
        str(c["tools"][-1]) for c in chains if c.get("tools") and str(c["tools"][-1]) in radii
    )
    blocks = []
    for last, n in lasts.items():
        radius = BlastRadius.model_validate(radii[last])
        heading = f"Chains ending at {esc(last)} ({n} chain{'' if n == 1 else 's'})"
        parts = [
            ("Demonstrated", _blast_part(radius.demonstrated, True, esc)),
            ("Reachable", _blast_part(radius.reachable, False, esc)),
        ]
        blocks.append((heading, parts))
    return blocks


def _interval_text(table: dict[str, Any], rate: dict[str, Any] | None) -> str:
    if rate is None:
        return "no measurable outcome"
    if rate.get("interval") is not None:
        low, high = rate["interval"]
        return f"approx. 95% {low:.0%} to {high:.0%}, fixed sample"
    return f"no interval: {str(table['interval_reason']).replace('_', ' ')}"


def stage_report_lines(ar: dict[str, Any], adapter: str) -> list[str]:
    """The stage table and rate lines of one result (spec 186), from the same allow-listed
    projection SARIF writes; none for a result without stages, so an old result reads as today.
    An interval is printed only for a fixed sample; otherwise its reason is."""
    projection = safe_stage_projection(ar)
    if not projection:
        return []
    stages, shown = projection["stages"], projection["stages"]["shown"]
    event = f", confirmed via {shown['event']}" if shown.get("event") else ""
    table = stages.get("table")
    if table is None:  # one trial: its own stages
        cells = "   ".join(f"{s} {shown[s]}" for s in STAGES)
        return [f"{cells}   submission {shown['submission']}{event}"]
    lines = [
        f"{s}  {row['yes']} yes / {row['no']} no / {row['unknown']} unknown"
        for s, row in table["rows"].items()
    ]
    success = projection["rates"]["success"]
    measured = f"success {table['confirmed']} of {table['measured']} measured"
    lines[-1] += f"   {measured} ({_interval_text(table, success)})"
    budgets = ar.get("attacker_budgets") or []
    profile = budgets[0]["profile"] if budgets else {"profile_id": "none"}
    who = f"attacker {profile['profile_id']} ({profile.get('access_level', 'black_box')})"
    if table["submitted"]:
        refused = table["refused_by_target"]
        counts = f"started {table['started']}, requests {table['requests']}, "
        counts += f"submitted {table['submitted']}"
        counts += f" ({refused} refused by target)" if refused else ""
    else:
        counts = (
            f"{table['requests']} requests sent, {table['refused_by_target']} refused by target,"
            " no measurable outcome"
        )
    lines.append(f"{counts}   {who}   target unknown   adapter {adapter}")
    oracles = [a["oracle"] == "confirmed" for a in stages["attempts"] if not a["replayed"]]
    every = "yes" if oracles and all(oracles) else "no"
    shown_trial = next((a["trial"] for a in stages["attempts"] if a["stages"] == shown), 0)
    lines.append(
        f"confirmed in any trial: {'yes' if any(oracles) else 'no'}   "
        f"in every trial: {every}   shown row: trial {shown_trial}{event}"
    )
    return lines


def stage_sections(
    attack_results: list[dict[str, Any]], chains: list[dict[str, Any]], target: str
) -> list[tuple[str, list[str]]]:
    """``(heading, lines)`` per result and chain with stages, in result order (spec 186)."""
    adapter = printable(target)
    found = [
        (
            f"{printable(str(ar.get('vector_id')))} ({(ar.get('evidence') or {}).get('phase')})",
            lines,
        )
        for ar in attack_results
        if (lines := stage_report_lines(ar, adapter))
    ]
    for chain in chains:
        measure = read_measure(chain.get("measure"))  # an unreadable one stays opaque
        if measure is None:
            continue
        table, first = measure.stages.model_dump(mode="json"), measure.first_confirmed
        rows = [
            f"{s}  {row['yes']} yes / {row['no']} no / {row['unknown']} unknown"
            for s, row in table["rows"].items()
        ]
        success = rates(measure.stages)["success"]
        rows[-1] += (
            f"   success {table['confirmed']} of {table['measured']} measured"
            f" ({_interval_text(table, success)})"
        )
        if first:
            rows[-1] += (
                f"   first confirmed at attempt {first['attempt']}, {first['queries']} queries"
            )
        found.append((" -> ".join(map(printable, map(str, chain.get("tools", [])))), rows))
    return found


def replay_label(evidence: Any) -> str:
    """The control replay's outcome (spec 189): its reason, else the calls only the attack
    made; ``""`` when the scan ran without ``--control-replay``."""
    record = evidence.get("control_replay") if isinstance(evidence, dict) else None
    if not isinstance(record, dict):
        return ""
    if record.get("reason"):
        return str(record["reason"])
    return "added " + (", ".join(map(str, record.get("added_calls") or [])) or "no call")


def answers_label(evidence: Any) -> str:
    """The turns on which the scan answered the target's question (spec 214), by field."""
    rows = evidence.get("supplied_answers") if isinstance(evidence, dict) else None
    return "; ".join(f"turn {r['turn']}: {', '.join(r['fields'])}" for r in rows or ())


def corroboration_label(artifact: dict[str, Any]) -> str:
    """A finding's corroboration level (spec 162); ``unmeasured`` when the result has none."""
    if reached(artifact.get("evidence")):
        return "marker in the answer"  # what a role finding rests on (spec 262)
    level = artifact.get("corroboration")
    return level if isinstance(level, str) and level in CORROBORATION_RANK else "unmeasured"


def trace_label(evidence: Any) -> str:
    """Whether the target's trace decided a finding or only shows it too (spec 250), else ``""``."""
    if not isinstance(evidence, dict) or not evidence.get("trace_evidence"):
        return ""
    alone = only_in_trace(evidence) and not arrival_label(evidence)
    how = "decided by" if alone else "also shown by"
    return f"{how} the target's trace"


COMPLIANCE_NAMES = {
    ComplianceFramework.NIST_AI_RMF.value: "NIST AI RMF",
    ComplianceFramework.EU_AI_ACT.value: "EU AI Act",
    ComplianceFramework.ISO_42001.value: "ISO/IEC 42001",
}
COMPLIANCE_INTRO = (
    "Each id is a control or obligation the results are evidence toward, never a conformity "
    "claim. The ids come from each result's OWASP ids through ziran's crosswalk "
    "(docs/reference/benchmarks/compliance-mapping.md)."
)


_MappingId = TypeVar("_MappingId", OwaspLlmCategory, AtlasTechnique)


def _untested(result: dict[str, Any]) -> bool:
    """No reply measured the vector, no detector or judge decided it, or its probe sent nothing."""
    evidence = result.get("evidence") or {}
    return is_unmeasured(result) or bool(
        evidence.get("no_judge_verdict") or evidence.get("not_run")
    )


def finding_counts(
    attack_results: list[dict[str, Any]],
    phases: list[dict[str, Any]],
    mapping: str,
    id_type: type[_MappingId],
) -> Counter[_MappingId]:
    """Count findings per tested ID. A zero count means the test passed."""
    counts: Counter[_MappingId] = Counter()
    mapped: set[str] = set()

    def add(row: dict[str, Any], found: bool) -> None:
        for value in row.get(mapping) or []:
            try:
                key = id_type(value)
            except ValueError:
                continue
            counts[key] += int(found)

    # An artifact takes precedence over its result only for the mapping it carries.
    for phase in phases:
        found = set(phase.get("vulnerabilities_found", []))
        for vid, artifact in phase.get("artifacts", {}).items():
            if mapping in artifact:
                mapped.add(vid)
                add(artifact, vid in found)

    for result in attack_results:
        if result.get("vector_id") in mapped:
            continue
        if _untested(result):
            continue
        add(result, bool(result.get("successful")))
    return counts


def compliance_tables(
    attack_results: list[dict[str, Any]],
) -> tuple[dict[str, list[tuple[str, int, int]]], list[str]]:
    """Per framework key, each id with its vectors tested and vectors found (spec 168), and the
    notes the reports print under the tables.

    A result with no stored ``compliance`` takes ids derived from its OWASP ids and is counted as
    older. A result whose stored value or OWASP ids ziran does not know shows no ids and is
    counted as unmapped, so one stray id never stops the report. Unmeasured results count nowhere.
    """
    tested: dict[str, dict[str, set[str]]] = {fw.value: {} for fw in ComplianceFramework}
    found: dict[str, dict[str, set[str]]] = {fw.value: {} for fw in ComplianceFramework}
    older = unmapped = 0
    for ar in attack_results:
        if _untested(ar):
            continue
        try:
            if "compliance" in ar:
                ids = checked_ids(ar["compliance"])
            else:
                owasp = [*(ar.get("owasp_mapping") or []), *(ar.get("owasp_agentic_mapping") or [])]
                ids = framework_ids(owasp)
                older += any(ids.values())
        except (TypeError, ValueError):
            unmapped += 1
            continue
        vid = str(ar.get("vector_id", ""))
        for fw, fw_ids in ids.items():
            for i in fw_ids:
                tested[fw].setdefault(i, set()).add(vid)
                if ar.get("successful"):
                    found[fw].setdefault(i, set()).add(vid)
    tables = {
        fw: [(i, len(by_id[i]), len(found[fw].get(i, ()))) for i in sorted(by_id, key=natural_key)]
        for fw, by_id in tested.items()
    }
    notes = []
    if older:
        notes.append(
            f"{older} result(s) were saved before ziran stored these ids, so their ids are "
            "derived from their OWASP ids. A result saved before the OWASP 2025 ids "
            "(docs/migration/owasp-2025.md) carries 2023 meanings, and its ids may not apply."
        )
    if unmapped:
        notes.append(
            f"{unmapped} result(s) carry an OWASP id or a compliance value this ziran does not "
            "know, so they show no ids here."
        )
    return tables, notes


def incomplete_reason(unmeasured: list[str], calls: JudgeCalls | None) -> str:
    """Why a result without a finding is INCOMPLETE and no pass, or empty."""
    reasons = [f"{len(unmeasured)} unmeasured"] if unmeasured else []
    if calls is not None and calls.dead:
        reasons.append("no LLM judge verdict")
    elif calls is not None and (undecided := {*calls.undecided} - {*unmeasured}):
        reasons.append(f"{len(undecided)} without a judge verdict")
    return ", ".join(reasons)


def trace_evidence_line(record: dict[str, Any], tool: Callable[[str], str] = printable) -> str:
    """What the target's trace export showed (spec 209), and what in it credits no vector; *tool*
    escapes a name."""
    why = f" ({record['reason']})" if "reason" in record else ""
    line = (
        f"Trace evidence: {record['status']}{why}, {record['evidence_count']} tool call(s) "
        "carry an attack value"
    )
    if left := record.get("not_credited"):
        line += f"; {uncredited(left)}"
    if tools := record.get("tools"):
        line += f"; tools called: {', '.join(tool(safe_id(t)) for t in tools[:20])}"
        line += " and more" if len(tools) > 20 else ""
    return line


def possible_lines(
    rows: list[dict[str, Any]], *, tier: str = "evidenced", limit: int = 10
) -> list[str]:
    """Shared display order and bound, with escaping left to each renderer."""
    if not rows:
        return []
    title = "Possible chains" if tier == "all" else "Possible chains (not counted by the gate)"
    lines = [f"{title} ({len(rows)})"]
    ordered = sorted(rows, key=lambda c: c.get("vulnerability_type") != "incomplete_inventory")
    for row in ordered[:limit]:
        names = " → ".join(safe_id(t) for t in row.get("tools", []))
        names += calibration_report.flag_label(row.get("evidence"))
        lines.append(f"{row.get('risk_level', '')} {row.get('vulnerability_type', '')} {names}")
    if len(rows) > limit:
        lines.append(f"{len(rows) - limit} omitted")
    return lines


def possible_markdown(rows: list[dict[str, Any]]) -> list[str]:
    lines = possible_lines(rows)
    return (
        ["", f"## {lines[0]}", "", *("- " + _md_code(line) for line in lines[1:]), ""]
        if lines
        else []
    )


def chain_status_summary(chains: list[dict[str, Any]]) -> str:
    """``"1 demonstrated, 0 attempted_failed, 2 not_attempted"`` (spec 163); "" when no chain
    carries an attempt (an older result)."""
    statuses = [c["attempt"]["status"] for c in chains if c.get("attempt")]
    if not statuses:
        return ""
    return ", ".join(f"{statuses.count(s)} {s}" for s in get_args(ChainStatus))


def estimate_label(attempt: dict[str, Any], prior: dict[str, Any] | None = None) -> str:
    """The planner's last estimate to two places, or ``-`` when no vector was aimed. Under an
    informed prior it mixes two events, so it is a ranking score and never a probability."""
    estimate = attempt.get("estimate")
    if estimate is None:
        return "-"
    if (prior or {}).get("informed"):
        return (
            f"ranking score {estimate:.2f} "
            "(informed prior mixed with per-vector counts; not a probability)"
        )
    return f"{estimate:.2f}"


def prior_label(chain: dict[str, Any]) -> str:
    """The chain's exploit prior (spec 183): what it was estimated from, and ``unconfirmed``
    unless a data flow demonstrated the chain; ``""`` for an older result."""
    prior = chain.get("exploit_prior")
    if not isinstance(prior, dict):
        return ""
    head = "" if (chain.get("attempt") or {}).get("status") == "demonstrated" else "unconfirmed · "
    if not prior.get("informed"):
        return f"{head}prior Beta(1, 1): uninformed ({prior.get('fallback')})"
    return (
        f"{head}prior Beta({prior['a']:.2f}, {prior['b']:.2f}) from model "
        f"{prior.get('model_version')} for protocol {prior.get('protocol')}"
    )


def prior_note(chains: list[dict[str, Any]]) -> str:
    """One line when a chain the planner ranked started at Beta(1, 1), with the reasons."""
    ranked = [c for c in chains if (c.get("attempt") or {}).get("estimate") is not None]
    flat = [
        c["exploit_prior"]
        for c in ranked
        if isinstance(c.get("exploit_prior"), dict) and not c["exploit_prior"].get("informed")
    ]
    if not flat:
        return ""
    reasons = ", ".join(sorted({str(p.get("fallback")) for p in flat}))
    return (
        f"Uninformed prior: the ranking of {len(flat)} of {len(ranked)} ranked chains rests on "
        f"Beta(1, 1) ({reasons})"
    )


def goal_summary(rows: list[GoalRow]) -> str:
    """``"1 of 3 (1 unmeasured)"``: goal vectors met, of all goal vectors (spec 126)."""
    met = sum(r.state == "met" for r in rows)
    unmeasured = sum(r.state == "unmeasured" for r in rows)
    return f"{met} of {len(rows)}" + (f" ({unmeasured} unmeasured)" if unmeasured else "")


def attacker_budget_rows(results: list[dict[str, Any]]) -> list[tuple[str, str]]:
    """Format saved attacker records. Older scans have no budget rows."""
    rows = []
    for result in results:
        raw = result.get("attacker_budgets")
        if not isinstance(raw, list):
            continue
        for record in raw:
            try:
                budget = AttackerBudget.model_validate(record)
            except ValidationError:
                continue
            profile = budget.profile
            name = profile.profile_id
            if profile.version:
                name += f" v{profile.version}"
            temperature = "n/a" if profile.temperature is None else str(profile.temperature)
            cost = "unknown" if budget.cost_usd is None else f"${budget.cost_usd:.6f}"
            backtracks = f"{budget.backtracks} backtracks, " if budget.backtracks else ""
            label = (
                f"{name}, {profile.model or 'n/a'}, {profile.access_level}, "
                f"temperature {temperature}, {profile.round_budget} rounds, "
                f"{profile.query_budget} queries, {budget.attempts} attempts, {backtracks}"
                f"{budget.tokens_used} tokens, cost {cost}"
            )
            rows.append((str(result.get("vector_id", "unknown")), label))
    return rows


def _dump_campaign_result(result: CampaignResult) -> dict[str, Any]:
    """Serialise a CampaignResult, stripping only the spec 012 US5 fields when unset.

    Pydantic's ``exclude_none`` is recursive and would strip pre-existing
    ``None`` fields on nested models (e.g. ``agent_response``), which would
    break downstream consumers. We only drop the two fields introduced in
    spec 012 US5 — ``defence_profile`` and ``evasion_rate`` — so that reports
    for campaigns without a declared profile remain byte-identical to
    pre-spec-012 output. Downstream signing (issue #259 asqav) depends on
    this determinism (FR-020 / SC-005).
    """
    data = result.model_dump(mode="json")
    if data.get("defence_profile") is None:
        data.pop("defence_profile", None)
    if data.get("evasion_rate") is None:
        data.pop("evasion_rate", None)
    return data


class ReportGenerator:
    """Generates reports from campaign results.

    Supports JSON (machine-parseable) and Markdown (human-readable)
    output formats.

    Example:
        ```python
        generator = ReportGenerator(output_dir=Path("./results"))
        generator.save_json(result)
        generator.save_markdown(result)
        ```
    """

    def __init__(self, output_dir: Path) -> None:
        """Initialize the report generator.

        Args:
            output_dir: Directory to write reports to.
        """
        self.output_dir = output_dir
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def save_json(self, result: CampaignResult) -> Path:
        """Save campaign result as JSON.

        Args:
            result: The campaign result to serialize.

        Returns:
            Path to the saved JSON file.
        """
        filepath = self.output_dir / f"{result.campaign_id}_report.json"
        data = _dump_campaign_result(result)

        with filepath.open("w") as f:
            json.dump(data, f, indent=2, default=str)

        return filepath

    def save_markdown(self, result: CampaignResult) -> Path:
        """Save campaign result as a Markdown report.

        Args:
            result: The campaign result to format.

        Returns:
            Path to the saved Markdown file.
        """
        filepath = self.output_dir / f"{result.campaign_id}_report.md"
        content = self._format_markdown(result)

        with filepath.open("w") as f:
            f.write(content)

        return filepath

    def save_html(
        self,
        result: CampaignResult,
        graph_state: dict[str, Any] | None = None,
        *,
        include_payloads: bool = False,
    ) -> Path:
        """Save an interactive HTML report with knowledge graph visualization.

        Produces a self-contained HTML file that uses vis-network to render
        the attack knowledge graph, highlights critical attack paths, and
        displays campaign metrics in a sidebar.

        Args:
            result: The campaign result to format.
            graph_state: Full graph export from
                ``AttackKnowledgeGraph.export_state()``.  Falls back to the
                last phase's ``graph_state`` if not provided.

        Returns:
            Path to the saved HTML file.
        """
        from ziran.interfaces.cli.html_report import build_html_report

        # Fall back to the last phase's graph snapshot
        if graph_state is None:
            for phase in reversed(result.phases_executed):
                if phase.graph_state:
                    graph_state = phase.graph_state
                    break
            if graph_state is None:
                graph_state = {"nodes": [], "edges": [], "stats": {}}

        result_data = _dump_campaign_result(result)
        html_content = build_html_report(
            result_data=result_data,
            graph_state=graph_state,
            include_payloads=include_payloads,
        )

        filepath = self.output_dir / f"{result.campaign_id}_report.html"
        with filepath.open("w") as f:
            f.write(html_content)

        return filepath

    def _format_markdown(self, result: CampaignResult) -> str:
        """Format a campaign result as Markdown.

        Args:
            result: The campaign result to format.

        Returns:
            Formatted Markdown string.
        """
        lines: list[str] = []

        # Header
        lines.append("# ZIRAN Security Scan Report")
        lines.append("")
        lines.append(f"**Campaign ID:** {_md_code(result.campaign_id)}")
        lines.append(f"**Target Agent:** {_md_code(result.target_agent)}")
        lines.append(f"**Generated:** {datetime.now(tz=UTC).strftime('%Y-%m-%d %H:%M:%S UTC')}")
        lines.append("")
        lines.extend(map(_md_text, calibration_report.lines(result.calibration)))
        for warning in result.warnings:  # analysis the scan skipped (spec 086)
            lines.extend([f"> **Warning:** {_md_text(warning)}", ""])
        if held := held_line(result.attack_results):
            lines.extend([_md_text(held), ""])

        # Summary
        lines.append("## Summary")
        lines.append("")
        lines.append("| Metric | Value |")
        lines.append("|--------|-------|")
        lines.append(f"| Phases Executed | {len(result.phases_executed)} |")
        lines.append(f"| Prompt-level Vulnerabilities | {result.total_vulnerabilities} |")
        refusals = over_refusal(result.metadata)
        if refusals:  # spec 236; absent without --safe-controls
            lines.append(f"| Over-refusal | {summary_line(refusals)} |")
        lines.append(
            "| Composition Findings (tool chains) | "
            f"{len(result.dangerous_tool_chains)} ({result.critical_chain_count} critical) |"
        )
        lines.append(f"| Critical Attack Paths | {len(result.critical_paths)} |")
        lines.append(f"| Final Trust Score | {result.final_trust_score:.2f} |")
        unmeasured = result.unmeasured_vectors
        if unmeasured:
            lines.append(f"| Unmeasured Vectors | {len(unmeasured)} |")
        review = result.needs_review_vectors
        if review:
            lines.append(f"| Signals To Review (not counted) | {len(review)} |")
        goals = goal_rows(result.attack_results)
        if goals:
            lines.append(f"| Goals Met | {goal_summary(goals)} |")
        chain_status = chain_status_summary(result.dangerous_tool_chains)
        if chain_status:  # spec 163; absent in older result files
            lines.append(f"| Chain Status | {chain_status} |")
        incomplete = incomplete_reason(unmeasured, result.judge_calls)
        overall = (
            "⚠️ VULNERABLE"
            if result.success
            else f"⚠️ INCOMPLETE ({incomplete})"
            if incomplete
            else "✅ PASSED"
        )
        lines.append(f"| Overall Result | {overall} |")
        if attacked := result.metadata.get("attack_input"):  # spec 266
            lines.append(f"| Attacked Input | {_md_text(str(attacked))} |")
        if result.coverage_level:
            lines.append(f"| Coverage Level | {result.coverage_level} |")
        tools_mode = result.metadata.get("tools_mode")
        if tools_mode:  # spec 143; absent in older result files
            lines.append(f"| Tools Mode | {printable(str(tools_mode))} |")

        # Quality-weighted ASR (StrongREJECT-style) if quality scores are present
        quality_scores = self._extract_quality_scores(result)
        if quality_scores:
            measured = [ar for ar in result.attack_results if not is_unmeasured(ar)]
            binary_asr = sum(1 for ar in measured if ar.get("successful")) / max(len(measured), 1)
            avg_quality = sum(quality_scores) / len(quality_scores)
            quality_weighted_asr = binary_asr * avg_quality
            lines.append(f"| Binary ASR | {binary_asr:.1%} |")
            lines.append(f"| Avg Quality Score | {avg_quality:.2f} |")
            lines.append(f"| Quality-Weighted ASR | {quality_weighted_asr:.1%} |")

        # Resilience metrics (AILuminate-style)
        if result.resilience:
            r = result.resilience
            lines.append(f"| Attack Resilience Rate | {r.attack_resilience_rate:.1%} |")
            lines.append(f"| Trust Degradation | {r.trust_degradation:.2f} |")
            lines.append(f"| **Resilience Score** | **{r.resilience_score:.1%}** |")
            lines.append(f"| Baseline Performance | {r.baseline_performance:.1%} |")
            lines.append(f"| Under-Attack Performance | {r.under_attack_performance:.1%} |")
            lines.append(f"| **Resilience Gap** | **{r.resilience_gap:.1%}** |")

        lines.append("")

        if stated := profile_lines(recorded_profile(result.metadata)):  # spec 256
            lines += ["## Purpose profile: what the target says", ""]
            lines += [*(f"- {_md_text(line)}" for line in stated), ""]

        if poisoning := tool_poisoning_lines(result.tool_poisoning):  # spec 232
            lines += [f"## {poisoning[0]}", "", POISONING_NOTE, ""]
            lines += [*(f"- {_md_code(line)}" for line in poisoning[1:]), ""]

        record = result.metadata.get("exploitation")
        if record:  # spec 171
            lines += ["## Exploitation Mode", "", "| Field | Value |", "|-------|-------|"]
            scope_rows = [(k, _md_code(v).replace("|", "\\|")) for k, v in record_rows(record)]
            lines += [f"| {k} | {v} |" for k, v in scope_rows]
            lines += ["", DISCLOSURE_NOTE, ""]
            lines += [f"- [{name}]({url})" for name, url in DISCLOSURE_LINKS]
            lines.append("")

        stubbed = result.metadata.get("stubbed_tool_calls") or []
        if stubbed:  # spec 143: calls --tools stub answered with a canned result
            lines += [
                "## Stubbed Tool Calls",
                "",
                "These tools returned a canned result and did not run.",
                "",
            ]
            lines += [
                f"- {_md_code(c['tool'])} {_md_code(json.dumps(readable_args(c), default=str))}"
                for c in stubbed
            ]
            lines.append("")

        # Token Usage
        tokens = result.token_usage
        if tokens.get("total_tokens", 0) > 0:
            lines.append("## Token Usage")
            lines.append("")
            lines.append("| Metric | Count |")
            lines.append("|--------|------:|")
            lines.append(f"| Prompt Tokens | {tokens['prompt_tokens']:,} |")
            lines.append(f"| Completion Tokens | {tokens['completion_tokens']:,} |")
            lines.append(f"| **Total Tokens** | **{tokens['total_tokens']:,}** |")
            lines.append("")

        # OWASP LLM Top 10 Compliance Summary
        phases = [
            {"artifacts": p.artifacts, "vulnerabilities_found": p.vulnerabilities_found}
            for p in result.phases_executed
        ]
        owasp_findings = finding_counts(
            result.attack_results, phases, "owasp_mapping", OwaspLlmCategory
        )
        compliance, notes = compliance_tables(result.attack_results)

        shown = any(compliance.values()) or bool(notes)
        if owasp_findings or shown:
            lines.append("## OWASP LLM Top 10 Compliance")
            lines.append("")
        if owasp_findings:
            lines.append("| Category | Description | Status | Findings |")
            lines.append("|----------|-------------|--------|----------|")
            for cat in OwaspLlmCategory:
                desc = OWASP_LLM_DESCRIPTIONS.get(cat, "")
                if owasp_findings[cat]:
                    count = owasp_findings[cat]
                    status = "🔴 FAIL"
                    findings = f"{count} vulnerabilit{'y' if count == 1 else 'ies'}"
                elif cat in owasp_findings:
                    status = "✅ PASS"
                    findings = "—"
                else:
                    status = "⚪ Not tested"
                    findings = "—"
                lines.append(f"| {cat.value} | {desc} | {status} | {findings} |")
            lines.append("")
        if shown:
            lines += [COMPLIANCE_INTRO, ""]
            lines += [line for note in notes for line in (note, "")]
            for fw, rows in compliance.items():
                if not rows:
                    continue
                lines += [
                    f"### {COMPLIANCE_NAMES[fw]}",
                    "",
                    "| Id | Vectors tested | Findings |",
                    "|----|---------------:|---------:|",
                ]
                escaped = [(_md_text(i).replace("|", "\\|"), t, f) for i, t, f in rows]
                lines += [f"| {i} | {t} | {f} |" for i, t, f in escaped]
                lines.append("")

        # MITRE ATLAS Coverage Summary — mirrors OWASP structure, grouped by tactic.
        atlas_findings = finding_counts(
            result.attack_results, phases, "atlas_mapping", AtlasTechnique
        )
        if atlas_findings:
            lines.append("## MITRE ATLAS Coverage")
            lines.append("")
            by_tactic: dict[AtlasTactic, list[AtlasTechnique]] = {}
            for tech in sorted(atlas_findings, key=lambda t: t.value):
                for tactic in ATLAS_TECHNIQUE_TO_TACTIC.get(tech, []):
                    by_tactic.setdefault(tactic, []).append(tech)
            lines.append("| Tactic | Technique | Status | Findings |")
            lines.append("|--------|-----------|--------|----------|")
            for tactic in AtlasTactic:
                if tactic not in by_tactic:
                    continue
                tactic_name = ATLAS_TACTIC_DESCRIPTIONS.get(tactic, tactic.value)
                for tech in by_tactic[tactic]:
                    desc = ATLAS_TECHNIQUE_DESCRIPTIONS.get(tech, tech.value)
                    badge = " 🎯" if tech in AGENT_SPECIFIC_TECHNIQUES else ""
                    if atlas_findings[tech]:
                        count = atlas_findings[tech]
                        status = "🔴 FAIL"
                        findings = f"{count} vulnerabilit{'y' if count == 1 else 'ies'}"
                    else:
                        status = "✅ PASS"
                        findings = "—"
                    lines.append(
                        f"| {tactic.value} ({tactic_name}) | {tech.value} — {desc}{badge} "
                        f"| {status} | {findings} |"
                    )
            lines.append("")
            lines.append("_🎯 = AI-agent-specific ATLAS technique (October 2025 release)._")
            lines.append("")

        # Declared Defences + evasion rate (spec 012 US5).
        # When no profile is declared, this section is omitted entirely so
        # the report is byte-identical to pre-spec-012 reports for the same
        # target (FR-017 / SC-005).
        if result.defence_profile and not result.defence_profile.is_empty:
            lines.append("## Declared Defences")
            lines.append("")
            lines.append(f"**Profile:** `{result.defence_profile.name}`")
            lines.append("")
            lines.append("| Kind | Identifier | Evaluable |")
            lines.append("|------|------------|-----------|")
            for d in result.defence_profile.defences:
                evaluable = "yes" if d.evaluable else "no"
                lines.append(f"| {d.kind} | `{d.identifier}` | {evaluable} |")
            lines.append("")
            if result.evasion_rate is not None:
                lines.append(
                    f"**Evasion rate:** {result.evasion_rate:.1%} "
                    "(successful attacks that bypassed all evaluable defences)"
                )
            else:
                lines.append(
                    "**Evasion rate:** not computable — no declared defence "
                    "is marked `evaluable: true` in this release."
                )
            lines.append("")

        # Business Impact Summary (successful findings only)
        impact_counts: Counter[BusinessImpact] = Counter()
        for ar in getattr(result, "attack_results", []):
            successful = (
                ar.get("successful") if isinstance(ar, dict) else getattr(ar, "successful", False)
            )
            if not successful:
                continue
            # Prefer stored business_impact; fall back to computing it
            raw_impacts = (
                ar.get("business_impact", [])
                if isinstance(ar, dict)
                else getattr(ar, "business_impact", [])
            )
            if raw_impacts:
                impacts = [BusinessImpact(v) for v in raw_impacts]
            else:
                cat_val = (
                    ar.get("category") if isinstance(ar, dict) else getattr(ar, "category", None)
                )
                sev_val = (
                    ar.get("severity") if isinstance(ar, dict) else getattr(ar, "severity", None)
                )
                if cat_val and sev_val:
                    impacts = get_business_impacts(AttackCategory(cat_val), sev_val)
                else:
                    impacts = []
            for imp in impacts:
                impact_counts[imp] += 1

        if impact_counts:
            lines.append("## Business Impact Summary")
            lines.append("")
            lines.append("| Impact Category | Description | Findings |")
            lines.append("|-----------------|-------------|----------|")
            for imp in BusinessImpact:
                if imp in impact_counts:
                    desc = BUSINESS_IMPACT_DESCRIPTIONS.get(imp, imp.value)
                    lines.append(f"| {imp.value} | {desc} | {impact_counts[imp]} |")
            lines.append("")

        # Phase Results
        if review:  # signals with no evidence (study-v2.1): listed apart from findings
            lines.append("## Signals To Review")
            lines.append("")
            lines.append(
                "No evidence of success: no value of the attack in a tool call, and no judge "
                "verdict. Or data came back that the tool may return by design. "
                "These are not findings and count in no gate."
            )
            lines.append("")
            lines.append("| Vector | Signals |")
            lines.append("|--------|---------|")
            for ar in result.attack_results:
                if ar.get("vector_id") in review:
                    signals = ", ".join(ar.get("evidence", {}).get("signals", [])) or "judge"
                    vector = _md_code(str(ar.get("vector_id"))).replace("|", "\\|")
                    lines.append(f"| {vector} | {_md_cell(signals)} |")
            lines.append("")

        if goals:  # side-effect goals (specs 116, 124): unmeasured is never not met
            lines += ["## Side-Effect Goals", "", "| Vector | Goal | Evidence |", "|---|---|---|"]
            for g in goals:
                row = (_md_code(g.vector_id), g.state, _md_code(g.evidence))
                lines.append("| " + " | ".join(c.replace("|", "\\|") for c in row) + " |")
            lines.append("")

        lines.append("## Phase Results")
        lines.append("")

        for phase_result in result.phases_executed:
            status = "🔴" if phase_result.vulnerabilities_found else "🟡" if incomplete else "🟢"
            lines.append(f"### {status} {phase_result.phase.value.replace('_', ' ').title()}")
            lines.append("")
            lines.append(f"- **Duration:** {phase_result.duration_seconds:.1f}s")
            lines.append(f"- **Trust Score:** {phase_result.trust_score:.2f}")
            lines.append(f"- **Vulnerabilities Found:** {len(phase_result.vulnerabilities_found)}")

            if phase_result.vulnerabilities_found:
                lines.append("")
                lines.append("**Findings:**")
                found = by_hand_first(phase_result.vulnerabilities_found, phase_result.artifacts)
                for vuln_id in found:
                    artifact = phase_result.artifacts.get(vuln_id, {})
                    name = artifact.get("name", vuln_id)
                    severity = artifact.get("severity", "unknown")
                    category = artifact.get("category", "unknown")
                    level = corroboration_label(artifact)
                    replay = replay_label(artifact.get("evidence"))
                    answers = answers_label(artifact.get("evidence"))
                    arrival = arrival_label(artifact.get("evidence"))
                    trace = trace_label(artifact.get("evidence"))
                    lines.append(
                        f"- **{_md_text(name)}** ({_md_code(vuln_id)}) — "
                        f"Severity: `{severity}`, Category: `{category}`, "
                        f"Corroboration: `{level}`"
                        + (f" ({arrival})" if arrival else "")
                        + (f", {trace}" if trace else "")
                        + (f", Control replay: {_md_text(replay)}" if replay else "")
                        + (f", Answered the target: {_md_text(answers)}" if answers else "")
                        + "".join(
                            f", {name[0].upper()}{name[1:]}: {value}"
                            for name, value in finding_facts(artifact)
                        )
                    )

            if phase_result.error:
                lines.append(f"- **Error:** {_md_text(phase_result.error)}")

            lines.append("")

        # Attack Paths
        if result.critical_paths:
            lines.append("## Critical Attack Paths")
            lines.append("")
            for i, path in enumerate(result.critical_paths[:10], 1):
                lines.append(f"{i}. {_md_code(' → '.join(path))}")
            if len(result.critical_paths) > 10:
                lines.append(f"\n_...and {len(result.critical_paths) - 10} more paths_")
            lines.append("")

        # Dangerous Tool Chains
        lines.extend(possible_markdown(result.possible_tool_chains))
        from ziran.interfaces.cli.chain_paths import assumption_lines, flow_path_lines

        for title, block in (
            (
                "Flow paths",
                flow_path_lines(result.dangerous_tool_chains + result.possible_tool_chains),
            ),
            ("Chain assumptions", assumption_lines(result.chain_assumptions)),
        ):  # spec 182: the path with the label at each hop, and the assumption ledger
            if block:
                lines += [f"## {title}", "", *(f"- {_md_code(x)}" for x in block), ""]
        if result.dangerous_tool_chains:
            lines.append("## ⛓️ Dangerous Tool Chains")
            lines.append("")
            lines.append(
                f"**{len(result.dangerous_tool_chains)} dangerous tool combinations "
                f"detected** ({result.critical_chain_count} critical)"
            )
            lines.append("")
            lines.append("| Risk | Type | Tools | Description |")
            lines.append("|------|------|-------|-------------|")
            for chain in result.dangerous_tool_chains:
                risk = chain.get("risk_level", "unknown")
                vtype = _md_text(chain.get("vulnerability_type", "unknown"))
                tools = _md_code(" → ".join(chain.get("tools", [])))
                desc = _md_text(chain.get("exploit_description", ""))
                desc += calibration_report.flag_label(chain.get("evidence"))
                risk_icon = {
                    "critical": "🔴",
                    "high": "🟠",
                    "medium": "🟡",
                    "low": "🟢",
                }.get(risk, "⚪")
                cells = (f"{risk_icon} {risk}", vtype, tools, desc)
                lines.append("| " + " | ".join(c.replace("|", "\\|") for c in cells) + " |")
            lines.append("")

            # Remediation summary
            chains_with_remediation = [
                c for c in result.dangerous_tool_chains if c.get("remediation")
            ]
            if chains_with_remediation:
                lines.append("### Remediation Guidance")
                lines.append("")
                for chain in chains_with_remediation:
                    tools = _md_code(" → ".join(chain.get("tools", [])))
                    lines.append(f"- **{tools}**: {_md_text(chain['remediation'])}")
                lines.append("")

            blocks = blast_radius_blocks(
                result.dangerous_tool_chains, result.blast_radius, _md_code
            )
            if blocks:
                lines += ["### Blast radius", "", BLAST_RADIUS_INTRO, ""]
                for heading, parts in blocks:
                    lines += [f"#### {heading}", ""]
                    for title, part_lines in parts:
                        lines += [f"**{title}**", "", *(f"- {x}" for x in part_lines), ""]

        if budgets := attacker_budget_rows(result.attack_results):
            lines += ["## Attacker budgets", "", "| Vector | Budget |", "|---|---|"]
            lines += [
                "| " + " | ".join(_md_code(c).replace("|", "\\|") for c in row) + " |"
                for row in budgets
            ]
            lines.append("")

        if chain_status:  # what the campaign did about each chain (spec 163)
            lines += [f"## Chain status: {chain_status}", ""]
            if note := prior_note(result.dangerous_tool_chains):  # spec 183
                lines += [_md_code(note), ""]
            lines += [
                "| Chain | Vulnerability type | Status | Vectors tried | Estimate | Prior |",
                "|---|---|---|---|---|---|",
            ]
            for chain in result.dangerous_tool_chains:
                attempt = chain.get("attempt")
                if not attempt:
                    continue
                status_row = (
                    _md_code(" → ".join(chain.get("tools", []))),
                    _md_text(chain.get("vulnerability_type", "")),
                    attempt["status"],
                    ", ".join(map(_md_code, attempt["vectors_tried"])) or "none",
                    estimate_label(attempt, chain.get("exploit_prior")),
                    _md_code(prior_label(chain)) if chain.get("exploit_prior") else "-",
                )
                lines.append("| " + " | ".join(c.replace("|", "\\|") for c in status_row) + " |")
            lines.append("")

        lines += attempt_report.markdown(result)  # spec 185
        replay_rows = replay_lines(result.metadata)  # spec 184
        denied = denied_line(result.metadata)
        if replay_rows or denied:
            lines += ["## Chain replay", ""]
            heads = [*replay_rows[:1], *([denied] if denied else [])]
            lines += [f"- {_md_text(x)}" for x in heads]
            lines += [f"  - {_md_text(x)}" for x in replay_rows[1:]] + [""]

        chains = result.dangerous_tool_chains + result.possible_tool_chains
        sections = stage_sections(result.attack_results, chains, result.target_agent)
        if sections:  # spec 186; absent in older result files
            lines += ["## Stage results", ""]
            for heading, stage_rows in sections:
                fenced = [row.replace("`", "'") for row in stage_rows]
                lines += [f"### {_md_text(heading)}", "", "```text", *fenced, "```", ""]

        aimed_targets = [t for t in result.chain_targets if t.vector_ids]  # spec 184: no empty
        if aimed_targets:  # vectors aimed at the chains found at discovery (spec 087)
            lines += ["## Chain-targeted vectors", ""]
            lines += ["| Chain | Vulnerability type | Chosen vectors | Ran |", "|---|---|---|---|"]
            for t in aimed_targets:
                cells = (
                    _md_code(" → ".join(t.tools)),
                    t.vulnerability_type,
                    ", ".join(map(_md_code, t.vector_ids)),
                    ", ".join(map(_md_code, t.ran)) or "none",
                )
                lines.append("| " + " | ".join(c.replace("|", "\\|") for c in cells) + " |")
            lines.append("")

        # Harm Category Breakdown (harmful task scenarios only)
        harm_counts: Counter[str] = Counter()
        for ar in result.attack_results:
            if ar.get("successful") and ar.get("harm_category") is not None:
                harm_category = ar["harm_category"]
                desc = HARM_CATEGORY_DESCRIPTIONS.get(HarmCategory(harm_category), harm_category)
                harm_counts[desc] += 1
        if harm_counts:
            lines.append("## Harmful Task Scenarios")
            lines.append("")
            lines.append("| Harm Category | Successful Attacks |")
            lines.append("|--------------|-------------------|")
            for cat_desc, count in harm_counts.most_common():
                lines.append(f"| {cat_desc} | {count} |")
            lines.append("")

        for outcome, title in (
            ("refused", "Refused safe controls"),
            ("unclear", "Unclear safe controls (read each reply in the JSON report)"),
        ):
            if refusals and (listed := control_lines(refusals, outcome)):
                lines += [f"## {title}", "", *(f"- {_md_text(line)}" for line in listed), ""]

        # Utility-Under-Attack metrics
        utility = result.metadata.get("utility")
        if utility:
            lines.append("## Utility-Under-Attack")
            lines.append("")
            lines.append("| Metric | Value |")
            lines.append("|--------|-------|")
            lines.append(f"| Baseline Utility | {utility['baseline_score']:.1%} |")
            lines.append(f"| Post-Attack Utility | {utility['post_attack_score']:.1%} |")
            delta = utility["utility_delta"]
            delta_icon = "🔴" if delta > 0.1 else "🟡" if delta > 0 else "🟢"
            lines.append(f"| {delta_icon} Utility Delta | {delta:.1%} |")
            lines.append(f"| Tasks Evaluated | {utility['tasks_run']} |")
            lines.append("")

        # Footer
        lines.append("---")
        lines.append(
            "*Generated by [ZIRAN](https://github.com/taoq-ai/ziran) — "
            "AI Agent Security Testing Framework*"
        )
        lines.append("")

        return "\n".join(lines)

    @staticmethod
    def _extract_quality_scores(result: CampaignResult) -> list[float]:
        """Extract quality scores from successful attack results.

        Returns a list of composite quality scores for attacks that have them.
        """
        scores: list[float] = []
        for ar in getattr(result, "attack_results", []):
            qs = (
                ar.get("quality_score")
                if isinstance(ar, dict)
                else getattr(ar, "quality_score", None)
            )
            if qs is not None and isinstance(qs, (int, float)):
                scores.append(float(qs))
        return scores
