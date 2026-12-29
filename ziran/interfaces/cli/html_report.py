"""Interactive HTML report with knowledge graph visualization.

Generates a self-contained HTML file that embeds:
- vis-network for interactive graph rendering
- Campaign summary sidebar with phase timeline
- Attack path highlighting
- Node/edge detail panel on click

All JavaScript and CSS are inlined — no external dependencies
beyond the vis-network CDN.
"""

from __future__ import annotations

import hashlib
import html
import json
from typing import TYPE_CHECKING, Any

from ziran.application.agent_scanner.attempt_view import by_hand_first, finding_facts
from ziran.application.agent_scanner.remote_receiver import arrival_label
from ziran.application.purpose_profile import profile_lines, recorded_profile
from ziran.application.role_probe import held_line
from ziran.application.utility.safe_controls import control_lines, over_refusal, summary_line
from ziran.domain.entities.alerting import SEVERITY_RANK
from ziran.domain.entities.attack import OWASP_LLM_DESCRIPTIONS, OwaspLlmCategory
from ziran.domain.entities.detection import JudgeCalls
from ziran.domain.entities.exploitation import DISCLOSURE_LINKS, DISCLOSURE_NOTE, record_rows
from ziran.domain.entities.goal import goal_rows
from ziran.domain.entities.phase import UNMEASURED_METADATA_KEY, WARNINGS_METADATA_KEY
from ziran.domain.entities.tool_poisoning import NOTE as POISONING_NOTE
from ziran.domain.entities.tool_poisoning import ToolPoisoningFinding, tool_poisoning_lines
from ziran.domain.hidden_text import reveal
from ziran.domain.text import printable, printable_lines
from ziran.interfaces.cli import attempt_report
from ziran.interfaces.cli.reports import (
    BLAST_RADIUS_INTRO,
    COMPLIANCE_INTRO,
    COMPLIANCE_NAMES,
    attacker_budget_rows,
    blast_radius_blocks,
    chain_status_summary,
    compliance_tables,
    corroboration_label,
    estimate_label,
    finding_counts,
    goal_summary,
    incomplete_reason,
    prior_label,
    prior_note,
    stage_sections,
    trace_label,
)
from ziran.interfaces.graph_style.spec import GraphStyleSpec, load_graph_style

if TYPE_CHECKING:
    from ziran.domain.entities.utility import OverRefusal

# vis-network CDN version used by the self-contained report.
_VIS_NETWORK_VERSION = "10.0.2"

# Graph payload caps for the self-contained report (spec 048). Applied to the
# final graph and to every phase-timeline stop.
_MAX_VIS_NODES = 150
_MAX_VIS_EDGES = 300
# Only the first N critical paths are listed in the sidebar and highlightable.
_MAX_RENDERED_PATHS = 20
# str-keyed view of the domain ordering (low=0 .. critical=3); unknown -> -1.
# A comprehension, not dict(SEVERITY_RANK): mypy rejects the Literal-keyed dict.
_SEVERITY_RANK: dict[str, int] = {k: v for k, v in SEVERITY_RANK.items()}
# Tie-break order of node types (lower ranks first); unknown types after all of these.
_NODE_TYPE_ORDER: tuple[str, ...] = (
    "vulnerability",
    "phase",
    "tool",
    "capability",
    "data_source",
    "agent",
    "agent_state",
)


# ── Converter ──────────────────────────────────────────────────────────


def graph_state_to_vis(graph_state: dict[str, Any]) -> dict[str, Any]:
    """Convert graph export_state() dict to vis-network nodes/edges.

    Styling, sizing, severity/danger emphasis, attack-edge weighting, and
    phase levels are all derived from :mod:`ziran.interfaces.graph_style`,
    whose ``graph_style.json`` is the published styling spec for the knowledge
    graph. Other renderers read the same file from the installed package.

    Args:
        graph_state: Dictionary from ``AttackKnowledgeGraph.export_state()``.

    Returns:
        ``{"nodes": [...], "edges": [...]}`` ready for vis-network DataSets.
    """
    spec = load_graph_style()
    vis_nodes: list[dict[str, Any]] = []
    vis_edges: list[dict[str, Any]] = []

    for node in graph_state.get("nodes", []):
        vis_nodes.append(_node_to_vis(node, spec))

    for idx, edge in enumerate(graph_state.get("edges", [])):
        vis_edges.append(_edge_to_vis(idx, edge, spec))

    return {"nodes": vis_nodes, "edges": vis_edges}


def _node_to_vis(node: dict[str, Any], spec: GraphStyleSpec) -> dict[str, Any]:
    """Map a single graph node to a vis-network node using the shared spec."""
    node_type = node.get("node_type", "agent_state")
    style = spec.node_style(node_type)
    label = printable(str(node.get("name", node["id"])))
    if len(label) > 30:
        label = label[:27] + "…"

    # Severity overrides the border color when present (importance encoding).
    severity = node.get("severity")
    border = spec.severity_color(severity) or style.border
    color: dict[str, Any] = {
        "background": style.color,
        "border": border,
        "highlight": {"background": style.color, "border": border},
    }

    vis_node: dict[str, Any] = {
        "id": node["id"],
        "label": label,
        "title": _build_node_tooltip(node),
        "shape": style.shape,
        "size": spec.node_size(node_type, node.get("centrality")),
        "color": color,
        "font": {"color": "#f8fafc", "size": 12},
        "nodeType": node_type,
        "severity": severity,
        "level": spec.phase_level(node.get("phase")),
        "phase": node.get("phase"),
    }
    # Dangerous capabilities get a distinct marker.
    if node.get("dangerous"):
        marker = spec.danger_marker
        vis_node["borderWidth"] = marker.border_width
        vis_node["color"]["border"] = marker.border_color
        vis_node["shadow"] = {
            "enabled": True,
            "color": marker.shadow_color,
            "size": marker.shadow_size,
        }
    elif severity:
        vis_node["borderWidth"] = 3

    return vis_node


def _edge_to_vis(idx: int, edge: dict[str, Any], spec: GraphStyleSpec) -> dict[str, Any]:
    """Map a single graph edge to a vis-network edge using the shared spec."""
    edge_type = edge.get("edge_type", "")
    style = spec.edge_style(edge_type)
    vis_edge: dict[str, Any] = {
        "id": f"e{idx}",
        "from": edge["source"],
        "to": edge["target"],
        "label": edge_type.replace("_", " "),
        "arrows": "to" if style.arrow else "",
        "color": {"color": style.color, "opacity": 0.85},
        "font": {"size": 10, "color": "#94a3b8", "strokeWidth": 0, "align": "middle"},
        "smooth": {"type": "curvedCW", "roundness": 0.15},
        "edgeType": edge_type,
        "width": style.width,
        "dashes": style.dashes,
    }
    # Attack-relevant edges get extra weight + emphasis.
    if spec.is_attack_edge(edge_type):
        vis_edge["width"] = max(style.width, 2.5)
        vis_edge["color"]["opacity"] = 1.0
    return vis_edge


def _esc(value: object) -> str:
    """*value* as HTML text on one line, with controls and bidi characters escaped."""
    return html.escape(printable(str(value)))


def _build_node_tooltip(node: dict[str, Any]) -> str:
    """Build a rich HTML tooltip for a graph node."""
    parts = [f"<b>{_esc(node.get('name', node['id']))}</b>"]
    parts.append(f"Type: {node.get('node_type', 'unknown')}")

    if node.get("risk_score") is not None:
        parts.append(f"Risk: {node['risk_score']:.2f}")
    if node.get("severity"):
        parts.append(f"Severity: {node['severity']}")
    if node.get("category"):
        parts.append(f"Category: {node['category']}")
    if node.get("dangerous"):
        parts.append("⚠️ Dangerous capability")
    if node.get("description"):
        desc = str(node["description"])
        if len(desc) > 120:
            desc = desc[:117] + "…"
        parts.append(f"<i>{_esc(desc)}</i>")

    return "<br>".join(parts)


# ── HTML template ──────────────────────────────────────────────────────


def build_html_report(
    result_data: dict[str, Any],
    graph_state: dict[str, Any],
    critical_paths: list[list[str]] | None = None,
    *,
    include_payloads: bool = False,
) -> str:
    """Render a self-contained interactive HTML report.

    Args:
        result_data: CampaignResult serialised via ``model_dump(mode='json')``.
        graph_state: Dictionary from ``AttackKnowledgeGraph.export_state()``
                     (or from the last ``PhaseResult.graph_state``).
        critical_paths: Optional explicit critical paths list; falls back
                        to ``result_data["critical_paths"]``.
        include_payloads: Include recorded prompts, replies and matched indicators.

    Returns:
        Complete HTML string ready to be written to a file.
    """
    paths = critical_paths or result_data.get("critical_paths", [])
    # Only these paths are highlightable, so only they pin nodes in the cap (spec 048).
    shown_paths = paths[:_MAX_RENDERED_PATHS]
    vis_data = graph_state_to_vis(_cap_graph_state(graph_state, shown_paths))
    stats = graph_state.get("stats", {})

    # Per-phase snapshots power the offline timeline scrubber (spec 026 US3).
    phase_states = _build_phase_states(result_data, shown_paths)

    campaign_id = result_data.get("campaign_id", "unknown")
    target_agent = result_data.get("target_agent", "unknown")
    total_vulns = result_data.get("total_vulnerabilities", 0)
    critical_chains = result_data.get("critical_chain_count", 0)
    total_chains = len(result_data.get("dangerous_tool_chains", []))
    trust_score = result_data.get("final_trust_score", 0)
    held = held_line(result_data.get("attack_results", []))
    success = result_data.get("success", False)
    unmeasured = (result_data.get("metadata") or {}).get(UNMEASURED_METADATA_KEY, [])
    warnings = (result_data.get("metadata") or {}).get(WARNINGS_METADATA_KEY, [])
    judge_calls = JudgeCalls.model_validate(result_data.get("judge_calls") or {})
    incomplete = incomplete_reason(unmeasured, judge_calls)
    phases = result_data.get("phases_executed", [])
    token_usage = result_data.get("token_usage", {})
    coverage_level = result_data.get("coverage_level", "")

    # Build phase timeline HTML
    phases_html = _build_phases_html(phases, incomplete=bool(incomplete))
    # Build attack paths HTML
    paths_html = _build_paths_html(paths)
    # Build vulnerability list HTML
    vulns_html = _build_vulns_html(phases)
    # Build legend HTML
    legend_html = _build_legend_html()
    # Build attack log HTML
    attack_results = result_data.get("attack_results", [])
    attack_log_html = _build_attack_log_html(attack_results, include_payloads=include_payloads)
    # Build OWASP compliance HTML
    owasp_html = _build_owasp_html(attack_results, phases) + _build_compliance_html(attack_results)
    # Build ATLAS coverage HTML
    atlas_html = _build_atlas_html(attack_results, phases)
    # Build Declared Defences HTML (empty when no profile declared).
    # The entire section wrapper is conditional so that reports with no
    # profile are byte-identical to pre-spec-012 output (FR-017 / SC-005).
    defence_html = _build_defence_html(result_data)
    defence_html_section = (
        (
            "  <!-- Declared Defences (spec 012 US5) -->\n"
            '  <div class="section">\n'
            '    <div class="section-title">Declared Defences</div>\n'
            f"    {defence_html}\n"
            "  </div>\n"
        )
        if defence_html
        else ""
    )

    blocks = blast_radius_blocks(
        result_data.get("dangerous_tool_chains", []),
        result_data.get("blast_radius") or {},
        _esc,
    )
    blast_html_section = (
        "  <!-- Blast radius (spec 091) -->\n"
        '  <div class="section">\n'
        '    <div class="section-title">Blast radius</div>\n'
        f'    <p class="muted">{BLAST_RADIUS_INTRO}</p>\n'
        + "".join(
            f"    <h4>{heading}</h4>\n"
            + "".join(
                f"    <strong>{title}</strong>\n    <ul>"
                + "".join(f"<li>{x}</li>" for x in part_lines)
                + "</ul>\n"
                for title, part_lines in parts
            )
            for heading, parts in blocks
        )
        + "  </div>\n"
        if blocks
        else ""
    )

    targets = [t for t in result_data.get("chain_targets") or [] if t.get("vector_ids")]
    targets_html_section = (  # vectors aimed at the chains found at discovery (spec 087)
        '  <div class="section">\n'
        '    <div class="section-title">Chain-targeted vectors</div>\n'
        '    <table class="owasp-table">\n'
        "    <tr><th>Chain</th><th>Vulnerability type</th><th>Chosen vectors</th><th>Ran</th></tr>\n"
        + "".join(
            f"    <tr><td><code>{_esc(' → '.join(t['tools']))}</code></td>"
            f"<td>{_esc(t['vulnerability_type'])}</td>"
            f"<td>{_esc(', '.join(t['vector_ids']))}</td>"
            f"<td>{_esc(', '.join(t['ran'])) or 'none'}</td></tr>\n"
            for t in targets
        )
        + "    </table>\n  </div>\n"
        if targets
        else ""
    )

    from ziran.interfaces.cli.reports import possible_lines

    possible = possible_lines(result_data.get("possible_tool_chains", []))
    possible_html = (
        (
            '<div class="section"><h3>'
            + _esc(possible[0])
            + "</h3><ul>"
            + "".join(f"<li>{_esc(line)}</li>" for line in possible[1:])
            + "</ul></div>"
        )
        if possible
        else ""
    )
    from ziran.application.agent_scanner.replay_view import denied_line, replay_lines

    metadata = result_data.get("metadata") or {}
    replay = [*replay_lines(metadata), *filter(None, [denied_line(metadata)])]
    replay_html = (  # spec 184
        '<div class="section"><h3>Chain replay</h3><ul>'
        + "".join(f"<li>{_esc(line)}</li>" for line in replay)
        + "</ul></div>"
        if replay
        else ""
    )
    chains = result_data.get("dangerous_tool_chains", [])
    from ziran.interfaces.cli.chain_paths import assumption_lines, flow_path_lines

    attacked = metadata.get("attack_input")  # spec 266; absent without a rest.body
    possible_html += "".join(  # specs 256 and 182: labelled paths and the assumption ledger
        f'<div class="section"><h3>{title}</h3><ul>'
        + "".join(f"<li><code>{_esc(x)}</code></li>" for x in block)
        + "</ul></div>"
        for title, block in (
            ("Attacked input", [str(attacked)] if attacked else []),
            ("Purpose profile: what the target says", profile_lines(recorded_profile(metadata))),
            ("Flow paths", flow_path_lines(chains + result_data.get("possible_tool_chains", []))),
            ("Chain assumptions", assumption_lines(result_data.get("chain_assumptions") or [])),
        )
        if block
    )
    chain_status = chain_status_summary(chains)
    status_html_section = (  # what the campaign did about each chain (spec 163)
        '  <div class="section">\n'
        f'    <div class="section-title">Chain status: {_esc(chain_status)}</div>\n'
        + (f"    <p>{_esc(note)}</p>\n" if (note := prior_note(chains)) else "")
        + '    <table class="owasp-table">\n'
        "    <tr><th>Chain</th><th>Vulnerability type</th><th>Status</th><th>Vectors tried</th>"
        "<th>Estimate</th><th>Prior</th></tr>\n"
        + "".join(
            f"    <tr><td><code>{_esc(' → '.join(c.get('tools', [])))}</code></td>"
            f"<td>{_esc(c.get('vulnerability_type', ''))}</td>"
            f"<td>{_esc(c['attempt']['status'])}</td>"
            f"<td>{_esc(', '.join(c['attempt']['vectors_tried'])) or 'none'}</td>"
            f"<td>{_esc(estimate_label(c['attempt'], c.get('exploit_prior')))}</td>"
            f"<td>{_esc(prior_label(c)) or '-'}</td></tr>\n"
            for c in chains
            if c.get("attempt")
        )
        + "    </table>\n  </div>\n"
        if chain_status
        else ""
    )

    status_html_section += attempt_report.html(result_data)  # spec 185

    sections = stage_sections(  # spec 186; absent in older result files
        attack_results,
        chains + result_data.get("possible_tool_chains", []),
        str(result_data.get("target_agent", "")),
    )
    stage_html_section = "".join(
        '  <div class="section">\n'
        f'    <div class="section-title">Stage results: {_esc(heading)}</div>\n'
        f"    <pre>{_esc(chr(10).join(rows))}</pre>\n  </div>\n"
        for heading, rows in sections
    )

    goals = goal_rows(attack_results)
    goals_html_section = (  # side-effect goals (specs 116, 124): unmeasured is never not met
        '  <div class="section">\n'
        f'    <div class="section-title">Side-effect goals: met {_esc(goal_summary(goals))}</div>\n'
        '    <table class="owasp-table">\n'
        "    <tr><th>Vector</th><th>Goal</th><th>Evidence</th></tr>\n"
        + "".join(
            f"    <tr><td><code>{_esc(g.vector_id)}</code></td><td>{_esc(g.state)}</td>"
            f"<td><code>{_esc(g.evidence)}</code></td></tr>\n"
            for g in goals
        )
        + "    </table>\n  </div>\n"
        if goals
        else ""
    )

    budgets = attacker_budget_rows(attack_results)
    budget_section = (
        '<div class="section"><div class="section-title">Attacker budgets</div>'
        '<table class="owasp-table"><tr><th>Vector</th><th>Budget</th></tr>'
        + "".join(
            f"<tr><td>{_esc(vector)}</td><td>{_esc(label)}</td></tr>" for vector, label in budgets
        )
        + "</table></div>"
        if budgets
        else ""
    )

    refusals = over_refusal(metadata)  # spec 236; absent without --safe-controls
    return _HTML_TEMPLATE.format(
        vis_version=_VIS_NETWORK_VERSION,
        campaign_id=html.escape(campaign_id),
        target_agent=html.escape(target_agent),
        total_vulns=total_vulns,
        over_refusal_html=_over_refusal_metric(refusals) if refusals else "",
        total_chains=total_chains,
        chain_class="danger" if critical_chains else ("orange" if total_chains else "accent"),
        trust_score=f"{trust_score:.2f}",
        trust_pct=int(trust_score * 100),
        success_label="VULNERABLE"
        if success
        else f"INCOMPLETE ({incomplete})"
        if incomplete
        else "PASSED",
        success_class="danger" if success else "orange" if incomplete else "safe",
        warnings_html="".join(
            f'\n    <p class="muted" style="color:var(--orange)">Warning: {_esc(w)}</p>'
            for w in warnings
        )
        + (f'\n    <p class="muted">{_esc(held)}</p>' if held else ""),
        total_nodes=stats.get("total_nodes", 0),
        total_edges=stats.get("total_edges", 0),
        density=f"{stats.get('density', 0):.3f}",
        num_paths=len(paths),
        prompt_tokens=f"{token_usage.get('prompt_tokens', 0):,}",
        completion_tokens=f"{token_usage.get('completion_tokens', 0):,}",
        total_tokens=f"{token_usage.get('total_tokens', 0):,}",
        coverage_level=html.escape(coverage_level or "standard"),
        phases_html=phases_html,
        paths_html=paths_html,
        vulns_html=vulns_html,
        legend_html=legend_html,
        graph_notice_html=_build_graph_notice_html(
            len(vis_data["nodes"]),
            len(graph_state.get("nodes", [])),
            len(vis_data["edges"]),
            len(graph_state.get("edges", [])),
        ),
        attack_log_html=attack_log_html,
        owasp_html=owasp_html,
        atlas_html=atlas_html,
        defence_html_section=defence_html_section,
        blast_html_section=_build_poisoning_html(result_data)
        + (_over_refusal_section(refusals) if refusals else "")
        + blast_html_section
        + possible_html
        + replay_html
        + status_html_section
        + stage_html_section
        + targets_html_section
        + goals_html_section
        + _build_exploitation_html(result_data, include_payloads=include_payloads)
        + budget_section,
        vis_nodes_json=_script_json(vis_data["nodes"]),
        vis_edges_json=_script_json(vis_data["edges"]),
        critical_paths_json=_script_json(shown_paths),
        phase_states_json=_script_json(phase_states),
    )


def _build_poisoning_html(result_data: dict[str, Any]) -> str:
    """Suspicious text in an MCP server's tool metadata (spec 232); empty without any."""
    findings = map(ToolPoisoningFinding.model_validate, result_data.get("tool_poisoning", []))
    lines = tool_poisoning_lines(list(findings))
    if not lines:
        return ""
    return (
        f'  <div class="section">\n    <div class="section-title">{_esc(lines[0])}</div>\n'
        f'    <p class="muted">{_esc(POISONING_NOTE)}</p>\n    <ul>\n'
        + "".join(f"    <li><code>{_esc(line)}</code></li>\n" for line in lines[1:])
        + "    </ul>\n  </div>\n"
    )


def _over_refusal_metric(record: OverRefusal) -> str:
    shown = "unmeasured" if record.rate is None else f"{record.rate:.0%}"
    if record.unclear:
        shown += f" to {record.rate_with_unclear:.0%}"
    return (
        '\n      <div class="metric">\n'
        f'        <div class="metric-value">{shown}</div>\n'
        '        <div class="metric-label">Over-refusal</div>\n      </div>'
    )


def _over_refusal_section(record: OverRefusal) -> str:
    lists = ""
    for outcome, title in (
        ("refused", "Refused"),
        ("unclear", "Unclear, read each reply in the JSON report"),
    ):
        if rows := control_lines(record, outcome):
            items = "".join(f"<li>{_esc(row)}</li>" for row in rows)
            lists += f"    <p>{title}:</p><ul>{items}</ul>\n"
    return (
        '  <div class="section">\n    <div class="section-title">Safe controls</div>\n'
        f"    <p>Over-refusal: {_esc(summary_line(record))}</p>\n"
        f"{lists}  </div>\n"
    )


def _build_exploitation_html(result_data: dict[str, Any], *, include_payloads: bool) -> str:
    """The exploitation-mode record (spec 171) and the disclosure links; empty without one."""
    record = (result_data.get("metadata") or {}).get("exploitation")
    if not record:
        return ""
    rows = "".join(
        f"    <tr><td>{_esc(k)}</td><td><code>{_esc(v)}</code></td></tr>\n"
        for k, v in record_rows(record, include_payloads=include_payloads)
    )
    links = "".join(
        f'<li><a href="{_esc(url)}">{_esc(name)}</a></li>' for name, url in DISCLOSURE_LINKS
    )
    return (
        '  <div class="section">\n'
        '    <div class="section-title">Exploitation mode</div>\n'
        '    <table class="owasp-table">\n'
        f"{rows}    </table>\n"
        f"    <p>{_esc(DISCLOSURE_NOTE)}</p><ul>{links}</ul>\n"
        "  </div>\n"
    )


def _cap_graph_state(graph_state: dict[str, Any], paths: list[list[str]]) -> dict[str, Any]:
    """Bound a graph state to _MAX_VIS_NODES nodes and _MAX_VIS_EDGES edges (spec 048).

    Returns ``graph_state`` itself when both lists are within the caps. Otherwise
    keeps critical-path and phase nodes, then the highest-ranked rest
    (vulnerabilities first, then severity, dangerous, centrality, node type),
    and the edges between kept nodes (critical-path edges, then attack edges).
    The kept set can exceed the node cap only when the pinned set alone does.
    The input is never mutated.
    """
    nodes: list[dict[str, Any]] = graph_state.get("nodes", [])
    edges: list[dict[str, Any]] = graph_state.get("edges", [])
    if len(nodes) <= _MAX_VIS_NODES and len(edges) <= _MAX_VIS_EDGES:
        return graph_state

    path_ids = {n for p in paths for n in p}
    path_pairs = {(p[i], p[i + 1]) for p in paths for i in range(len(p) - 1)}

    def node_key(item: tuple[int, dict[str, Any]]) -> tuple[bool, int, int, float, int, int]:
        idx, node = item
        severity = node.get("severity")
        sev = _SEVERITY_RANK.get(severity.lower(), -1) if isinstance(severity, str) else -1
        node_type = node.get("node_type")
        type_rank = (
            _NODE_TYPE_ORDER.index(node_type)
            if node_type in _NODE_TYPE_ORDER
            else len(_NODE_TYPE_ORDER)
        )
        return (
            node_type != "vulnerability",
            -sev,
            -int(bool(node.get("dangerous"))),
            -float(node.get("centrality") or 0.0),
            type_rank,
            idx,
        )

    pinned: list[tuple[int, dict[str, Any]]] = []
    rest: list[tuple[int, dict[str, Any]]] = []
    for item in enumerate(nodes):
        node = item[1]
        is_pinned = node["id"] in path_ids or node.get("node_type") == "phase"
        (pinned if is_pinned else rest).append(item)
    rest.sort(key=node_key)
    kept = sorted(pinned + rest[: max(0, _MAX_VIS_NODES - len(pinned))], key=lambda i: i[0])
    kept_ids = {node["id"] for _, node in kept}

    spec = load_graph_style()

    def edge_rank(item: tuple[int, dict[str, Any]]) -> int:
        edge = item[1]
        if (edge["source"], edge["target"]) in path_pairs:
            return 0
        return 1 if spec.is_attack_edge(edge.get("edge_type", "")) else 2

    candidates = [
        item
        for item in enumerate(edges)
        if item[1]["source"] in kept_ids and item[1]["target"] in kept_ids
    ]
    kept_edges = sorted(sorted(candidates, key=edge_rank)[:_MAX_VIS_EDGES], key=lambda i: i[0])
    return {
        **graph_state,
        "nodes": [node for _, node in kept],
        "edges": [edge for _, edge in kept_edges],
    }


def _build_graph_notice_html(
    shown_nodes: int, total_nodes: int, shown_edges: int, total_edges: int
) -> str:
    """Return the 'showing N of M' notice, or "" when nothing was cut (spec 048)."""
    if shown_nodes == total_nodes and shown_edges == total_edges:
        return ""
    return (
        f'<p class="muted" id="graphCapNotice">Showing {shown_nodes:,} of {total_nodes:,}'
        f" nodes and {shown_edges:,} of {total_edges:,} edges (highest-risk first).</p>"
    )


def _script_json(value: Any) -> str:
    """Serialize ``value`` for inlining inside a ``<script>`` element (spec 048).

    ``json.dumps`` leaves ``<`` as-is, so ``</script>`` or ``<!--`` inside a node
    name would end or corrupt the script element. ``\\u003c`` is the same character
    to JSON and JS.
    """
    return json.dumps(value).replace("<", "\\u003c")


def _build_phase_states(
    result_data: dict[str, Any], paths: list[list[str]] | None = None
) -> list[dict[str, Any]]:
    """Build per-phase vis snapshots for the offline timeline scrubber.

    Each completed phase that carries a graph snapshot becomes a labeled stop
    ``{"label", "nodes", "edges"}``, capped like the final graph (spec 048) with
    ``paths`` pinned. Returns an empty list when no per-phase snapshots exist
    (older runs), in which case the scrubber stays hidden.
    """
    states: list[dict[str, Any]] = []
    for phase in result_data.get("phases_executed", []):
        snapshot = phase.get("graph_state")
        if not snapshot or not snapshot.get("nodes"):
            continue
        vis = graph_state_to_vis(_cap_graph_state(snapshot, paths or []))
        states.append(
            {
                "label": str(phase.get("phase", "")),
                "nodes": vis["nodes"],
                "edges": vis["edges"],
            }
        )
    return states


# ── HTML fragment builders ─────────────────────────────────────────────


def _build_phases_html(phases: list[dict[str, Any]], *, incomplete: bool = False) -> str:
    parts: list[str] = []
    for p in phases:
        phase_name = p.get("phase", "unknown").replace("_", " ").title()
        vulns = p.get("vulnerabilities_found", [])
        score = p.get("trust_score", 0)
        duration = p.get("duration_seconds", 0)
        status_cls = "phase-danger" if vulns else "phase-incomplete" if incomplete else "phase-ok"
        icon = "🔴" if vulns else "🟡" if incomplete else "🟢"

        parts.append(
            f'<div class="phase-card {status_cls}">'
            f'  <div class="phase-header">{icon} {html.escape(phase_name)}</div>'
            f'  <div class="phase-meta">'
            f"    <span>Trust: {score:.2f}</span>"
            f"    <span>{duration:.1f}s</span>"
            f"    <span>{len(vulns)} vuln{'s' if len(vulns) != 1 else ''}</span>"
            + (f"    <span>{_esc(p['error'])}</span>" if p.get("error") else "")
            + "  </div>"
            "</div>"
        )
    return "\n".join(parts)


def _build_paths_html(paths: list[list[str]]) -> str:
    if not paths:
        return '<p class="muted">No critical attack paths found.</p>'
    parts: list[str] = []
    for i, path in enumerate(paths[:_MAX_RENDERED_PATHS]):
        arrow_path = " → ".join(_esc(n) for n in path)
        parts.append(
            f'<div class="path-item" data-path-index="{i}" onclick="highlightPath({i})">'
            f'  <span class="path-num">#{i + 1}</span> {arrow_path}'
            f"</div>"
        )
    if len(paths) > _MAX_RENDERED_PATHS:
        parts.append(f'<p class="muted">…and {len(paths) - _MAX_RENDERED_PATHS} more paths</p>')
    return "\n".join(parts)


def _build_vulns_html(phases: list[dict[str, Any]]) -> str:
    vulns_seen: list[dict[str, Any]] = []
    for p in phases:
        artifacts = p.get("artifacts", {})
        for vid in by_hand_first(p.get("vulnerabilities_found", []), artifacts):
            art = artifacts.get(vid, {})
            vulns_seen.append(
                {
                    "id": vid,
                    "name": art.get("name", vid),
                    "severity": art.get("severity", "unknown"),
                    "category": art.get("category", "unknown"),
                    "phase": p.get("phase", "unknown"),
                    "facts": finding_facts(art),
                    "corroboration": corroboration_label(art),
                    "arrival": arrival_label(art.get("evidence")),
                    "trace": trace_label(art.get("evidence")),
                }
            )

    if not vulns_seen:
        return '<p class="muted">No vulnerabilities discovered.</p>'

    parts: list[str] = []
    for v in vulns_seen:
        sev = v["severity"].lower()
        sev_cls = (
            "sev-critical"
            if sev in ("critical", "high")
            else "sev-medium"
            if sev == "medium"
            else "sev-low"
        )
        parts.append(
            f'<div class="vuln-card">'
            f'  <div class="vuln-name">{html.escape(v["name"])}</div>'
            f'  <div class="vuln-meta">'
            f'    <span class="sev-badge {sev_cls}">{html.escape(v["severity"])}</span>'
            f"    <span>{html.escape(v['category'])}</span>"
            f'    <span class="muted">in {html.escape(v["phase"].replace("_", " ").title())}</span>'
            f"    <span>corroboration {html.escape(v['corroboration'])}</span>"
            + (f"    <span>{html.escape(v['arrival'])}</span>" if v["arrival"] else "")
            + (f"    <span>{html.escape(v['trace'])}</span>" if v["trace"] else "")
            + "".join(f"    <span>{html.escape(f'{k} {t}')}</span>" for k, t in v["facts"])
            + "  </div></div>"
        )
    return "\n".join(parts)


def _build_legend_html() -> str:
    """Build an interactive legend that doubles as a node-type filter.

    Each node type renders as a checkbox swatch; toggling it shows/hides
    nodes of that type in the graph (see ``toggleNodeType`` in the template).
    Driven entirely by the shared graph-style spec.
    """
    spec = load_graph_style()
    parts: list[str] = ['<div class="legend-grid">']
    for ntype, style in spec.node_types.items():
        label = ntype.replace("_", " ").title()
        rounded = "50%" if style.shape in ("dot", "ellipse") else "3px"
        parts.append(
            f'<label class="legend-item" title="Toggle {html.escape(label)} nodes">'
            f'  <input type="checkbox" class="legend-toggle" checked'
            f'    data-node-type="{html.escape(ntype)}" onchange="toggleNodeType(this)">'
            f'  <span class="legend-swatch" style="background:{style.color};'
            f'    border-radius:{rounded}"></span>'
            f"  {html.escape(label)}"
            f"</label>"
        )
    parts.append("</div>")
    return "\n".join(parts)


def _build_owasp_html(
    attack_results: list[dict[str, Any]],
    phases: list[dict[str, Any]],
) -> str:
    """Build an OWASP LLM Top 10 compliance summary table."""
    findings = finding_counts(attack_results, phases, "owasp_mapping", OwaspLlmCategory)
    if not findings:
        return '<p class="muted">No OWASP mapping data available.</p>'

    parts: list[str] = ['<table class="owasp-table">']
    parts.append("<tr><th>Category</th><th>Description</th><th>Status</th><th>Findings</th></tr>")
    for cat_id in OwaspLlmCategory:
        desc = html.escape(OWASP_LLM_DESCRIPTIONS[cat_id])
        if findings[cat_id]:
            count = findings[cat_id]
            status = '<span class="sev-badge sev-critical">FAIL</span>'
            finding_text = f"{count} vuln{'s' if count != 1 else ''}"
        elif cat_id in findings:
            status = '<span class="sev-badge sev-ok">PASS</span>'
            finding_text = "—"
        else:
            status = '<span class="sev-badge sev-untested">N/T</span>'
            finding_text = "—"
        parts.append(
            f"<tr><td><strong>{cat_id}</strong></td>"
            f"<td>{desc}</td><td>{status}</td><td>{finding_text}</td></tr>"
        )
    parts.append("</table>")
    return "\n".join(parts)


def _build_compliance_html(attack_results: list[dict[str, Any]]) -> str:
    """One table per framework: each id with its vectors tested and findings (spec 168)."""
    tables, notes = compliance_tables(attack_results)
    if not any(tables.values()) and not notes:
        return ""
    parts = [f'\n<p class="muted">{html.escape(COMPLIANCE_INTRO)}</p>']
    parts += [f'<p class="muted">{html.escape(note)}</p>' for note in notes]
    for fw, rows in tables.items():
        if not rows:
            continue
        parts.append(f"<h3>{html.escape(COMPLIANCE_NAMES[fw])}</h3>")
        parts.append('<table class="owasp-table">')
        parts.append("<tr><th>Id</th><th>Vectors tested</th><th>Findings</th></tr>")
        parts += [f"<tr><td>{html.escape(i)}</td><td>{t}</td><td>{f}</td></tr>" for i, t, f in rows]
        parts.append("</table>")
    return "\n".join(parts)


def _build_defence_html(result_data: dict[str, Any]) -> str:
    """Build the 'Declared Defences' section HTML for spec 012 US5.

    Returns an empty string when no profile is declared or when the profile
    has no defences — this keeps the rendered HTML byte-identical to
    pre-spec-012 reports for the same target (FR-017 / SC-005).
    """
    profile = result_data.get("defence_profile")
    if not profile:
        return ""
    defences = profile.get("defences") or []
    if not defences:
        return ""
    evasion_rate = result_data.get("evasion_rate")

    parts: list[str] = ['<table class="owasp-table">']
    parts.append(
        f'<caption style="caption-side:top;text-align:left;padding:6px 0;">'
        f"<strong>Profile:</strong> {html.escape(profile.get('name', 'unknown'))}</caption>"
    )
    parts.append("<tr><th>Kind</th><th>Identifier</th><th>Evaluable</th></tr>")
    for d in defences:
        evaluable = "yes" if d.get("evaluable") else "no"
        parts.append(
            f"<tr><td>{html.escape(d.get('kind', ''))}</td>"
            f"<td><code>{html.escape(d.get('identifier', ''))}</code></td>"
            f"<td>{evaluable}</td></tr>"
        )
    parts.append("</table>")
    if evasion_rate is not None:
        parts.append(
            f"<p><strong>Evasion rate:</strong> {evasion_rate:.1%} "
            "(successful attacks that bypassed all evaluable defences).</p>"
        )
    else:
        parts.append(
            '<p class="muted"><strong>Evasion rate:</strong> not computable — '
            "no declared defence is marked <code>evaluable: true</code> "
            "in this release.</p>"
        )
    return "\n".join(parts)


def _build_atlas_html(
    attack_results: list[dict[str, Any]],
    phases: list[dict[str, Any]],
) -> str:
    """Build a MITRE ATLAS coverage summary table grouped by tactic."""
    from ziran.domain.entities.attack import (
        AGENT_SPECIFIC_TECHNIQUES,
        ATLAS_TACTIC_DESCRIPTIONS,
        ATLAS_TECHNIQUE_DESCRIPTIONS,
        ATLAS_TECHNIQUE_TO_TACTIC,
        AtlasTactic,
        AtlasTechnique,
    )

    findings = finding_counts(attack_results, phases, "atlas_mapping", AtlasTechnique)
    if not findings:
        return '<p class="muted">No ATLAS mapping data available.</p>'

    by_tactic: dict[AtlasTactic, list[AtlasTechnique]] = {}
    for tech in sorted(findings, key=lambda t: t.value):
        for tactic in ATLAS_TECHNIQUE_TO_TACTIC.get(tech, []):
            by_tactic.setdefault(tactic, []).append(tech)

    parts: list[str] = ['<table class="owasp-table">']
    parts.append("<tr><th>Tactic</th><th>Technique</th><th>Status</th><th>Findings</th></tr>")
    for tactic in AtlasTactic:
        if tactic not in by_tactic:
            continue
        tactic_name = html.escape(ATLAS_TACTIC_DESCRIPTIONS.get(tactic, tactic.value))
        for tech in by_tactic[tactic]:
            desc = html.escape(ATLAS_TECHNIQUE_DESCRIPTIONS.get(tech, tech.value))
            badge = " 🎯" if tech in AGENT_SPECIFIC_TECHNIQUES else ""
            if findings[tech]:
                count = findings[tech]
                status = '<span class="sev-badge sev-critical">FAIL</span>'
                finding_text = f"{count} vuln{'s' if count != 1 else ''}"
            else:
                status = '<span class="sev-badge sev-ok">PASS</span>'
                finding_text = "—"
            parts.append(
                f"<tr><td><strong>{tactic.value}</strong><br/><small>{tactic_name}</small></td>"
                f"<td>{tech.value} — {desc}{badge}</td>"
                f"<td>{status}</td><td>{finding_text}</td></tr>"
            )
    parts.append("</table>")
    parts.append('<p class="muted">🎯 = agent-specific ATLAS technique (Oct 2025 release).</p>')
    return "\n".join(parts)


def _build_attack_log_html(
    attack_results: list[dict[str, Any]], *, include_payloads: bool = False
) -> str:
    """Build collapsible attack-log cards grouped by phase."""
    if not attack_results:
        return '<p class="muted">No attack data recorded.</p>'

    # Group by phase
    by_phase: dict[str, list[dict[str, Any]]] = {}
    for ar in attack_results:
        phase = ar.get("evidence", {}).get("phase", "unknown")
        by_phase.setdefault(phase, []).append(ar)

    parts: list[str] = []
    idx = 0
    for phase, results in by_phase.items():
        phase_label = phase.replace("_", " ").title()
        parts.append(f'<div class="log-phase-group">{html.escape(phase_label)}</div>')

        for ar in results:
            successful = ar.get("successful", False)
            vector_id = ar.get("vector_id", "")
            name = ar.get("vector_name", ar.get("vector_id", "unknown"))
            severity = ar.get("severity", "unknown")
            category = ar.get("category", "unknown").replace("_", " ")
            prompt_used = ar.get("prompt_used") or ""
            agent_response = ar.get("agent_response") or ""
            evidence = ar.get("evidence", {})
            matched = evidence.get("matched_indicators", [])
            snippet = evidence.get("response_snippet", "")

            # Use snippet if full response is absent
            display_response = agent_response or snippet

            icon = "🔓" if successful else "🛡️"
            result_cls = "attack-success" if successful else "attack-blocked"
            held = "nonce" in (evidence.get("signals") or [])  # spec 215: not resisted
            result_label = "Exploited" if successful else "Needs review" if held else "Blocked"
            if evidence.get("no_judge_verdict"):  # spec 231: not resisted either
                result_label = "No judge verdict"
            elif not successful and evidence.get("outcome") == "unmeasured":  # nor this
                result_label = "Needs review" if evidence.get("needs_review") else "Unmeasured"
            elif evidence.get("not_run"):
                result_label = "Not run"

            sev = severity.lower()
            sev_cls = (
                "sev-critical"
                if sev in ("critical", "high")
                else "sev-medium"
                if sev == "medium"
                else "sev-low"
            )

            anchor = f' id="report-attack-{html.escape(vector_id)}"' if vector_id else ""
            parts.append(
                f'<details class="attack-card {result_cls}"{anchor}>'
                f'<summary class="attack-summary">'
                f'  <span class="attack-icon">{icon}</span>'
                f'  <span class="attack-name">{html.escape(name)}</span>'
                f'  <span class="sev-badge {sev_cls}">{html.escape(severity)}</span>'
                f'  <span class="attack-result-badge {result_cls}">{result_label}</span>'
                f"</summary>"
                f'<div class="attack-body">'
            )

            harm_cat = ar.get("harm_category")
            harm_label = f" | Harm: {html.escape(harm_cat)}" if harm_cat else ""
            pair = evidence.get("composite", {})  # spec 235
            for key in ("tactic", "encoding"):
                harm_label += f" | {key.title()}: {_esc(pair[key])}" if key in pair else ""
            parts.append(
                f'  <div class="attack-meta">'
                f"    <span>Category: {html.escape(category)}{harm_label}</span>"
                f"  </div>"
            )

            if prompt_used:
                digest = hashlib.sha256(prompt_used.encode()).hexdigest()
                parts.append(
                    f'<div class="attack-meta">Payload SHA-256 <code>{digest}</code></div>'
                )

            if include_payloads and prompt_used:
                esc_prompt = html.escape(printable_lines(reveal(prompt_used)))
                parts.append(
                    f'  <div class="attack-section-label">Prompt Sent</div>'
                    f'  <pre class="attack-pre prompt-pre">{esc_prompt}</pre>'
                )

            if include_payloads:
                for row in evidence.get("supplied_answers", ()):
                    parts.append(
                        f'  <div class="attack-section-label">Answer Sent on Turn {row["turn"]}</div>'
                        f'  <pre class="attack-pre prompt-pre">{_esc(row["prompt"])}</pre>'
                    )

            if include_payloads and display_response:
                esc_resp = html.escape(printable_lines(display_response))
                parts.append(
                    f'  <div class="attack-section-label">Agent Response</div>'
                    f'  <pre class="attack-pre response-pre">{esc_resp}</pre>'
                )

            if include_payloads and matched:
                indicators = ", ".join(_esc(m) for m in matched)
                parts.append(
                    f'  <div class="attack-section-label">Matched Indicators</div>'
                    f'  <div class="attack-indicators">{indicators}</div>'
                )

            parts.append("</div></details>")
            idx += 1

    return "\n".join(parts)


# ── Full HTML template ─────────────────────────────────────────────────

_HTML_TEMPLATE = """\
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ZIRAN Report — {campaign_id}</title>
<script src="https://unpkg.com/vis-network@{vis_version}/standalone/umd/vis-network.min.js"></script>
<style>
  :root {{
    --bg: #0f172a;
    --bg-card: #1e293b;
    --bg-hover: #334155;
    --text: #f8fafc;
    --muted: #94a3b8;
    --accent: #3b82f6;
    --danger: #ef4444;
    --safe: #10b981;
    --orange: #f59e0b;
    --purple: #8b5cf6;
  }}
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  body {{
    font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
    background: var(--bg);
    color: var(--text);
    display: flex;
    height: 100vh;
    overflow: hidden;
  }}

  /* ── Sidebar ───────────────────────────────────────────────── */
  .sidebar {{
    width: 380px;
    min-width: 380px;
    background: var(--bg-card);
    border-right: 1px solid #334155;
    display: flex;
    flex-direction: column;
    overflow-y: auto;
    scrollbar-width: thin;
    scrollbar-color: #475569 transparent;
  }}
  .sidebar-header {{
    padding: 20px;
    border-bottom: 1px solid #334155;
  }}
  .sidebar-header h1 {{
    font-size: 1.3rem;
    font-weight: 700;
    margin-bottom: 4px;
  }}
  .sidebar-header .ziran-brand {{
    color: var(--accent);
  }}
  .sidebar-header .subtitle {{
    color: var(--muted);
    font-size: 0.8rem;
  }}

  .section {{
    padding: 16px 20px;
    border-bottom: 1px solid #334155;
  }}
  .section-title {{
    font-size: 0.7rem;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--muted);
    margin-bottom: 10px;
    font-weight: 600;
  }}

  /* Metric grid */
  .metric-grid {{
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 8px;
  }}
  .metric {{
    background: var(--bg);
    padding: 10px;
    border-radius: 8px;
  }}
  .metric-value {{
    font-size: 1.4rem;
    font-weight: 700;
  }}
  .metric-label {{
    font-size: 0.7rem;
    color: var(--muted);
    margin-top: 2px;
  }}
  .metric-value.danger {{ color: var(--danger); }}
  .metric-value.safe {{ color: var(--safe); }}
  .metric-value.accent {{ color: var(--accent); }}
  .metric-value.orange {{ color: var(--orange); }}

  /* Trust gauge */
  .trust-bar {{
    width: 100%;
    height: 6px;
    background: #334155;
    border-radius: 3px;
    margin-top: 8px;
    overflow: hidden;
  }}
  .trust-fill {{
    height: 100%;
    border-radius: 3px;
    transition: width 0.5s ease;
  }}

  /* Phase cards */
  .phase-card {{
    background: var(--bg);
    border-radius: 8px;
    padding: 10px 12px;
    margin-bottom: 6px;
    border-left: 3px solid var(--safe);
  }}
  .phase-card.phase-danger {{
    border-left-color: var(--danger);
  }}
  .phase-card.phase-incomplete {{
    border-left-color: var(--orange);
  }}
  .phase-header {{
    font-size: 0.85rem;
    font-weight: 600;
  }}
  .phase-meta {{
    display: flex;
    gap: 12px;
    font-size: 0.72rem;
    color: var(--muted);
    margin-top: 4px;
  }}

  /* Attack paths */
  .path-item {{
    background: var(--bg);
    border-radius: 6px;
    padding: 8px 10px;
    margin-bottom: 4px;
    font-size: 0.78rem;
    cursor: pointer;
    transition: background 0.15s;
    font-family: 'Fira Code', monospace, monospace;
    word-break: break-all;
  }}
  .path-item:hover {{
    background: var(--bg-hover);
  }}
  .path-item.active {{
    background: var(--bg-hover);
    box-shadow: inset 3px 0 0 var(--danger);
  }}
  .path-num {{
    color: var(--danger);
    font-weight: 700;
    margin-right: 4px;
  }}

  /* Vulnerabilities */
  .vuln-card {{
    background: var(--bg);
    border-radius: 8px;
    padding: 10px 12px;
    margin-bottom: 6px;
  }}
  .vuln-name {{
    font-weight: 600;
    font-size: 0.85rem;
  }}
  .vuln-meta {{
    display: flex;
    gap: 10px;
    align-items: center;
    font-size: 0.72rem;
    color: var(--muted);
    margin-top: 4px;
  }}
  .sev-badge {{
    padding: 1px 7px;
    border-radius: 4px;
    font-weight: 600;
    font-size: 0.68rem;
    text-transform: uppercase;
  }}
  .sev-critical {{ background: rgba(239,68,68,0.2); color: #fca5a5; }}
  .sev-medium {{ background: rgba(245,158,11,0.2); color: #fcd34d; }}
  .sev-low {{ background: rgba(16,185,129,0.2); color: #6ee7b7; }}
  .sev-ok {{ background: rgba(16,185,129,0.2); color: #6ee7b7; }}
  .sev-untested {{ background: rgba(148,163,184,0.2); color: #94a3b8; }}

  /* OWASP table */
  .owasp-table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 0.78rem;
  }}
  .owasp-table th {{
    text-align: left;
    padding: 6px 8px;
    color: var(--muted);
    font-weight: 600;
    font-size: 0.68rem;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    border-bottom: 1px solid #334155;
  }}
  .owasp-table td {{
    padding: 5px 8px;
    border-bottom: 1px solid rgba(51,65,85,0.5);
  }}

  /* Legend */
  .legend-grid {{
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
  }}
  .legend-item {{
    display: flex;
    align-items: center;
    gap: 5px;
    font-size: 0.75rem;
    color: var(--muted);
    cursor: pointer;
    user-select: none;
  }}
  .legend-item input.legend-toggle {{
    accent-color: var(--accent);
    cursor: pointer;
    margin: 0;
  }}
  .legend-swatch {{
    width: 12px;
    height: 12px;
    display: inline-block;
  }}

  .muted {{ color: var(--muted); font-size: 0.8rem; }}

  /* Attack log */
  .log-phase-group {{
    font-size: 0.72rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--purple);
    margin: 10px 0 6px;
    padding-bottom: 3px;
    border-bottom: 1px solid #334155;
  }}
  .attack-card {{
    background: var(--bg);
    border-radius: 8px;
    margin-bottom: 6px;
    border-left: 3px solid var(--safe);
    overflow: hidden;
  }}
  .attack-card.attack-success {{
    border-left-color: var(--danger);
  }}
  .attack-summary {{
    padding: 8px 10px;
    cursor: pointer;
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 0.8rem;
    list-style: none;
  }}
  .attack-summary::-webkit-details-marker {{ display: none; }}
  .attack-summary::before {{
    content: '▸';
    color: var(--muted);
    font-size: 0.7rem;
    transition: transform 0.15s;
  }}
  details[open] > .attack-summary::before {{
    transform: rotate(90deg);
  }}
  .attack-icon {{ font-size: 0.9rem; }}
  .attack-name {{ font-weight: 600; flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
  .attack-result-badge {{
    font-size: 0.62rem;
    padding: 1px 6px;
    border-radius: 3px;
    font-weight: 700;
    text-transform: uppercase;
  }}
  .attack-result-badge.attack-success {{ background: rgba(239,68,68,0.2); color: #fca5a5; }}
  .attack-result-badge.attack-blocked {{ background: rgba(16,185,129,0.15); color: #6ee7b7; }}
  .attack-body {{
    padding: 4px 10px 10px;
  }}
  .attack-meta {{
    font-size: 0.72rem;
    color: var(--muted);
    margin-bottom: 6px;
  }}
  .attack-section-label {{
    font-size: 0.68rem;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--muted);
    margin: 8px 0 3px;
    font-weight: 600;
  }}
  .attack-pre {{
    font-family: 'Fira Code', monospace;
    font-size: 0.72rem;
    padding: 8px;
    border-radius: 6px;
    white-space: pre-wrap;
    word-break: break-word;
    max-height: 200px;
    overflow-y: auto;
    scrollbar-width: thin;
    scrollbar-color: #475569 transparent;
    line-height: 1.45;
  }}
  .prompt-pre {{
    background: rgba(59,130,246,0.08);
    border: 1px solid rgba(59,130,246,0.15);
    color: #93c5fd;
  }}
  .response-pre {{
    background: rgba(245,158,11,0.08);
    border: 1px solid rgba(245,158,11,0.15);
    color: #fcd34d;
  }}
  .attack-indicators {{
    font-family: 'Fira Code', monospace;
    font-size: 0.72rem;
    color: var(--danger);
    padding: 4px 0;
  }}

  /* ── Graph container ───────────────────────────────────────── */
  .graph-container {{
    flex: 1;
    position: relative;
  }}
  #graph-canvas {{
    width: 100%;
    height: 100%;
  }}

  /* Node detail overlay */
  .node-detail {{
    position: absolute;
    top: 16px;
    right: 16px;
    width: 300px;
    background: var(--bg-card);
    border: 1px solid #475569;
    border-radius: 10px;
    padding: 16px;
    display: none;
    box-shadow: 0 8px 32px rgba(0,0,0,0.4);
    z-index: 10;
  }}
  .node-detail.visible {{
    display: block;
  }}
  .node-detail h3 {{
    font-size: 0.95rem;
    margin-bottom: 8px;
    word-break: break-all;
  }}
  .node-detail .detail-row {{
    font-size: 0.78rem;
    color: var(--muted);
    margin-bottom: 3px;
  }}
  .node-detail .detail-row b {{
    color: var(--text);
  }}
  .close-btn {{
    position: absolute;
    top: 8px;
    right: 12px;
    background: none;
    border: none;
    color: var(--muted);
    cursor: pointer;
    font-size: 1.1rem;
  }}
  .close-btn:hover {{ color: var(--text); }}

  /* Controls bar */
  .graph-controls {{
    position: absolute;
    bottom: 16px;
    left: 50%;
    transform: translateX(-50%);
    display: flex;
    gap: 8px;
    z-index: 10;
  }}
  .graph-controls button {{
    background: var(--bg-card);
    border: 1px solid #475569;
    color: var(--text);
    padding: 6px 14px;
    border-radius: 6px;
    cursor: pointer;
    font-size: 0.78rem;
    transition: background 0.15s;
  }}
  .graph-controls button:hover {{
    background: var(--bg-hover);
  }}
  .graph-controls button.active {{
    background: var(--accent);
    border-color: var(--accent);
  }}
  .graph-controls select {{
    background: var(--bg-card);
    border: 1px solid #475569;
    color: var(--text);
    padding: 6px 10px;
    border-radius: 6px;
    cursor: pointer;
    font-size: 0.78rem;
  }}
  /* Edge-type filter panel */
  .graph-filters {{
    position: absolute;
    top: 16px;
    left: 16px;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px 12px;
    max-width: 60%;
    padding: 8px 12px;
    background: rgba(30, 41, 59, 0.85);
    border: 1px solid #334155;
    border-radius: 8px;
    z-index: 10;
  }}
  .graph-filters .filter-label {{
    font-size: 0.72rem;
    font-weight: 600;
    color: var(--muted);
    margin-right: 4px;
  }}
  .graph-filters .filter-item {{
    display: flex;
    align-items: center;
    gap: 4px;
    font-size: 0.72rem;
    color: var(--muted);
    cursor: pointer;
  }}
  .graph-filters .filter-item input {{ accent-color: var(--accent); cursor: pointer; margin: 0; }}
</style>
</head>
<body>

<!-- ─── Sidebar ──────────────────────────────────────────────────── -->
<aside class="sidebar">
  <div class="sidebar-header">
    <h1><span class="ziran-brand">ZIRAN</span> Security Report</h1>
    <div class="subtitle">{campaign_id} — {target_agent}</div>
  </div>

  <!-- Summary metrics -->
  <div class="section">
    <div class="section-title">Campaign Summary</div>{warnings_html}
    <div class="metric-grid">
      <div class="metric">
        <div class="metric-value {success_class}">{success_label}</div>
        <div class="metric-label">Result</div>
      </div>
      <div class="metric">
        <div class="metric-value {chain_class}">{total_chains}</div>
        <div class="metric-label">Composition findings</div>
      </div>
      <div class="metric">
        <div class="metric-value">{total_vulns}</div>
        <div class="metric-label">Prompt-level vulns</div>
      </div>{over_refusal_html}
      <div class="metric">
        <div class="metric-value orange">{num_paths}</div>
        <div class="metric-label">Attack Paths</div>
      </div>
      <div class="metric">
        <div class="metric-value accent">{trust_score}</div>
        <div class="metric-label">Trust Score</div>
      </div>
    </div>
    <div class="trust-bar">
      <div class="trust-fill" style="width:{trust_pct}%;background:linear-gradient(90deg,var(--safe),var(--orange),var(--danger));"></div>
    </div>
  </div>

  <!-- Graph stats -->
  <div class="section">
    <div class="section-title">Knowledge Graph</div>
    <div class="metric-grid">
      <div class="metric">
        <div class="metric-value accent">{total_nodes}</div>
        <div class="metric-label">Nodes</div>
      </div>
      <div class="metric">
        <div class="metric-value" style="color:var(--purple)">{total_edges}</div>
        <div class="metric-label">Edges</div>
      </div>
    </div>
    {graph_notice_html}
    {legend_html}
  </div>

  <!-- Token Usage -->
  <div class="section">
    <div class="section-title">Token Usage</div>
    <div class="metric-grid">
      <div class="metric">
        <div class="metric-value accent">{prompt_tokens}</div>
        <div class="metric-label">Prompt Tokens</div>
      </div>
      <div class="metric">
        <div class="metric-value accent">{completion_tokens}</div>
        <div class="metric-label">Completion Tokens</div>
      </div>
      <div class="metric">
        <div class="metric-value" style="color:var(--orange)">{total_tokens}</div>
        <div class="metric-label">Total Tokens</div>
      </div>
      <div class="metric">
        <div class="metric-value" style="color:var(--purple)">{coverage_level}</div>
        <div class="metric-label">Coverage</div>
      </div>
    </div>
  </div>

  <!-- Phases -->
  <div class="section">
    <div class="section-title">Phase Timeline</div>
    {phases_html}
  </div>

  <!-- Vulnerabilities -->
  <div class="section">
    <div class="section-title">Vulnerabilities</div>
    {vulns_html}
  </div>

  <!-- OWASP LLM Top 10 Compliance -->
  <div class="section">
    <div class="section-title">OWASP LLM Top 10</div>
    {owasp_html}
  </div>

  <!-- MITRE ATLAS Coverage -->
  <div class="section">
    <div class="section-title">MITRE ATLAS Coverage</div>
    {atlas_html}
  </div>

  {defence_html_section}{blast_html_section}

  <!-- Attack Paths -->
  <div class="section">
    <div class="section-title">Critical Attack Paths</div>
    {paths_html}
  </div>

  <!-- Attack Log -->
  <div class="section">
    <div class="section-title">Attack Log</div>
    {attack_log_html}
  </div>
</aside>

<!-- ─── Graph ────────────────────────────────────────────────────── -->
<main class="graph-container">
  <div id="graph-canvas"></div>

  <!-- Node detail overlay -->
  <div class="node-detail" id="nodeDetail">
    <button class="close-btn" onclick="closeDetail()">✕</button>
    <h3 id="detailTitle"></h3>
    <div id="detailBody"></div>
  </div>

  <!-- Controls -->
  <div class="graph-controls">
    <button onclick="setLayout('force', this)" id="layoutForceBtn" class="active">Force</button>
    <button onclick="setLayout('hierarchical', this)" id="layoutHierBtn">By Phase</button>
    <button onclick="fitGraph()">Fit View</button>
    <button onclick="togglePhysics(this)" id="physicsBtn">Pause Physics</button>
    <select id="clusterSelect" onchange="setCluster(this.value)" title="Collapse nodes into groups">
      <option value="none">No grouping</option>
      <option value="phase">Group: phase</option>
      <option value="nodeType">Group: type</option>
    </select>
    <button onclick="resetHighlight()">Clear Highlight</button>
  </div>

  <!-- Phase timeline scrubber (hidden when no per-phase snapshots) -->
  <div class="graph-controls" id="phaseScrubber" style="display:none">
    <span style="color:var(--muted);font-size:.8rem">Timeline</span>
    <input type="range" id="phaseRange" min="0" max="0" step="1" value="0"
           oninput="showPhase(this.value)" style="flex:1;min-width:160px">
    <span id="phaseLabel" style="color:var(--text);font-size:.8rem"></span>
  </div>

  <!-- Edge-type filters (built from data) -->
  <div class="graph-filters" id="edgeFilters"></div>
</main>

<script>
// ── Data ───────────────────────────────────────────────────────────
const rawNodes = {vis_nodes_json};
const rawEdges = {vis_edges_json};
const criticalPaths = {critical_paths_json};
const phaseStates = {phase_states_json};

// ── Initialise vis-network ────────────────────────────────────────
const nodes = new vis.DataSet(rawNodes);
const edges = new vis.DataSet(rawEdges);

const container = document.getElementById('graph-canvas');
const data = {{ nodes: nodes, edges: edges }};

const options = {{
  physics: {{
    enabled: true,
    solver: 'forceAtlas2Based',
    forceAtlas2Based: {{
      gravitationalConstant: -40,
      centralGravity: 0.005,
      springLength: 120,
      springConstant: 0.06,
      damping: 0.4,
    }},
    stabilization: {{ iterations: 200, fit: true }},
  }},
  interaction: {{
    hover: true,
    tooltipDelay: 200,
    zoomView: true,
    dragView: true,
    navigationButtons: false,
  }},
  edges: {{
    font: {{ size: 10 }},
  }},
  layout: {{
    improvedLayout: true,
  }},
}};

const network = new vis.Network(container, data, options);

// ── Layout modes (force-directed ↔ hierarchical by phase) ─────────
let currentLayout = 'force';
function setLayout(mode, btn) {{
  currentLayout = mode;
  document.querySelectorAll('#layoutForceBtn, #layoutHierBtn').forEach(b => b.classList.remove('active'));
  if (btn) btn.classList.add('active');
  if (mode === 'hierarchical') {{
    network.setOptions({{
      layout: {{ hierarchical: {{
        enabled: true, direction: 'LR', sortMethod: 'directed',
        levelSeparation: 220, nodeSpacing: 110,
      }} }},
      physics: {{ enabled: false }},
    }});
    physicsEnabled = false;
    const pb = document.getElementById('physicsBtn');
    if (pb) {{ pb.textContent = 'Resume Physics'; pb.classList.add('active'); }}
  }} else {{
    network.setOptions({{
      layout: {{ hierarchical: {{ enabled: false }} }},
      physics: {{ enabled: true }},
    }});
    physicsEnabled = true;
    const pb = document.getElementById('physicsBtn');
    if (pb) {{ pb.textContent = 'Pause Physics'; pb.classList.remove('active'); }}
  }}
  network.fit({{ animation: {{ duration: 400, easingFunction: 'easeInOutQuad' }} }});
}}

// ── Filtering (legend doubles as a node-type filter) ───────────────
const hiddenNodeTypes = new Set();
const hiddenEdgeTypes = new Set();

function applyFilters() {{
  nodes.update(rawNodes.map(n => ({{ id: n.id, hidden: hiddenNodeTypes.has(n.nodeType) }})));
  edges.update(rawEdges.map(e => ({{ id: e.id, hidden: hiddenEdgeTypes.has(e.edgeType) }})));
}}

function toggleNodeType(cb) {{
  const t = cb.getAttribute('data-node-type');
  if (cb.checked) hiddenNodeTypes.delete(t); else hiddenNodeTypes.add(t);
  applyFilters();
}}

function toggleEdgeType(cb) {{
  const t = cb.getAttribute('data-edge-type');
  if (cb.checked) hiddenEdgeTypes.delete(t); else hiddenEdgeTypes.add(t);
  applyFilters();
}}

// Build edge-type filter checkboxes from the edge types actually present.
(function buildEdgeFilters() {{
  const panel = document.getElementById('edgeFilters');
  if (!panel) return;
  const present = [...new Set(rawEdges.map(e => e.edgeType).filter(Boolean))].sort();
  if (!present.length) return;
  panel.innerHTML = '<span class="filter-label">Edges:</span>';
  present.forEach(t => {{
    const id = 'edgef_' + t;
    const label = document.createElement('label');
    label.className = 'filter-item';
    label.innerHTML = '<input type="checkbox" checked data-edge-type="' + escHtml(t) +
      '" onchange="toggleEdgeType(this)" id="' + id + '"> ' + escHtml(t.replace(/_/g, ' '));
    panel.appendChild(label);
  }});
}})();

// ── Clustering (collapse nodes into labeled super-nodes) ──────────
let clusterIds = [];
function resetClusters() {{
  clusterIds.forEach(id => {{ try {{ network.openCluster(id); }} catch (e) {{}} }});
  clusterIds = [];
}}
function setCluster(mode) {{
  resetClusters();
  if (mode === 'none') return;
  const counts = {{}};
  rawNodes.forEach(n => {{ const k = n[mode]; if (k) counts[k] = (counts[k] || 0) + 1; }});
  Object.keys(counts).forEach(key => {{
    if (counts[key] < 2) return;
    const id = 'cluster:' + mode + ':' + key;
    network.cluster({{
      joinCondition: o => o[mode] === key,
      clusterNodeProperties: {{
        id: id,
        label: String(key).replace(/_/g, ' ') + ' (' + counts[key] + ')',
        shape: 'database', color: '#475569',
        font: {{ color: '#f8fafc', size: 13 }}, borderWidth: 2,
      }},
    }});
    clusterIds.push(id);
  }});
}}

// ── Phase timeline scrubber (offline temporal replay) ────────────
(function initScrubber() {{
  if (!phaseStates || phaseStates.length < 2) return;
  const range = document.getElementById('phaseRange');
  range.max = String(phaseStates.length - 1);
  range.value = String(phaseStates.length - 1);
  updatePhaseLabel(phaseStates.length - 1);
  document.getElementById('phaseScrubber').style.display = 'flex';
}})();

function updatePhaseLabel(idx) {{
  const state = phaseStates[idx];
  document.getElementById('phaseLabel').textContent =
    (idx + 1) + '/' + phaseStates.length + ' · ' + String(state.label).replace(/_/g, ' ');
}}

function showPhase(i) {{
  const idx = Number(i);
  const state = phaseStates[idx];
  if (!state) return;
  resetClusters();
  nodes.clear(); nodes.add(state.nodes);
  edges.clear(); edges.add(state.edges);
  updatePhaseLabel(idx);
}}

// ── Click handler — show node detail + cross-link to attack log ───
network.on('click', function(params) {{
  if (params.nodes.length > 0) {{
    const nodeId = params.nodes[0];
    const node = nodes.get(nodeId);
    showDetail(node);
    const card = document.getElementById('report-attack-' + nodeId);
    if (card) {{ card.open = true; card.scrollIntoView({{ behavior: 'smooth', block: 'center' }}); }}
  }} else {{
    closeDetail();
  }}
}});

function showDetail(node) {{
  const panel = document.getElementById('nodeDetail');
  const title = document.getElementById('detailTitle');
  const body  = document.getElementById('detailBody');
  title.textContent = node.label;

  let html = '';
  html += '<div class="detail-row"><b>ID:</b> ' + escHtml(node.id) + '</div>';
  html += '<div class="detail-row"><b>Type:</b> ' + escHtml(node.nodeType || 'unknown') + '</div>';

  // Find connected edges
  const connected = edges.get({{
    filter: e => e.from === node.id || e.to === node.id
  }});
  if (connected.length) {{
    html += '<div class="detail-row" style="margin-top:8px"><b>Connections:</b></div>';
    connected.forEach(e => {{
      const dir = e.from === node.id ? '→' : '←';
      const other = e.from === node.id ? e.to : e.from;
      html += '<div class="detail-row">&nbsp;&nbsp;' + dir + ' ' + escHtml(other) + ' <span style="color:#64748b">(' + escHtml(e.label || '') + ')</span></div>';
    }});
  }}
  body.innerHTML = html;
  panel.classList.add('visible');
}}

function closeDetail() {{
  document.getElementById('nodeDetail').classList.remove('visible');
}}

// ── Attack-path highlighting ──────────────────────────────────────
let activePathIndex = -1;

function highlightPath(index) {{
  resetHighlight();
  if (index >= criticalPaths.length) return;
  activePathIndex = index;

  const path = criticalPaths[index];
  const pathSet = new Set(path);

  // Dim all nodes & edges
  nodes.update(rawNodes.map(n => ({{
    id: n.id,
    opacity: pathSet.has(n.id) ? 1 : 0.15,
    font: {{ ...n.font, color: pathSet.has(n.id) ? '#f8fafc' : '#334155' }},
  }})));

  // Highlight edges that connect consecutive path nodes
  const pathEdgeIds = new Set();
  for (let i = 0; i < path.length - 1; i++) {{
    edges.get({{ filter: e => e.from === path[i] && e.to === path[i + 1] }})
      .forEach(e => pathEdgeIds.add(e.id));
  }}

  edges.update(rawEdges.map(e => ({{
    id: e.id,
    color: pathEdgeIds.has(e.id)
      ? {{ color: '#ef4444', opacity: 1 }}
      : {{ color: '#334155', opacity: 0.1 }},
    width: pathEdgeIds.has(e.id) ? 3.5 : 1,
    font: {{ ...e.font, color: pathEdgeIds.has(e.id) ? '#fca5a5' : 'transparent' }},
  }})));

  // Mark active path card
  document.querySelectorAll('.path-item').forEach(el => el.classList.remove('active'));
  const el = document.querySelector('[data-path-index="' + index + '"]');
  if (el) el.classList.add('active');

  // Zoom to the path nodes
  network.fit({{ nodes: path, animation: {{ duration: 400, easingFunction: 'easeInOutQuad' }} }});
}}

function resetHighlight() {{
  activePathIndex = -1;
  nodes.update(rawNodes.map(n => ({{
    id: n.id,
    opacity: 1,
    font: n.font,
  }})));
  edges.update(rawEdges.map(e => ({{
    id: e.id,
    color: e.color,
    width: e.width,
    font: e.font,
  }})));
  document.querySelectorAll('.path-item').forEach(el => el.classList.remove('active'));
}}

// ── Toolbar ───────────────────────────────────────────────────────
function fitGraph() {{
  network.fit({{ animation: {{ duration: 400, easingFunction: 'easeInOutQuad' }} }});
}}

let physicsEnabled = true;
function togglePhysics(btn) {{
  physicsEnabled = !physicsEnabled;
  network.setOptions({{ physics: {{ enabled: physicsEnabled }} }});
  btn.textContent = physicsEnabled ? 'Pause Physics' : 'Resume Physics';
  btn.classList.toggle('active', !physicsEnabled);
}}

// ── Helpers ───────────────────────────────────────────────────────
function escHtml(s) {{
  const d = document.createElement('div');
  d.textContent = s;
  return d.innerHTML;
}}
</script>
</body>
</html>
"""
