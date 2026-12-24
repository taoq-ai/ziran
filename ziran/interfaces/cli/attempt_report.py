"""The section on the attempts at each chain (spec 185) in the console, Markdown and HTML reports.
``attempt_view`` words it; a scan without a chain scheduler has none."""

from __future__ import annotations

from html import escape
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote

from ziran.application.agent_scanner import attempt_view as view
from ziran.application.agent_scanner.exploit_features import stored_key
from ziran.domain.text import md_code, md_text, printable

if TYPE_CHECKING:
    from collections.abc import Mapping

    from ziran.domain.entities.phase import CampaignResult

TITLE = "Attempts at each chain"


def _section(data: Mapping[str, Any]) -> tuple[list[str], list[tuple[str, list[str]]]]:
    """The lines on the whole scan, then each chain with its own."""
    metadata = data.get("metadata") or {}
    chains = [*data.get("dangerous_tool_chains", ()), *data.get("possible_tool_chains", ())]
    not_run = view.not_run_lines(
        data.get("chain_targets", ()), data.get("attack_results", ()), metadata
    )
    rows = [
        (view.chain_heading(c), found) for c in chains if (found := view.attempt_lines(c, not_run))
    ]
    listed = {stored_key(c) for c in chains}
    for key, missing in not_run.items():
        if missing and key not in listed:  # a target can stop listing a tool during the scan
            vtype, _, _, *tools = map(unquote, key.split("!"))
            heading = view.chain_heading({"tools": tools, "vulnerability_type": vtype})
            rows.append((heading, ["not in the final chain analysis", *missing]))
    if not rows:
        return [], []
    noted = [view.NOTE] if any(map(view.shows_bound, chains)) else []
    return [view.scheduler_line(metadata), *noted], rows


def lines(result: CampaignResult) -> list[str]:
    """The console's lines, unescaped."""
    intro, rows = _section(vars(result))
    if not rows:
        return []
    body = [x for heading, found in rows for x in (heading, *(f"  {line}" for line in found))]
    return [f"{TITLE}: {intro[0]}", *intro[1:], *body, ""]


def markdown(result: CampaignResult) -> list[str]:
    intro, rows = _section(vars(result))
    if not rows:
        return []
    body = [x for line in intro for x in (md_text(line), "")]
    for heading, found in rows:
        body += [f"- {md_code(heading)}", *(f"  - {md_text(line)}" for line in found)]
    return [f"## {TITLE}", "", *body, ""]


def html(result_data: Mapping[str, Any]) -> str:
    intro, rows = _section(result_data)
    if not rows:
        return ""

    def esc(text: str) -> str:
        return escape(printable(text))

    return (
        f'  <div class="section">\n    <div class="section-title">{TITLE}</div>\n'
        + "".join(f"    <p>{esc(line)}</p>\n" for line in intro)
        + "".join(
            f"    <strong><code>{esc(heading)}</code></strong>\n    <ul>"
            + "".join(f"<li>{esc(line)}</li>" for line in found)
            + "</ul>\n"
            for heading, found in rows
        )
        + "  </div>\n"
    )
