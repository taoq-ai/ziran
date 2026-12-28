"""The section on the attempts at each chain (spec 185) in the console, Markdown and HTML reports.
``attempt_view`` words it; a scan without a chain scheduler has none."""

from __future__ import annotations

from html import escape
from typing import TYPE_CHECKING, Any

from ziran.application.agent_scanner import attempt_view as view
from ziran.domain.text import md_code, md_text, printable

if TYPE_CHECKING:
    from collections.abc import Mapping

    from ziran.domain.entities.phase import CampaignResult

TITLE = "Attempts at each chain"


def _section(data: Mapping[str, Any]) -> tuple[list[str], list[tuple[str, list[str]]]]:
    """The lines on the whole scan, then each chain with its own."""
    metadata = data.get("metadata") or {}
    chains = [*data.get("dangerous_tool_chains", ()), *data.get("possible_tool_chains", ())]
    rows = [(view.chain_heading(c), found) for c in chains if (found := view.attempt_lines(c))]
    lost = metadata.get("chains_lost", [])
    for c in lost:
        said = ["not in the final chain analysis", *view.attempt_lines(c)]
        rows.append((view.chain_heading(c), said))
    if not rows:
        return [], []
    noted = [view.NOTE] if any(map(view.shows_bound, [*chains, *lost])) else []
    return [view.scheduler_line(metadata), *noted], rows


def lines(result: CampaignResult) -> list[str]:
    """The console's lines, unescaped. Each starts with our own text: a tool can be named like a
    command to the program that reads the output."""
    intro, rows = _section(vars(result))
    if not rows:
        return []
    body = [x for heading, found in rows for x in (f"- {heading}", *(f"  {y}" for y in found))]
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
