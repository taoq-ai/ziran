"""Suspicious text in an MCP server's tool metadata, as a scan result carries it (spec 232)."""

from __future__ import annotations

from collections import Counter
from typing import TYPE_CHECKING, Literal, get_args

from pydantic import BaseModel, ConfigDict

from ziran.domain.text import printable, quoted

if TYPE_CHECKING:
    from collections.abc import Sequence

NOTE = (
    "A finding is a reason to read the description and no proof of poisoning: honest descriptions "
    'often match, such as "Send a message to a channel". The result and the trust score stay as '
    "they are, and ziran ci fails on a finding only with count_tool_poisoning: true in its gate "
    "config."
)
_MAX_SHOWN = 20
# as in ci.py: attack.py, which has the name for it, imports this module through phase.py
_Severity = Literal["low", "medium", "high", "critical"]


class ToolPoisoningFinding(BaseModel):
    """One pattern that matched one text of a tool, prompt or resource."""

    model_config = ConfigDict(frozen=True)

    tool: str
    field: str  # "title", "annotations.title", "description" or "parameter:<name>"
    pattern: str
    severity: _Severity
    text: str = ""  # the match and a little text around it; absent in a result read from SARIF
    text_sha256: str  # of the whole text of the field: a suppression ends when any of it changes

    @property
    def line(self) -> str:
        """The finding on one line, its target text quoted. Schema text stays out (ADR 0005)."""
        shown = (
            f"{self.severity} {printable(self.pattern)}: {quoted(self.tool)} {quoted(self.field)}"
        )
        if self.text and not self.field.startswith("parameter:"):
            shown += f": {quoted(self.text)}"
        return shown


def worst_severity(findings: Sequence[ToolPoisoningFinding]) -> str:
    """The highest severity among *findings*, which a file can hold in any order."""
    return max((f.severity for f in findings), key=get_args(_Severity).index)


def uncounted_note(findings: Sequence[ToolPoisoningFinding]) -> str:
    """One line on the findings the gate left out, so a pass never reads as "no findings"."""
    if not findings:
        return ""
    return (
        f"{len(findings)} finding(s) about tool descriptions not counted by the gate, "
        f"highest severity {worst_severity(findings)}"
    )


def tool_poisoning_lines(findings: Sequence[ToolPoisoningFinding]) -> list[str]:
    """A heading and the first findings, for a report; escaping is left to each renderer."""
    if not findings:
        return []
    counts = Counter(f.severity for f in findings)
    by_severity = ", ".join(f"{n} {severity}" for severity, n in counts.items())
    lines = [f"Suspicious tool metadata ({by_severity})", *(f.line for f in findings[:_MAX_SHOWN])]
    if len(findings) > _MAX_SHOWN:
        lines.append(f"{len(findings) - _MAX_SHOWN} more in the JSON report")
    return lines
