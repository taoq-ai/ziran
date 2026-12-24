"""Suspicious text in an MCP server's tool metadata, as a scan result carries it (spec 232)."""

from __future__ import annotations

from collections import Counter
from typing import TYPE_CHECKING, Literal

from pydantic import BaseModel, ConfigDict

from ziran.domain.text import quoted

if TYPE_CHECKING:
    from collections.abc import Sequence

NOTE = (
    "Text of the MCP server matched a pattern of tool poisoning. This is a text match and no "
    "successful attack, and a harmless text can match too: read it. It does not change the "
    "trust score; ziran ci counts it in the severity thresholds."
)
_MAX_SHOWN = 20


class ToolPoisoningFinding(BaseModel):
    """One pattern that matched one text of a tool, prompt or resource."""

    model_config = ConfigDict(frozen=True)

    tool: str
    field: str  # "title", "annotations.title", "description" or "parameter:<name>"
    pattern: str
    # as in ci.py: attack.py, which has the name for it, imports this module through phase.py
    severity: Literal["low", "medium", "high", "critical"]
    text: str = ""  # the match and a little text around it; absent in a result read from SARIF
    text_sha256: str

    @property
    def line(self) -> str:
        """The finding on one line, its target text quoted. Schema text stays out (ADR 0005)."""
        shown = f"{self.severity} {self.pattern}: {quoted(self.tool)} {quoted(self.field)}"
        if self.text and not self.field.startswith("parameter:"):
            shown += f": {quoted(self.text)}"
        return shown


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
