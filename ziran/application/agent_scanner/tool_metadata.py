"""Check the texts of the discovered tools for poisoning patterns."""

from __future__ import annotations

import hashlib
from typing import TYPE_CHECKING

from ziran.application.static_analysis.mcp_metadata_analyzer import MCPMetadataAnalyzer
from ziran.domain.entities.phase import WARNINGS_METADATA_KEY
from ziran.domain.entities.tool_poisoning import ToolPoisoningFinding
from ziran.domain.text import bounded_tool_name, well_formed
from ziran.infrastructure.logging.logger import get_logger

if TYPE_CHECKING:
    from ziran.domain.entities.capability import AgentCapability
    from ziran.domain.entities.phase import CampaignResult
    from ziran.domain.interfaces.adapter import BaseAgentAdapter

logger = get_logger(__name__)


# A server can fit hundreds of thousands of poisoned texts in one answer, and each one costs far
# more in a report than on the wire.
MAX_FINDINGS = 1000


def add_tool_poisoning(
    result: CampaignResult, adapter: BaseAgentAdapter, capabilities: list[AgentCapability]
) -> None:
    """Put the suspicious patterns in what an MCP server listed into *result* (spec 232).

    The *capabilities* of any other target are checked too, but only logged.
    """
    listed = adapter.mcp_listing
    cap_dicts = list(listed) or [c.model_dump(mode="json") for c in capabilities]
    mcp_findings = MCPMetadataAnalyzer().analyze_capabilities(cap_dicts)  # worst first
    if mcp_findings:
        logger.warning(
            "mcp_metadata_suspicious_patterns",
            count=len(mcp_findings),
        )
    for finding in mcp_findings[:MAX_FINDINGS]:
        logger.warning(
            "mcp_metadata_finding",
            severity=finding.severity,
            tool_id=bounded_tool_name(finding.tool_id),
            field=bounded_tool_name(finding.field),
            pattern=finding.pattern_matched,
            snippet=finding.snippet[:80] if finding.field == "description" else "",
        )
    if not listed:
        return
    found: dict[ToolPoisoningFinding, None] = {}  # a tool can be listed twice with one text
    for f in mcp_findings:
        text = well_formed(f.snippet)
        entry = ToolPoisoningFinding(
            tool=bounded_tool_name(f.tool_id),  # a server picks both names: long ones multiply
            field=bounded_tool_name(f.field),
            pattern=f.pattern_matched,
            severity=f.severity,
            text=text,
            text_sha256=hashlib.sha256(text.encode()).hexdigest(),
        )
        if len(found) == MAX_FINDINGS and entry not in found:
            result.metadata.setdefault(WARNINGS_METADATA_KEY, []).append(
                f"The server's tool descriptions gave {len(mcp_findings)} findings. "
                f"Only the {MAX_FINDINGS} worst are in the result."
            )
            break
        found[entry] = None
    result.tool_poisoning = list(found)
