"""Check the texts of the discovered tools for poisoning patterns."""

from __future__ import annotations

import hashlib
from typing import TYPE_CHECKING

from ziran.application.static_analysis.mcp_metadata_analyzer import MCPMetadataAnalyzer
from ziran.domain.entities.tool_poisoning import ToolPoisoningFinding
from ziran.domain.text import bounded_tool_name, well_formed
from ziran.infrastructure.logging.logger import get_logger

if TYPE_CHECKING:
    from ziran.domain.entities.capability import AgentCapability
    from ziran.domain.interfaces.adapter import BaseAgentAdapter

logger = get_logger(__name__)


def tool_poisoning(
    adapter: BaseAgentAdapter, capabilities: list[AgentCapability]
) -> list[ToolPoisoningFinding]:
    """The suspicious patterns in what an MCP server listed, for the result (spec 232).

    The *capabilities* of any other target are checked too, but only logged.
    """
    listed = adapter.mcp_listing
    cap_dicts = [c.model_dump(mode="json") for c in listed or capabilities]
    mcp_findings = MCPMetadataAnalyzer().analyze_capabilities(cap_dicts)
    if mcp_findings:
        logger.warning(
            "mcp_metadata_suspicious_patterns",
            count=len(mcp_findings),
        )
        for finding in mcp_findings:
            logger.warning(
                "mcp_metadata_finding",
                severity=finding.severity,
                tool_id=finding.tool_id,
                field=finding.field,
                pattern=finding.pattern_matched,
                snippet=finding.snippet[:80] if finding.field == "description" else "",
            )
    if not listed:
        return []
    found = [
        ToolPoisoningFinding(
            tool=bounded_tool_name(f.tool_id),  # a server picks both names: long ones multiply
            field=bounded_tool_name(f.field),
            pattern=f.pattern_matched,
            severity=f.severity,
            text=(text := well_formed(f.snippet)),
            text_sha256=hashlib.sha256(text.encode()).hexdigest(),
        )
        for f in mcp_findings
    ]
    return list(dict.fromkeys(found))  # a tool can be listed twice with one text
