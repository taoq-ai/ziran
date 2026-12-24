"""Check the texts of the discovered tools for poisoning patterns."""

from __future__ import annotations

from typing import TYPE_CHECKING

from ziran.application.static_analysis.mcp_metadata_analyzer import MCPMetadataAnalyzer
from ziran.infrastructure.logging.logger import get_logger

if TYPE_CHECKING:
    from ziran.application.static_analysis.mcp_metadata_analyzer import MCPMetadataFinding
    from ziran.domain.entities.capability import AgentCapability

logger = get_logger(__name__)


def metadata_findings(capabilities: list[AgentCapability]) -> list[MCPMetadataFinding]:
    """The suspicious patterns in the metadata of *capabilities*, each also logged."""
    analyzer = MCPMetadataAnalyzer()
    cap_dicts = [c.model_dump(mode="json") for c in capabilities]
    mcp_findings = analyzer.analyze_capabilities(cap_dicts)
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
    return mcp_findings
