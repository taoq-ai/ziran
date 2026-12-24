"""Direct testing of an MCP server: ziran calls its tools with hostile arguments (spec 224)."""

from ziran.application.mcp_direct.probe import mcp_wire, report_notes, run_mcp_probe

__all__ = ["mcp_wire", "report_notes", "run_mcp_probe"]
