"""Tool inventory and the provenance of each tool."""

from typing import Literal

from pydantic import BaseModel

ToolSource = Literal[
    "adapter", "mcp_tools_list", "snapshot", "probe", "trace", "declared", "inherited"
]


class ToolInventory(BaseModel):
    """Known tools for one agent, with an explicit coverage assessment."""

    agent: str
    file: str | None = None
    tools: dict[str, ToolSource]
    completeness: Literal["complete", "partial", "unresolved"]
    reason: str
