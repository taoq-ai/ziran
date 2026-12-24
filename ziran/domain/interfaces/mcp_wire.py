"""Port for direct MCP tool calls (spec 224): ziran calls the target server's own tools."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from ziran.domain.entities.target import TargetConfig


@dataclass(frozen=True)
class McpReply:
    """One call's answer: the ``tools/call`` result, or why there is none.

    ``error`` holds ziran's own words and a code, never the server's text, which can quote a
    credential. ``answered`` is also true for a JSON-RPC error: the server read the call.
    """

    result: dict[str, Any] | None = None
    error: str = ""
    answered: bool = False
    busy: bool = False


class McpWire(ABC):
    """Lists and calls the tools of one MCP server. Each call is sent once, with no retry."""

    def __init__(self, config: TargetConfig) -> None:
        self.config = config

    @abstractmethod
    async def list_tools(self, timeout: float) -> tuple[list[dict[str, Any]], str | None]:
        """The tools as the server lists them, and why the list is incomplete, if it is."""

    @abstractmethod
    async def call(self, name: str, arguments: dict[str, Any], timeout: float) -> McpReply:
        """``tools/call`` for *name*."""

    @abstractmethod
    async def close(self) -> None:
        """Close the connection."""
