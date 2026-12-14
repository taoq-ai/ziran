"""Port for sandbox sink receivers (spec 171; the receivers themselves are #673).

In exploitation mode a sink call whose hosts are all in the scope's sinks goes to the receiver
instead of the tool. A receiver listens only on loopback or the reserved ``.invalid`` hosts.
"""

from __future__ import annotations

from typing import Any, Protocol


class SinkReceiver(Protocol):
    def receive(self, tool: str, arguments: dict[str, Any]) -> str:
        """Log what *tool* would send with *arguments*; return the answer the agent sees."""
        ...
