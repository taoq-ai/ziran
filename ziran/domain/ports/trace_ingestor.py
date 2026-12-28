"""Port for ingesting production traces into TraceSession objects."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from pathlib import Path

    from ziran.domain.entities.trace import ExportReading, TraceSession


class ExportError(ValueError):
    """A trace export that cannot be read, in ziran's words: no content of the file."""


class TraceIngestor(ABC):
    """Port for ingesting production traces."""

    #: What the last file read skipped or cut; None when the ingestor does not say.
    reading: ExportReading | None = None
    #: Stop a file read at the size bounds. Set when the file is evidence: its content is hostile.
    bounded: bool = False

    @abstractmethod
    async def ingest(self, source: Path | str, **kwargs: Any) -> list[TraceSession]:
        """Ingest traces from a file or remote source."""
        raise NotImplementedError
