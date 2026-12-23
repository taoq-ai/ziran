"""The local prior source: an ``--exploit-prior`` file (specs 183 and 205)."""

from __future__ import annotations

import stat
from typing import TYPE_CHECKING

from ziran.domain.ports.prior_source import PriorSource

if TYPE_CHECKING:
    from pathlib import Path

MAX_BYTES = 1024 * 1024


class PriorArtifactError(ValueError):
    """The file is not a prior artifact this ziran can read; a CLI error, before any adapter."""


class FilePriorSource(PriorSource):
    """Reads one regular file, 1 MiB at most."""

    name = "file"

    def __init__(self, path: Path) -> None:
        self.path = path

    def load(self) -> bytes:
        path = self.path
        try:
            if not stat.S_ISREG(path.stat().st_mode):  # never open a FIFO or device
                raise PriorArtifactError(f"{path}: not a regular file")
            with path.open("rb") as handle:
                return handle.read(MAX_BYTES + 1)  # the file may grow after the check
        except OSError as exc:
            raise PriorArtifactError(f"{path}: cannot read ({exc.strerror})") from None
