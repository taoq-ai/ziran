"""The local prior source: an ``--exploit-prior`` file (specs 183 and 205)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from ziran.application.calibration.inputs import InputError, regular_file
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
        try:
            with regular_file(self.path, follow=True) as handle:
                return handle.read(MAX_BYTES + 1)
        except InputError as exc:
            raise PriorArtifactError(f"{self.path}: {exc}") from None
