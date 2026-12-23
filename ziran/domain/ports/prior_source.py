"""Port for exploit-prior sources (specs 183 and 205)."""

from __future__ import annotations

from abc import ABC, abstractmethod


class PriorSource(ABC):
    """Supplies one exploit-prior artifact. The local one is ``FilePriorSource``.

    Contract:
    - ``load`` runs once, before the campaign. It bounds its own I/O.
    - ziran parses the bytes as it parses an ``--exploit-prior`` file. The prior orders chains and
      is shown on them; it never changes a finding.
    """

    name: str
    version: str | None = None

    @abstractmethod
    def load(self) -> bytes:
        """The artifact's JSON, 1 MiB at most."""
        raise NotImplementedError
