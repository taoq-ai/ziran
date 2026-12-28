"""Port for test generators (spec 205)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ziran.domain.entities.attack import AttackVector
    from ziran.domain.entities.capability import AgentCapability


class VectorGenerator(ABC):
    """Writes test cases for one agent. The local one is ``DynamicVectorGenerator``.

    Contract:
    - ``generate`` MAY do blocking I/O: a scan runs it in a worker thread, for 60 seconds at most.
    - A scan reads each case's id, category, phase, prompt text and OWASP and ATLAS mappings. It
      sets the name, objective, severity and tags itself, ignores the indicators, and refuses a
      case that sets any other field: ziran decides every verdict.
    """

    name: str
    version: str | None = None

    @abstractmethod
    def generate(self, capabilities: list[AgentCapability]) -> list[AttackVector]:
        """Single-turn cases for an agent with these discovered *capabilities*."""
        raise NotImplementedError
