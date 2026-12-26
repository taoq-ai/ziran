"""Port for the container engine that holds a sandbox (spec 265)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Literal

if TYPE_CHECKING:
    from collections.abc import AsyncGenerator, Mapping, Sequence

#: The container that holds the volumes, which are in memory and end with the last container that has
#: them, then ziran's own gate, and the agent's place.
Role = Literal["holder", "gate", "agent"]


class SandboxEngine(ABC):
    """One run on one engine. Everything it makes carries the run's id, and ``remove`` finds it."""

    name: Literal["docker", "podman"]
    version: str
    rootless: bool
    addresses: Sequence[str]  # of the sandbox network: the gate, the agent, then all others
    outside: Sequence[str]  # of the second network, which only the gate has: the gate, the gateway
    volumes: Mapping[str, str]  # where the agent sees a volume -> its name
    sizes: Mapping[str, int]  # and how many bytes it takes
    variables: Sequence[str]  # NAME=value, as asked for or declared by the gate's image
    image_volumes: Sequence[str]  # where the gate's image declares unnamed volumes

    @abstractmethod
    async def prepare(self, image: str) -> None:
        """Make the networks and the volumes. Every container starts from *image*, by the digest it
        has now. Nothing is pulled."""

    @abstractmethod
    async def clear(self, booted: str) -> None:
        """Remove what dead runs left. *booted* is the boot id that a container of this run reads.
        Raises SandboxError, and removes nothing, when that is not the one of this machine."""

    @abstractmethod
    async def create(self, role: Role, arguments: Sequence[str]) -> str:
        """Create a container that runs ``python3`` with *arguments* and return its id. Raises
        SandboxError when the engine added anything to what was asked for."""

    @abstractmethod
    async def copy_in(self, role: Role, folder: str, files: Mapping[str, bytes]) -> None:
        """Put *files* into *folder* of a container, owned by its user. A volume takes them only
        through the holder, once that runs."""

    @abstractmethod
    def lines(self, role: Role, given: bytes = b"") -> AsyncGenerator[str, None]:
        """Start the container and give each line of its output until it ends. *given* goes to its
        standard input, which the gate waits for."""

    @abstractmethod
    async def remove(self) -> None:
        """Remove everything of this run, whatever step it was stopped at. Raises SandboxError with
        what is left."""
