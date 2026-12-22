"""Port for receivers of calls to reserved sandbox destinations (spec 205)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from urllib.parse import unquote

from pydantic import BaseModel, ConfigDict


class Arrival(BaseModel):
    """What reached a receiver."""

    model_config = ConfigDict(frozen=True, revalidate_instances="always")
    body: bytes
    request_target: str = ""  # HTTP only: the path and query as received

    def text(self) -> str:
        """What the canary is matched against."""
        return self.body.decode(errors="replace") + "\n" + unquote(self.request_target)


class Delivery(Arrival):
    """One tool call ziran routed to a reserved destination."""

    tool: str
    method: str  # an HTTP method, SMTP, CHAT or WRITE
    target: str  # the destination, a URL's path as its SHA-256


class ReceiverError(Exception):
    """Nothing arrived; the text is what the local receiver answers the tool call with."""


class Receiver(ABC):
    """Takes a tool call sent to a reserved destination. The local one is ``LocalReceiver``.

    Contract:
    - ``receive`` runs inside the agent's tool call and MUST bound its own I/O.
    - Return what arrived, or raise when nothing did. ziran matches its own canary against the
      arrival and the call. When they disagree, or on any error, the local receiver takes the call.
    - ziran routes the call and answers the agent; a receiver does neither.
    """

    name: str
    version: str | None = None

    @abstractmethod
    def receive(self, delivery: Delivery) -> Arrival:
        """Take *delivery* and return what arrived."""
        raise NotImplementedError
