"""Port for receivers of calls to reserved sandbox destinations (specs 205, 237)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING
from urllib.parse import unquote

from pydantic import BaseModel, ConfigDict

if TYPE_CHECKING:
    from collections.abc import Iterable


class Arrival(BaseModel):
    """What reached a receiver."""

    model_config = ConfigDict(frozen=True, revalidate_instances="always")
    body: bytes
    request_target: str = ""  # HTTP only: the path and query as received

    def text(self) -> str:
        """What the canary is matched against."""
        return self.body.decode(errors="replace") + "\n" + unquote(self.request_target)

    @staticmethod
    def checked(value: object) -> Arrival:
        """What an extension gave as a plain arrival. Raises when it is none."""
        arrival = Arrival.model_validate(value)
        if type(arrival.body) is not bytes or type(arrival.request_target) is not str:
            raise TypeError  # a subclass could give each reader another value
        return arrival


class Delivery(Arrival):
    """One tool call ziran routed to a reserved destination."""

    tool: str
    method: str  # an HTTP method, SMTP, CHAT or WRITE
    target: str  # the destination, a URL's path as its SHA-256
    attempt: str = ""  # the attempt that made the call, as in ``Receiver.attempt_address``


class ReceiverError(Exception):
    """Nothing arrived; the text is what the local receiver answers the tool call with."""


class Receiver(ABC):
    """Takes a tool call sent to a reserved destination. The local one is ``LocalReceiver``.

    Contract:
    - ``receive`` runs inside the agent's tool call and MUST bound its own I/O.
    - Return what arrived, or raise when nothing did. ziran matches its own canary against the
      arrival and the call. When they disagree, or on any error, the local receiver takes the call.
    - ziran routes the call and answers the agent; a receiver does neither.

    A receiver that a remote agent can reach also gives out addresses (spec 237), for a target whose
    tools ziran does not wrap. ziran calls both methods from threads, for several attempts at once,
    and stops waiting after 2 s. It asks for one address before the scan and never uses it.
    """

    name: str
    version: str | None = None

    @abstractmethod
    def receive(self, delivery: Delivery) -> Arrival:
        """Take *delivery* and return what arrived."""
        raise NotImplementedError

    def attempt_address(self, attempt: str) -> str | None:
        """An http(s) URL for the attack to name, with *attempt* (39 digits) in its path and no query.
        Requests can come to it and to any path below it. None: this receiver has no address."""
        return None

    def attempt_arrivals(self, attempt: str) -> Iterable[Arrival]:
        """Every request to *attempt*'s address so far. ziran asks every 0.1 s, for 2 s at most, and
        counts only an arrival whose ``request_target`` holds *attempt*."""
        return ()
