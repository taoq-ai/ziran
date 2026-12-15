"""Ports, hops and observations of the chain flow view (spec 181)."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from ziran.domain.entities.capability import Tier
from ziran.domain.entities.chain_fact import Authority, DemotionReason

PortStatus = Literal["yes", "no", "unknown"]
Capacity = Literal["bounded", "text"]
PortSource = Literal[
    "schema",
    "framework",
    "alias_table",
    "scope",
    "guard",
    "override",
    "loop_default",
    "observed_call",
    "unknown",
]
PortKind = Literal["destination", "payload", "code", "path", "other"]
Relation = Literal["out", "fill", "invoke", "handoff", "return", "write", "read"]
HopKind = Literal["out_port", "in_port", "invoke", "handoff", "return", "state_write", "state_read"]
Basis = Literal["inferred", "observed"]
_FROZEN = ConfigDict(frozen=True)


class InPort(BaseModel):
    """One argument of a binding: can the model fill it, and who said so."""

    model_config = _FROZEN

    name: str  # JSON pointer ("/to", "/mail/body"); "" without a schema; "*" for a remainder
    kind: PortKind
    controllable: PortStatus
    capacity: Capacity
    source: PortSource
    authority: Authority
    detail: str = ""  # a rule id or field name, never a value
    reason: DemotionReason | None = None


class OutPort(BaseModel):
    """One result channel of a binding: can the model read it, and who said so."""

    model_config = _FROZEN

    name: str = "result"
    observable: PortStatus
    capacity: Capacity
    source: PortSource
    authority: Authority
    detail: str = ""
    reason: DemotionReason | None = None


class FlowHop(BaseModel):
    """One step of a chain's witness."""

    model_config = _FROZEN

    key: str
    kind: HopKind
    node: str  # masked knowledge-graph id of the hop's binding, agent or channel
    owner: str
    port: str | None = None
    port_kind: PortKind | None = None
    status: PortStatus
    capacity: Capacity
    basis: Basis = "inferred"
    source: PortSource
    authority: Authority
    strength: Tier
    reason: DemotionReason | None = None


class FlowEdge(BaseModel):
    """One view edge, as the search and a cut see it."""

    model_config = _FROZEN

    key: str
    rel: Relation
    tail: tuple[str, ...]
    head: tuple[str, ...]
    strength: Tier
    reason: DemotionReason | None = None


class FlowPair(BaseModel):
    """A source and a sink binding joined by a flow path."""

    model_config = _FROZEN

    source: tuple[str, ...]
    sink: tuple[str, ...]
    strength: Tier


class FlowObservation(BaseModel):
    """A linked record that a hop was seen to carry data, for one snapshot of its tools."""

    model_config = _FROZEN

    version: Literal[1] = 1
    hop_key: str
    snapshot: tuple[str, ...]  # summary fingerprints of the tools at the hop's ends
    outcome: Literal["transferred", "blocked"]
    linked_by: Literal["model", "harness"]
    provenance: str = Field(max_length=128)  # an opaque attempt or marker id
    occurrence: int | None = None


class FlowObservationError(ValueError):
    """An observation for a hop the view does not hold, or without provenance."""

    def __init__(self, reason: Literal["unknown_hop", "missing_provenance"]) -> None:
        super().__init__(reason)
        self.reason = reason
