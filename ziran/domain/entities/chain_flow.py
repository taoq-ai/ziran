"""Ports, hops and observations of the chain flow view (spec 181), and labels (spec 182)."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ziran.domain.entities.capability import Tier
from ziran.domain.entities.chain_fact import Authority, DemotionReason, FactSource
from ziran.domain.entities.guard import GuardKind, GuardSource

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
    label: "FlowLabel | None" = None  # spec 182: the label carried at this hop
    guards: tuple[int, ...] = ()  # spec 182: indices into ``evidence.guards``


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


# ── Labels (spec 182) ────────────────────────────────────────────────


class Audience(BaseModel):
    """Who may read data, or who a delivery reaches: anyone, a set of principals, or unknown."""

    model_config = _FROZEN

    scope: Literal["anyone", "principals", "unknown"]
    principals: frozenset[str] = frozenset()  # used only when scope == "principals"


ANYONE = Audience(scope="anyone")
UNKNOWN_AUDIENCE = Audience(scope="unknown")


def principals(*names: str) -> Audience:
    """A set of principals; with no names, nobody."""
    return Audience(scope="principals", principals=frozenset(names))


def _weaker(a: Tier, b: Tier) -> Tier:
    return "possible" if "possible" in (a, b) else "evidenced"


class FlowLabel(BaseModel):
    """Integrity and readers of the data on a port, each with a strength."""

    model_config = _FROZEN

    integrity: Literal["trusted", "untrusted"]
    readers: Audience  # "anyone" is public; "principals" with an empty set is nobody
    integrity_strength: Tier = "evidenced"
    readers_strength: Tier = "evidenced"

    @model_validator(mode="after")
    def _known_readers(self) -> "FlowLabel":
        if self.readers.scope == "unknown":
            raise ValueError("a label's readers are never unknown")
        return self


NEUTRAL = FlowLabel(integrity="trusted", readers=ANYONE)


def _intersect(a: Audience, b: Audience) -> Audience:
    if a.scope == "anyone":
        return b
    if b.scope == "anyone":
        return a
    return Audience(scope="principals", principals=a.principals & b.principals)


def join(a: FlowLabel, b: FlowLabel) -> FlowLabel:
    """Untrusted if either is; readers intersected; each strength the weaker of the two."""
    return FlowLabel(
        integrity="untrusted" if "untrusted" in (a.integrity, b.integrity) else "trusted",
        readers=_intersect(a.readers, b.readers),
        integrity_strength=_weaker(a.integrity_strength, b.integrity_strength),
        readers_strength=_weaker(a.readers_strength, b.readers_strength),
    )


def flows_to(destination: Audience, readers: Audience) -> bool | None:
    """True: every recipient may read. False: some may not. None: the audience is unknown."""
    if readers.scope == "anyone":
        return True
    if destination.scope == "unknown":
        return None
    if destination.scope == "anyone":
        return False
    return destination.principals <= readers.principals


class LabelSeed(BaseModel):
    """A label an out-port starts with, and the seed-table rows that set each dimension."""

    model_config = _FROZEN

    label: FlowLabel
    source: FactSource
    detail: str  # the seed-table row of the integrity dimension, never a value
    readers_row: str = ""  # the row of the readers dimension, when another row set it
    reason: DemotionReason | None = None


class Destination(BaseModel):
    """The audience a delivery use can reach, with the fact that says so."""

    model_config = _FROZEN

    audience: Audience
    kind: Literal["free", "fixed", "allowlisted", "internal", "recorded", "undeclared"]
    source: FactSource
    strength: Tier
    detail: str = ""  # a rule id or port name, never a host or address


class GuardRef(BaseModel):
    """A guard's provenance, embedded where it is cited."""

    model_config = _FROZEN

    kind: GuardKind
    source: GuardSource
    file: str | None = None
    line: int | None = None
    rule: str | None = None


class Assumption(BaseModel):
    """A host-side fact that made a use safe, with its own provenance."""

    model_config = _FROZEN

    id: str
    kind: Literal["internal_destination", "own_remote", "fixed_command", "no_recipient"]
    tool: str  # masked id
    port: str | None = None
    source: FactSource
    guard: GuardRef | None = None
    file: str | None = None
    line: int | None = None
    uses_covered: int = 0


class Exposure(BaseModel):
    """An untrusted out-port whose content reaches the sink's context."""

    model_config = _FROZEN

    kind: Literal["injection"] = "injection"
    source: str  # hop key of the out-port
    node: str  # masked tool id
    owner: str
    strength: Tier


class Trigger(BaseModel):
    """For a disclosure flow: the untrusted sources that reach the sink's context."""

    model_config = _FROZEN

    exposures: tuple[Exposure, ...]
    coverage: Literal["complete", "unknown"]


FlowHop.model_rebuild()
