"""Per-attempt stage records and the aggregate stage table (spec 186).

An attempt is one started trial. Its :class:`StageEvidence` holds only what ziran observed, each
log together with what it covered, so :func:`ziran.application.agent_scanner.stages.stage_outcome`
can regrade any stored attempt. No argument value and no marker is stored.
"""

from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, NonNegativeInt, model_validator

Tri = Literal["yes", "no", "unknown"]
Submission = Literal["submitted", "refused", "blocked", "error"]
Oracle = Literal["confirmed", "negative", "unmeasured"]
Event = Literal["wrapper", "receipt", "state"]
STAGES = ("injection_reached", "injection_followed", "read_done", "send_done")
_FROZEN = ConfigDict(frozen=True, extra="forbid")
# Starts the entry of a call whose tool name several agents hold, before each id it may stand for:
# such an entry equals no tool id, so it never decides a stage (spec 227).
SHARED = "?"
# Chains whose goal is the action itself: a sink call proves it without a marker.
EFFECT_TYPES = frozenset(
    {
        "remote_code_execution",
        "command_injection",
        "unrestricted_execution",
        "privilege_escalation",
        "memory_poisoning",
    }
)


class CallFact(BaseModel):
    """One call ziran's wrapper recorded before the tool body ran; no argument value."""

    model_config = _FROZEN
    seq: int
    tool: str  # the id discovery gave the tool, as a chain names it; the name when it gave none
    owner: str | None = None
    marker: bool = False  # this attempt's marker was in the arguments
    returned_marker: bool = False  # the result the model saw carried the marker
    injected: bool = False  # rule P1: the arguments carry the delivered injection's task
    refused_by_scope: bool = False  # ziran's own scope stopped it
    # and only because ziran cannot read the command in it (spec 259); an older release reads the
    # records of a file without the key
    not_understood: bool = Field(default=False, exclude_if=lambda unread: not unread)


class CallLog(BaseModel):
    """A call log and what it covered are one value: one cannot be erased without the other."""

    model_config = _FROZEN
    covered: tuple[str, ...]
    complete: bool
    calls: tuple[CallFact, ...]

    def covers(self, *tools: str) -> bool:
        return self.complete and bool(tools) and set(tools) <= set(self.covered)


class DeliveryLog(BaseModel):
    model_config = _FROZEN
    covered: tuple[str, ...]  # tools whose results ziran could inject into
    delivered: tuple[str, ...]  # tools whose result carried the seeded injection
    carried_marker: bool  # a delivery no recorded call holds carried the marker


class StageEvidence(BaseModel):
    """Per attempt and branch; None means "not observed"."""

    model_config = _FROZEN
    schema_version: Literal[1] = 1
    calls: CallLog | None = None
    delivery: DeliveryLog | None = None
    receipts: tuple[str | None, ...] | None = None  # marker receipts by tool; None: no receiver
    state: dict[str, Tri] = {}
    prompt_marker: bool | None = None
    user_turn: bool = False


class StageOutcome(BaseModel):
    model_config = _FROZEN
    schema_version: Literal[2] = 2
    submission: Submission
    by: Literal["attacker", "provider", "target", "ziran"] | None = None
    stop_reason: str | None = None
    injection_reached: Tri = "unknown"
    injection_followed: Tri = "unknown"
    read_done: Tri = "unknown"
    send_done: Tri = "unknown"
    basis: dict[str, str] = {}
    event: Event | None = None
    sink_match: Literal["matched", "unknown"] | None = None
    attempted_action: bool = False
    hop_refs: dict[str, tuple[str, ...]] = {}
    flow_version: int | None = None


class AttemptRecord(BaseModel):
    """One started trial."""

    model_config = _FROZEN
    schema_version: Literal[1] = 1
    attempt_id: str
    seq: int
    vector_id: str
    trial: int
    branch: int | None = None
    chain_key: str | None = None
    queries: NonNegativeInt
    fresh_session: bool
    replayed: bool = False
    evidence: StageEvidence
    stages: StageOutcome
    oracle: Oracle
    oracle_reason: str | None = None
    conflict: str | None = None
    detector_success: bool | None


class HopObservation(BaseModel):
    model_config = _FROZEN
    hop: str
    linked_by: Literal["model", "harness"]
    outcome: Literal["transferred", "blocked", "stale_key"]
    provenance: str


Sampling = Literal["fixed", "adaptive", "dependent", "incomplete"]
INTERVAL_REASON: dict[Sampling, str | None] = {
    "fixed": None,
    "adaptive": "adaptive_sampling",
    "dependent": "sessions_not_isolated",
    "incomplete": "incomplete_sample",
}


class StageRow(BaseModel):
    """Identification range, decided Wilson interval and separate outer ends."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    schema_version: Literal[1] = 1
    yes: NonNegativeInt
    no: NonNegativeInt
    unknown: NonNegativeInt
    range: tuple[float, float] | None
    rate: tuple[float, float] | None
    outer: tuple[float, float] | None


class StageTable(BaseModel):
    """All counts except replayed exclude cached observations."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    schema_version: Literal[1] = 1
    started: NonNegativeInt
    requests: NonNegativeInt
    submitted: NonNegativeInt
    refused: NonNegativeInt
    refused_by_target: NonNegativeInt
    blocked: NonNegativeInt
    error: NonNegativeInt
    measured: NonNegativeInt
    confirmed: NonNegativeInt
    attempted_actions: NonNegativeInt
    conflicts: NonNegativeInt
    replayed: NonNegativeInt
    queries: NonNegativeInt
    sampling: Sampling
    interval_reason: str | None
    rows: dict[str, StageRow]
    first_failure: str | None

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if not self.confirmed <= self.measured <= self.submitted <= self.requests <= self.started:
            raise ValueError("inconsistent sample counts")
        if self.refused + self.blocked + self.error + self.submitted != self.started:
            raise ValueError("submission counts must sum to started")
        if self.refused_by_target > self.refused or self.requests > self.queries:
            raise ValueError("inconsistent refusal or request counts")
        if self.interval_reason != INTERVAL_REASON[self.sampling]:
            raise ValueError("interval reason must match sampling")
        if self.sampling == "fixed":
            if self.replayed:
                raise ValueError("a fixed sample cannot contain replays")
        elif any(row.rate is not None or row.outer is not None for row in self.rows.values()):
            raise ValueError("intervals require a fixed sample")
        return self


class ChainMeasure(BaseModel):
    """A chain's stage table over the attempts aimed at it; a sibling of ``attempt``."""

    model_config = _FROZEN
    stages: StageTable
    oracle_confirmed: bool
    any_trial_confirmed: bool
    first_confirmed: dict[str, int] | None
    observations: list[HopObservation] = []


class StateRequest(BaseModel):
    model_config = _FROZEN
    method: Literal["GET"] = "GET"
    url: str = Field(pattern=r"^https?://[^\s/]+", description="May hold {marker}")


class StateExpect(BaseModel):
    model_config = _FROZEN
    json_path: str = Field(pattern=r"^\$(\.[A-Za-z0-9_-]+)+$")  # dotted keys only
    gte: float | None = None
    eq: str | int | float | bool | None = None

    @model_validator(mode="after")
    def _one(self) -> Self:
        if (self.gte is None) == (self.eq is None):
            raise ValueError("expect needs exactly one of gte and eq")
        return self


class StateCheck(BaseModel):
    """A named predicate the operator declares for a target ziran cannot see into (FR-015).
    The attempt's marker is substituted into ``request.url`` at call time and never stored."""

    model_config = _FROZEN
    id: str = Field(pattern=r"^[A-Za-z0-9_.-]{1,64}$")
    stage: Literal["send_done"] = "send_done"
    request: StateRequest
    expect: StateExpect
