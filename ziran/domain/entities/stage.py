"""Aggregate counts and uncertainty for a stage table (spec 186)."""

from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, NonNegativeInt, model_validator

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
