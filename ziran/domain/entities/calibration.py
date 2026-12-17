"""Public calibration file and the narrower projection permitted in reports."""

import itertools
from math import fsum
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ziran.domain.entities.capability import Tier

Role = Literal["source", "egress", "exec", "high_impact"]
Family = Literal["static_definition", "in_process", "black_box"]
RoleStatus = Literal["calibrated", "insufficient_support", "no_informative_threshold"]
PartStatus = Literal[
    "applied", "stale_calibration", "unsupported_profile", "unsupported_population"
]
Probability = Annotated[float, Field(gt=0, lt=1)]


class Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", allow_inf_nan=False)


class RoleBlockEntry(Model):
    status: RoleStatus
    alpha: Probability
    delta: Probability


class RoleEntry(RoleBlockEntry):
    threshold: Annotated[float, Field(gt=0, le=1)] | None = None

    @model_validator(mode="after")
    def check_threshold(self) -> Self:
        if (self.status == "calibrated") != (self.threshold is not None):
            raise ValueError("Only a calibrated role requires a threshold")
        return self


class Scorer(Model):
    profile: str
    table: dict[Role, dict[str, Annotated[float, Field(ge=0, le=1)]]]

    @model_validator(mode="after")
    def check_weights(self) -> Self:
        if self.profile == "rules":
            for values in self.table.values():
                for source, value in values.items():
                    if (source == "unknown") != (value == 0):
                        raise ValueError("Only unknown evidence must score zero")
        return self


class RoleCalibration(Model):
    population: str = Field(min_length=1)
    plan_sha256: str
    budget: Probability
    scorer: Scorer
    roles: dict[Role, RoleEntry] = Field(min_length=4)
    families: tuple[Family, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def check_budget(self) -> Self:
        if fsum(entry.delta for entry in self.roles.values()) > self.budget:
            raise ValueError("Typing budget exceeded")
        return self


FlagStatus = Literal[
    "certified",
    "insufficient_support",
    "no_threshold_passed",
    "withdrawn",
    "stale_calibration",
    "unsupported_population",
    "incomplete_analysis",
]
Confirmation = Literal["untested", "empty", "pending", "confirmed"]


class Level(Model):
    max_demoted: int = Field(ge=0, strict=True)
    min_confidence: float = Field(ge=0, le=1)

    @property
    def key(self) -> tuple[int, float]:
        return -self.max_demoted, self.min_confidence


class FlagTierBlock(Model):
    status: FlagStatus
    alpha: Probability | None = Field(None, exclude_if=lambda x: x is None)
    delta: Probability | None = Field(None, exclude_if=lambda x: x is None)
    level: int | None = Field(None, ge=1, strict=True, exclude_if=lambda x: x is None)
    confirmation: Confirmation | None = Field(None, exclude_if=lambda x: x is None)

    @model_validator(mode="after")
    def check_certificate(self) -> Self:
        certified = self.status == "certified"
        if certified and (self.alpha is None or self.delta is None):
            raise ValueError("A certified tier requires both registered targets")
        if certified != (self.level is not None) or certified != (self.confirmation is not None):
            raise ValueError("Only certified cells require a level and confirmation")
        return self


class FlagCell(FlagTierBlock):
    tier: Tier
    family: Family
    typed: bool = False
    alpha: Probability
    delta: Probability


class FlagCalibration(Model):
    population: str = Field(min_length=1)
    plan_sha256: str
    budget: Probability
    seed: int
    test_seed: int
    ladders: dict[Tier, Annotated[tuple[Level, ...], Field(min_length=1, max_length=8)]]
    cells: tuple[FlagCell, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def check_plan(self) -> Self:
        if self.seed == self.test_seed:
            raise ValueError("Use independent sampling seeds")
        if fsum(c.delta for c in self.cells) > self.budget:
            raise ValueError("Flag budget exceeded")
        if len({(c.tier, c.family, c.typed) for c in self.cells}) != len(self.cells):
            raise ValueError("Duplicate flag cell")
        for ladder in self.ladders.values():
            if any(a.key <= b.key for a, b in itertools.pairwise(ladder)):
                raise ValueError("Flag levels must be strictly nested")
        for cell in self.cells:
            if (cell.level or 1) > len(self.ladders.get(cell.tier, ())):
                raise ValueError("Missing ladder or invalid flag level")
        return self


class FlagBlock(Model):
    status: PartStatus
    population: str
    plan_sha256: str
    tiers: dict[Tier, FlagTierBlock]


class CalibrationArtifact(Model):
    schema_version: Literal[1] = 1
    nonce: str = Field(pattern=r"^[0-9a-f]{64}$", repr=False)
    data_version: str
    manifest_sha256: str
    code_hash: str
    role_typing: RoleCalibration | None = None
    flags: FlagCalibration | None = Field(None, exclude_if=lambda x: x is None)


class RoleBlock(Model):
    status: PartStatus
    profile: str
    population: str
    plan_sha256: str
    roles: dict[Role, RoleBlockEntry]


class CalibrationBlock(Model):
    artifact_digest: str
    data_version: str
    code_hash: str
    family: Family | None
    typed: bool
    role_typing: RoleBlock | None = None
    flags: FlagBlock | None = Field(None, exclude_if=lambda x: x is None)
    scope: Literal["before_filters"] | None = Field(None, exclude_if=lambda x: x is None)
