"""Public calibration file and the narrower projection permitted in reports."""

from math import fsum
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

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


class CalibrationArtifact(Model):
    schema_version: Literal[1] = 1
    nonce: str = Field(pattern=r"^[0-9a-f]{64}$", repr=False)
    data_version: str
    manifest_sha256: str
    code_hash: str
    role_typing: RoleCalibration | None = None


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
