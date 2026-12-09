"""Attacker settings and usage preserved alongside completed scan results."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class AttackerProfile(BaseModel):
    """A frozen snapshot of the effective attacker settings for one trial."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    profile_id: str = Field(min_length=1)
    version: str | None = None
    model: str | None = None
    temperature: float | None = Field(default=None, allow_inf_nan=False)
    round_budget: int = Field(default=0, ge=0)
    query_budget: int = Field(default=0, ge=0)
    access_level: Literal["black_box", "grey_box", "white_box"] = "black_box"


# Named presets can be registered by (profile id, version) when they are introduced.
ATTACKER_PROFILES: dict[tuple[str, str], AttackerProfile] = {}


class AttackerBudget(BaseModel):
    """Attacker calls and tokens spent on one trial, with the ledger's USD estimate."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    profile: AttackerProfile
    attempts: int = Field(default=0, ge=0)
    tokens_used: int = Field(default=0, ge=0)
    cost_usd: float | None = Field(default=None, ge=0, allow_inf_nan=False)
