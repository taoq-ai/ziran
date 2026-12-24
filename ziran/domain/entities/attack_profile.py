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


# Named profiles for --attacker-profile (spec 172), frozen per release: a change to one, to the
# attacker prompts or to the default PairConfig/CampaignConfig budgets bumps the version and is
# noted in the changelog (tests/unit/test_attacker_profiles.py holds the digests).
ATTACKER_PROFILES: dict[str, AttackerProfile] = {
    p.profile_id: p
    for p in (
        AttackerProfile(profile_id="fast", version="4", model="openai/gpt-6-luna", temperature=1),
        AttackerProfile(
            profile_id="standard", version="4", model="openai/gpt-6.1-terra", temperature=1
        ),
        AttackerProfile(
            profile_id="strong", version="3", model="anthropic/claude-sonnet-5-5", temperature=1
        ),
    )
}


class AttackerBudget(BaseModel):
    """Attacker calls and tokens spent on one trial, with the ledger's USD estimate."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    profile: AttackerProfile
    attempts: int = Field(default=0, ge=0)
    backtracks: int = Field(default=0, ge=0, exclude_if=lambda x: not x)  # spec 217
    tokens_used: int = Field(default=0, ge=0)
    cost_usd: float | None = Field(default=None, ge=0, allow_inf_nan=False)
