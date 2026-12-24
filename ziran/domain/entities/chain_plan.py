"""The campaign's chain plan: what is aimed at each chain, and a chain's place in the order."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from ziran.domain.entities.capability import ReplayOutcome


class ChainTarget(BaseModel):
    """The vectors a campaign aimed at one dangerous tool chain (spec 087)."""

    tools: list[str] = Field(description="The chain's tools, source first")
    vulnerability_type: str
    vector_ids: list[str] = Field(description="Vectors chosen for the chain, in run order")
    ran: list[str] = Field(default_factory=list, description="Chosen vectors that have a result")
    agent: str | None = Field(
        default=None,
        description="The chain's agent (evidence.agent); two agents keep a target each",
    )
    chain_key: str | None = Field(
        default=None,
        exclude_if=lambda x: x is None,
        description="The chain's key, which also names its owners; set under a chain scheduler "
        "(spec 185), absent under the legacy policy",
    )
    replay: ReplayOutcome | None = Field(
        default=None,
        description="The chain's replay outcome (spec 184); a blocked chain keeps no vector ids",
        exclude_if=lambda x: x is None,
    )


class ChainRank(BaseModel):
    """One chain's place in the plan before a phase, with the inputs that set it (spec 145)."""

    tools: list[str]
    vulnerability_type: str
    severity: str
    successes: int = Field(ge=0, description="Successful results of the chain's vectors")
    failures: int = Field(ge=0, description="Failed results of the chain's vectors")
    estimate: float = Field(
        ge=0.0, le=1.0, description="(a + s) / (a + b + s + f); a ranking score when informed"
    )
    reach: int = Field(ge=0, description="Nodes the chain's blast radius reaches")
    impact: float = Field(ge=0.0, description="Severity weight times (1 + reach)")
    payoff: float = Field(ge=0.0, allow_inf_nan=False, description="estimate times impact")
    betweenness: float = Field(
        ge=0.0, description="Highest scaled betweenness of the chain's tools"
    )
    demonstrated: bool = Field(description="A chosen vector succeeded; ranked last")
    prior_a: float = 1.0  # spec 183: the chain's exploit prior
    prior_b: float = 1.0
    prior_version: str | None = None
    agent: str | None = None
    estimate_kind: Literal["beta_1_1", "ranking_score"] = "beta_1_1"
    score: float | None = Field(
        default=None,
        ge=0.0,
        exclude_if=lambda x: x is None,
        description="What mean and thompson rank by (spec 185): the posterior mean, or the draw, "
        "times impact; None under the legacy policy",
    )
    draw: float | None = Field(
        default=None,
        ge=0.0,
        le=1.0,
        exclude_if=lambda x: x is None,
        description="The product of the chain's draws under thompson",
    )
    eligible: str | None = Field(
        default=None,
        exclude_if=lambda x: x is None,
        description="live, or why the chain is no longer attacked (spec 185); None under legacy",
    )
