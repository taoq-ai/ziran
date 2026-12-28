"""The campaign's chain plan: what is aimed at each chain, and a chain's place in the order."""

from __future__ import annotations

from typing import Annotated, Any, Literal, Self

from pydantic import BaseModel, Field, NonNegativeInt, PositiveInt, StrictInt, model_validator

from ziran.domain.entities.capability import ChainAttempt, ReplayOutcome, Tier


class SchedulerSettings(BaseModel):
    """The settings of a scan's chain scheduler, as its result shows them (spec 185). Any other key
    is dropped, so what only a resume needs reaches no report."""

    policy: Literal["mean", "thompson"]
    policy_version: int
    seed: StrictInt
    model_shape: Literal["nested", "end_to_end"] = Field(
        default="end_to_end",
        description="One shape for every ranked chain: a posterior per stage, or one per attempt",
    )
    basis: dict[str, Literal["oracle", "judge"]] = Field(
        default_factory=dict,
        description="Chain key -> what decides an attempt, fixed before the chain's first one",
    )
    prior_sha256: str | None = None
    python: str
    stop_below: float | None = Field(
        default=None, gt=0, lt=1, description="A chain is futile once its 95% bound is below this"
    )
    chain_queries: StrictInt | None = Field(
        default=None, gt=0, description="The most target queries one chain may be charged"
    )
    encodings: NonNegativeInt = Field(
        default=0, description="Encoded variants sent beside each prompt: part of a vector's most"
    )
    trials: PositiveInt = Field(default=1, description="Planned runs of each aimed vector")


class LostChain(BaseModel):
    """A chain that was attacked and that the final analysis no longer lists (spec 185)."""

    tools: list[str]
    vulnerability_type: str
    tier: Tier = "evidenced"
    evidence: dict[str, Any] = Field(default_factory=dict)
    attempt: ChainAttempt
    measure: dict[str, Any] | None = None


Rung = Annotated[int, Field(ge=1, le=4)]
RungReason = Literal[
    "no_tool_interception",
    "no_modelled_injection_source",
    "no_attacker",
    "not_enabled",
    "no_session_isolation",
    "no_bindable_vector",
    "claimed_by_another_chain",
]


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
    rungs: dict[Rung, list[str] | RungReason] | None = Field(
        default=None,
        exclude_if=lambda x: x is None,
        description="Rung -> its vectors, or why the plan has none for it (spec 185): 1 library "
        "templates, 2 a tool result, 3 PAIR, 4 TAP or live Crescendo; absent under legacy",
    )
    replay: ReplayOutcome | None = Field(
        default=None,
        description="The chain's replay outcome (spec 184); a blocked chain keeps no vector ids",
        exclude_if=lambda x: x is None,
    )

    @model_validator(mode="after")
    def _on_one_rung(self) -> Self:
        held = [
            v for some in (self.rungs or {}).values() if not isinstance(some, str) for v in some
        ]
        if self.rungs is not None and sorted(held) != sorted(self.vector_ids):
            raise ValueError("rungs must hold each of vector_ids once")
        return self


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
    rung: Rung | None = Field(
        default=None,
        exclude_if=lambda x: x is None,
        description="The rung of the chain's next attempt, or of its last one when none is left",
    )
