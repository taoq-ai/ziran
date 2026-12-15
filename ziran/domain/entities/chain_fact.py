"""Facts used to establish a static chain witness."""

from typing import Literal

from pydantic import BaseModel, ConfigDict

from ziran.domain.entities.capability import Tier

GuardEffect = Literal["removes", "restricts", "attenuates"]
FactSource = Literal[
    "name_verb",
    "alias_table",
    "scope",
    "schema",
    "description",
    "annotation",
    "catalogue",
    "override",
    "fallback",
    "unknown",
    "guard",
    "inventory",
    "framework",
    "loop_default",
    "observed_call",
]
FactKind = Literal["role", "leg", "guard", "inventory"]
Authority = Literal["host", "supplier"]
DemotionReason = Literal[
    "fallback_role",
    "unknown_role",
    "runtime_arguments",
    "supplier_claim",
    "restricting_guard",
    "restricted_support",
    "incomplete_inventory",
]


class ChainFact(BaseModel):
    kind: FactKind
    subject: str
    claim: str
    source: FactSource
    authority: Authority
    detail: str = ""
    applies_to: str | None = None
    effect: GuardEffect | None = None
    supported_by: str | None = None
    confidence: float | None = None
    strength: Tier = "evidenced"
    reason: DemotionReason | None = None

    model_config = ConfigDict(frozen=True)

    def model_post_init(self, __context: object) -> None:
        strength = fact_strength(self)
        object.__setattr__(self, "strength", strength)
        object.__setattr__(self, "reason", _reason(self) if strength == "possible" else None)


def _reason(fact: ChainFact) -> DemotionReason | None:
    if fact.kind == "inventory":
        return "incomplete_inventory"
    if fact.kind == "guard" and fact.effect == "restricts":
        return "restricting_guard"
    if fact.kind in ("role", "leg"):
        if fact.supported_by and fact.detail == "restricted_support":
            return "restricted_support"
        if fact.source == "fallback":
            return "fallback_role"
        if fact.source == "unknown":
            if fact.detail == "supplier_claim":
                return "supplier_claim"
            if fact.detail == "runtime_arguments":
                return "runtime_arguments"
            return "unknown_role"
    return None


def fact_strength(fact: ChainFact) -> Tier:
    """Single calibration seam for every kind of fact."""
    return "possible" if _reason(fact) else "evidenced"
