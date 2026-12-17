"""Score only roles already present in the final proofs."""

from collections.abc import Mapping, Sequence

from ziran.domain.entities.calibration import Role
from ziran.domain.tool_summary import RoleEvidence

ROLES: tuple[Role, ...] = ("source", "egress", "exec", "high_impact")


def role_scores(
    proofs: Mapping[str, Sequence[RoleEvidence]],
    table: Mapping[Role, Mapping[str, float]] | None = None,
) -> dict[Role, float]:
    scores = {}
    for role in ROLES:
        values = (table or {}).get(role, {})
        scores[role] = max(
            (
                values.get(p.source, p.confidence)
                for p in proofs.get(role, ())
                if p.source != "unknown"
            ),
            default=0.0,
        )
    return scores
