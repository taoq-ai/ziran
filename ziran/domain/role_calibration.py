"""Score only roles already present in the final proofs."""

from collections.abc import Collection, Mapping, Sequence

from ziran.domain.entities.calibration import Role, RoleEntry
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


def added_roles(
    final: Collection[str],
    scores: Mapping[str, float],
    entries: Mapping[Role, RoleEntry],
    removed: Collection[str],
) -> dict[Role, float]:
    """Roles a calibrated threshold adds: never a held role, never one an override or rule removed."""
    return {
        role: scores[role]
        for role in ROLES
        if role not in final
        and role not in removed
        and (entry := entries.get(role))
        and entry.threshold is not None
        and scores.get(role, 0.0) >= entry.threshold
    }
