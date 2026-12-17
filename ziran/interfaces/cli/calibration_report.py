"""Display registered targets, never measurements from the private fit."""

from ziran.domain.entities.calibration import CalibrationBlock
from ziran.domain.text import printable


def lines(info: CalibrationBlock | None) -> list[str]:
    if not info or not (part := info.role_typing):
        return []
    if part.status != "applied":
        return [f"Role typing: calibration not applied ({part.status})."]
    result = []
    for role, entry in part.roles.items():
        if entry.status == "calibrated":
            text = (
                f"a true holder is typed {role} at least {(1 - entry.alpha) * 100:g}% of the time "
                f"(target; confidence {(1 - entry.delta) * 100:g}%, data {printable(info.data_version)}). "
                f"Population: {printable(part.population)}, one tool per provider from a random panel of three. "
                "Tools written to evade typing are not covered."
            )
        elif entry.status == "insufficient_support":
            text = "no miss rate stated (too few calibration providers)."
        else:
            text = "no informative threshold certified."
        result.append(f"Role typing ({role}): {text}")
    return result
