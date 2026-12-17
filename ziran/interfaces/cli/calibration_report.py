"""Display registered targets, never measurements from the private fit."""

from ziran.domain.entities.calibration import CalibrationBlock
from ziran.domain.text import printable


def _roles(info: CalibrationBlock | None) -> list[str]:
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


def lines(info: CalibrationBlock | None) -> list[str]:
    result = _roles(info)
    if not info or not (part := info.flags):
        return result
    reasons = {
        "withdrawn": "withdrawn after the independent check",
        "insufficient_support": "too few calibration sources",
        "no_threshold_passed": "the first score level did not meet the target",
    }
    for tier, cell in part.tiers.items():
        status = cell.status
        if status == "certified":
            if cell.confirmation != "confirmed":
                text = "Flags shown. Independent confirmation pending. No precision claim."
            else:
                assert cell.alpha is not None and cell.delta is not None
                text = (
                    f"Flagged {tier} chains: at least {(1 - cell.alpha) * 100:g}% are real "
                    f"(target; confidence {(1 - cell.delta) * 100:g}%, data {printable(info.data_version)}, "
                    "confirmed on independent test sources). Precision is balanced over source "
                    f"components, on {printable(part.population)}. Real means a reviewer confirmed "
                    "the chain is reachable; no exploit was demonstrated. Chains without a source, "
                    "a sink and a policy are not covered."
                )
                if info.role_typing and info.role_typing.status == "applied":
                    shares = sum(entry.delta for entry in info.role_typing.roles.values())
                    joint = max(0.0, 1 - shares - cell.delta)
                    text += (
                        f" The simultaneous confidence for this flag target and the role "
                        f"targets is at least {joint * 100:g}%."
                    )
        elif status == "stale_calibration":
            text = "No precision bound: calibration not applied (stale_calibration)."
        elif status == "incomplete_analysis":
            text = "No precision bound: the chain analysis of this run is incomplete."
        elif status == "unsupported_population":
            text = f"No precision bound for {tier} chains of this input kind."
        else:
            text = f"No precision bound for {tier} chains: {reasons[status]}."
        result.append(text)
    if info.scope:
        result.append(
            "The bound describes all flagged chains before filters and does not transfer to this subset."
        )
    result.append("A report with no flagged chain says nothing about missed chains.")
    return result


def flag_label(evidence: object) -> str:
    """Only a recorded decision can distinguish an unflagged row from an uncovered one."""
    match evidence:
        case {"flag": {"flagged": bool() as flagged, "level": level}} if type(level) is int:
            return f" {'Flagged' if flagged else 'Unflagged'} (level {level})"
    return ""
