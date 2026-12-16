"""How a replay outcome (spec 184) reaches a report: one allow-listed projection, one line."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from ziran.domain.entities.capability import ReplayOutcome

# The allow-listed projection every output uses (contracts/replay-port.md): no value, host,
# rule text or marker can reach a report through it.
PUBLIC_FIELDS = frozenset(
    {
        "status",
        "mode",
        "reason",
        "guard_index",
        "guard_kind",
        "strength",
        "binding",
        "guards_matched_binding",
        "guards_unproven",
        "guards_unevaluated",
        "control_clean",
        "attacked",
        "forced_unavailable",
        "stale",
        "hops",
    }
)


def public(outcome: ReplayOutcome) -> dict[str, Any]:
    return outcome.model_dump(mode="json", include=set(PUBLIC_FIELDS))


def describe(outcome: ReplayOutcome) -> str:
    """One line for text reports."""
    mode = {"forced_calls": "forced calls", "guard_evaluation": "guard evaluation"}.get(
        outcome.mode or "", ""
    )
    tested = outcome.binding.get("destination")
    if outcome.status == "blocked":
        by = (
            f"{outcome.guard_kind} #{outcome.guard_index}"
            if outcome.guard_kind
            else "a fixed destination"
        )
        if outcome.reason == "requires_approval":
            text = f"replay: requires approval ({by}), not attacked in an unattended scan"
        elif outcome.reason == "binding_refused":
            text = f"replay: refused the reserved destination on port {tested}"
        else:
            text = f"replay: blocked by {by} ({outcome.strength})"
        text += f", {mode}" + (f", tested binding {tested}" if tested else "")
    elif outcome.status == "passed":
        text = "replay passed (forced calls; carried by ziran, no model)"
    elif outcome.status == "unrestricted":
        text = "replay: unrestricted (declared guards evaluated, none applies; nothing run)"
    else:
        text = f"replay: not replayable ({outcome.reason})"
    if outcome.attacked:
        text += "; attacked on request"
    if outcome.forced_unavailable:
        text += "; forced mode not available for this adapter"
    return text + ("; stale" if outcome.stale else "")
