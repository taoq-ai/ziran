"""How a replay outcome (spec 184) reaches a report: one allow-listed projection, one line."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any
from urllib.parse import unquote

from ziran.domain.entities.capability import ReplayOutcome

if TYPE_CHECKING:
    from collections.abc import Mapping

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
    mode = {
        "forced_calls": "forced calls by ziran, no model",
        "guard_evaluation": "guard evaluation",
    }.get(outcome.mode or "", "")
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
        elif outcome.reason == "not_observable":
            text = "replay: blocked, the source's result does not reach the model"
        else:
            text = f"replay: blocked by {by} ({outcome.strength})"
        text += f", {mode}" + (f", tested binding {tested}" if tested else "")
    elif outcome.status == "passed":
        text = "replay passed (forced calls; carried by ziran, no model)"
    elif outcome.status == "unrestricted":
        text = "replay: unrestricted (declared guards evaluated, none applies; nothing run)"
    else:
        text = f"replay: not replayable ({outcome.reason})"
        if outcome.mode == "forced_calls":
            text += f", {mode}"
    if outcome.attacked:
        text += "; attacked on request"
    if outcome.forced_unavailable:
        text += "; no call was forced"
    return text + ("; stale" if outcome.stale else "")


def replay_lines(metadata: Mapping[str, Any]) -> list[str]:
    """The scan report's replay block from ``metadata["chain_replay"]``: a count of the chains
    not attacked because of a replay, then one line per chain; [] without outcomes. An
    incomplete chain analysis never reads as "no chain blocked"."""
    rows = metadata.get("chain_replay") or []
    lines = []
    held = 0
    for row in rows:
        outcome = ReplayOutcome.model_validate(row["outcome"])
        held += outcome.status == "blocked" and not outcome.attacked
        vtype, _, _, *tools = (unquote(p) for p in str(row["key"]).split("!"))
        lines.append(f"{' → '.join(tools)} ({vtype}): {describe(outcome)}")
    if not rows:
        return []
    complete = (metadata.get("chain_analysis") or {}).get("complete", True)
    head = f"Chain replay: {held} chain(s) not attacked because of a replay"
    if not held:
        head = (
            "Chain replay: no chain blocked"
            if complete
            else "Chain replay: none blocked among the chains found (the chain analysis is "
            "incomplete)"
        )
    return [head, *lines]


def denied_line(metadata: Mapping[str, Any]) -> str:
    """``Denied tools: Bash (deny #2)``, or "" when no whole-tool deny removed a tool."""
    rows = metadata.get("denied_tools") or []
    return (
        "Denied tools: "
        + ", ".join(f"{d['tool']} ({d['guard_kind']} #{d['guard_index']})" for d in rows)
        if rows
        else ""
    )
