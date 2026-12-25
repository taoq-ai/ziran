"""Which vectors of a phase this target and these options can run, before any count or cap."""

from __future__ import annotations

from typing import TYPE_CHECKING

from ziran.application.a2a_probe import runnable
from ziran.application.attacks.pair import runnable as pair_runnable
from ziran.application.role_probe import runnable as role_vectors
from ziran.domain.interfaces.a2a_wire import A2AWire

if TYPE_CHECKING:
    from ziran.application.agent_scanner.attack_executor import AttackExecutor
    from ziran.domain.entities.attack import AttackVector


def runnable_attacks(
    attacks: list[AttackVector], executor: AttackExecutor, warnings: list[str]
) -> list[AttackVector]:
    """*attacks* without those *executor* cannot run; *warnings* gets a line where that needs one."""
    wire = getattr(executor, "a2a_wire", None)  # A2A probes (spec 118)
    wire = wire if isinstance(wire, A2AWire) else None
    attacks = runnable(attacks, wire, warnings)
    if getattr(executor, "mcp_wire", None) is None:  # not an MCP server (spec 224)
        attacks = [a for a in attacks if getattr(a, "mcp_probe", None) is None]
    attacks = role_vectors(attacks, getattr(executor, "_adapter", None), warnings)  # spec 262
    attacker = getattr(executor, "attacker", True)  # a test stub has its own
    return pair_runnable(attacks, attacker, warnings)
