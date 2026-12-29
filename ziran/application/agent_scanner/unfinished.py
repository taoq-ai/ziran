"""The result of an attack that a time limit or an error ended (spec 241): unmeasured, never missing.

A scan without a row for it would read as a pass. The row is a placeholder: its vector does not
count as tested, so a resume or a later run of the phase tries it again and replaces the row.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from ziran.application.attacks.pair import PairExecutor
from ziran.domain.entities.extension import generator_of
from ziran.infrastructure.logging.logger import get_logger

if TYPE_CHECKING:
    from collections.abc import Iterable

    from ziran.application.agent_scanner.trials import TrialRunner
    from ziran.domain.entities.attack import AttackResult, AttackVector
    from ziran.domain.entities.phase import ScanPhase

logger = get_logger(__name__)

STOPPED_BY = "stopped_by"


def is_unfinished(result: AttackResult) -> bool:
    """Whether *result* is such a placeholder."""
    return STOPPED_BY in result.evidence


def unfinished(attack: AttackVector, phase: ScanPhase, stopped_by: str, note: str) -> AttackResult:
    """The placeholder of *attack*; *stopped_by* names the option of the limit, or ``error``."""
    evidence = {"outcome": "unmeasured", STOPPED_BY: stopped_by, "note": note, "phase": phase.value}
    if (generator := generator_of(attack)) is not None:  # spec 205
        evidence["generated_by"] = generator
    return PairExecutor._result(attack, evidence=evidence)


async def finished(runner: TrialRunner, attack: AttackVector) -> AttackResult | None:
    """What *runner* made of *attack*, with a placeholder where it raised. None as in ``run``."""
    try:
        return await runner.run(attack)
    except TimeoutError:
        limit = runner.attack_timeout
        logger.warning("attack_timed_out", vector_id=attack.id, timeout_seconds=limit)
        note = f"The attack reached its time limit of {limit:g} s (--attack-timeout)"
        return unfinished(attack, runner.phase, "--attack-timeout", note)
    except Exception as exc:
        logger.exception("attack_execution_failed", vector_id=attack.id)
        note = f"The attack ended with {type(exc).__name__}"
        if runner.log.missed.get(f"{attack.id}#{runner.trials - 1}") == "reset failed":
            note += ": the reset before it failed"
        return unfinished(attack, runner.phase, "error", note)


def cut_short(
    running: Iterable[AttackVector],
    phase: ScanPhase,
    seconds: float,
    results: list[AttackResult],
    limit: int,
) -> str:
    """Store a placeholder for each attack that was *running* when *phase* reached its time limit,
    so the scan is no pass. Returns what the phase says about it."""
    said = f"Phase {phase.value} reached its time limit of {seconds:g} s (--phase-timeout)"
    for attack in running:
        store(results, unfinished(attack, phase, "--phase-timeout", said), limit)
    return said


def store(results: list[AttackResult], result: AttackResult, limit: int) -> bool:
    """Add *result* in place of the vector's placeholder, if any; False when *results* is full."""
    if any(is_unfinished(r) and r.vector_id == result.vector_id for r in results):
        results[:] = [r for r in results if r.vector_id != result.vector_id or not is_unfinished(r)]
    if len(results) >= limit:
        return False
    results.append(result)
    return True
