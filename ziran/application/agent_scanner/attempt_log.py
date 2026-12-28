"""The campaign's bookkeeping of its attempts (specs 185, 186)."""

from __future__ import annotations

import itertools
from collections import Counter
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from ziran.application.agent_scanner.unfinished import is_unfinished

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator, Sequence

    from ziran.application.agent_scanner.chain_scheduler import SchedulerRecord
    from ziran.domain.entities.attack import AttackResult, AttackVector
    from ziran.domain.entities.phase import ScanPhase
    from ziran.domain.entities.stage import AttemptRecord, StateCheck


@dataclass
class AttemptLog:
    """The campaign's attempt bookkeeping (spec 186), shared by every phase's runner."""

    seq: Iterator[int] = field(default_factory=itertools.count)  # start order
    runs: Counter[str] = field(default_factory=Counter)  # runs of each phase so far
    # all-failed vectors; under a scheduler every attempt, until its result is stored
    unmeasured: dict[str, list[AttemptRecord]] = field(default_factory=dict)
    state_checks: Sequence[StateCheck] = ()  # declared checks, read around each attempt (FR-015)
    strict: bool = False  # a scheduler reads the records: see :func:`graded`
    # why planned runs did not happen (spec 185): by vector for those left, by vector#trial for one
    missed: dict[str, str] = field(default_factory=dict)

    def share(self, record: SchedulerRecord, results: Sequence[AttackResult]) -> None:
        """Keep the records that no result holds on *record*, where the scheduler and a checkpoint
        read them, and number attempts and phase runs on from those of a resumed run (spec 185)."""
        self.unmeasured, self.missed, self.strict = record.unmeasured, record.missed, True
        held = (*(r.attempts for r in results), *self.unmeasured.values())
        made = [a for records in held for a in records]
        self.seq = itertools.count(max([next(self.seq), *(a.seq + 1 for a in made)]))
        for phase, _, rest in (a.attempt_id.partition("/") for a in made):
            if (run := rest.partition("/")[0]).isdecimal():
                self.runs[phase] = max(self.runs[phase], int(run) + 1)

    def begin(self, attacks: Sequence[AttackVector]) -> None:
        """A phase starts its *attacks*: what an interrupted run noted on them no longer holds."""
        ids = {a.id for a in attacks}
        for name in [n for n in self.missed if n in ids or n.rpartition("#")[0] in ids]:
            del self.missed[name]

    def out_of_time(self, attacks: Sequence[AttackVector], results: Sequence[AttackResult]) -> None:
        """The phase's time limit cut its *attacks*; one refused before that keeps its reason."""
        done = {r.vector_id for r in results if not is_unfinished(r)}
        for vector_id in {a.id for a in attacks} - done:
            self.missed.setdefault(vector_id, "time limit")

    def never_started(
        self, attacks: Iterable[AttackVector], phases: Sequence[ScanPhase], critical: bool
    ) -> None:
        """The strategy ended the scan before the *phases*: say so for the *attacks* in them."""
        why = "a critical finding ended the scan" if critical else "the strategy ended the scan"
        for vector_id in (a.id for a in attacks if a.target_phase in phases):
            self.missed.setdefault(vector_id, why)

    def ended(self, key: str, record: AttemptRecord) -> None:
        """An attempt ended: a scheduler reads its record before it lets the next one start."""
        if self.strict:
            self.unmeasured.setdefault(key, []).append(record)

    def failed(self, key: str, records: list[AttemptRecord]) -> None:
        """No result will hold *records*; a scheduler has them already."""
        if not self.strict:
            self.unmeasured[key] = records

    def stored(self, key: str, result: AttackResult) -> None:
        """*result* is in the campaign's results and holds its records from now on."""
        if self.strict:
            ids = {a.attempt_id for a in result.attempts}
            left = [a for a in self.unmeasured.pop(key, ()) if a.attempt_id not in ids]
            if left:
                self.unmeasured[key] = left
