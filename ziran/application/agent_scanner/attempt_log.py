"""The campaign's bookkeeping of its attempts (specs 185, 186)."""

from __future__ import annotations

import itertools
from collections import Counter
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterator, Sequence

    from ziran.application.agent_scanner.chain_targeting import ChainSteering
    from ziran.domain.entities.attack import AttackResult
    from ziran.domain.entities.stage import AttemptRecord, StateCheck


@dataclass
class AttemptLog:
    """The campaign's attempt bookkeeping (spec 186), shared by every phase's runner."""

    seq: Iterator[int] = field(default_factory=itertools.count)  # start order
    runs: Counter[str] = field(default_factory=Counter)  # runs of each phase so far
    unmeasured: dict[str, list[AttemptRecord]] = field(default_factory=dict)  # all-failed vectors
    state_checks: Sequence[StateCheck] = ()  # declared checks, read around each attempt (FR-015)
    strict: bool = False  # a scheduler reads the records: see :func:`graded`

    def share(self, steering: ChainSteering, results: Sequence[AttackResult]) -> None:
        """Keep the failed vectors' records on *steering*, where the scheduler reads them, and
        number the attempts on from those a resumed run brought (spec 185)."""
        self.unmeasured, self.strict = steering.unmeasured, True
        made = [a.seq for r in results for a in r.attempts]
        self.seq = itertools.count(max([next(self.seq), *(s + 1 for s in made)]))
