"""Lets the attempts at one chain start one after the other, inside its query cap (spec 185)."""

from __future__ import annotations

import asyncio
from collections import Counter, defaultdict
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING

from ziran.application.agent_scanner.chain_attempts import (
    attempts_by_chain,
    chain_finder,
    max_queries,
    outstanding,
    own_attempts,
)
from ziran.application.agent_scanner.chain_planner import should_run
from ziran.application.agent_scanner.harmless_chains import TAG

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Callable, Sequence

    from ziran.application.agent_scanner.chain_targeting import ChainSteering
    from ziran.domain.entities.attack import AttackResult, AttackVector


class Admission:
    """One lock per chain, held from the decision to the end of the attempt (FR-007, FR-009), and
    the adapter, which an attempt that can count for a bound has to itself (FR-016).

    The order is fixed: the phase's semaphore, then the chain, then the adapter. An attempt waits
    for the later ones only, so nothing can wait in a circle.

    *results* is the campaign's live list, *save* writes the checkpoint and *spent* says that the
    campaign's budget is gone. A reservation stays until the attempt's record is in *results* or
    the scheduler's ``unmeasured``, so an attempt is always charged once: its maximum while nothing
    is known of it, then what it sent.
    """

    def __init__(
        self,
        steering: ChainSteering,
        results: Sequence[AttackResult],
        save: Callable[[], None] = lambda: None,
        spent: Callable[[], bool] = lambda: False,
    ) -> None:
        self._steering = steering
        self._results = results
        self._save = save
        self._spent = spent
        self._locks: defaultdict[str, asyncio.Lock] = defaultdict(asyncio.Lock)
        find = chain_finder(steering.chains)
        self._keys = {  # vector id -> its chain, the first target's when two list it
            vector_id: own_attempts(target, find(target), {})[0]
            for target in reversed(steering.targets)
            if target.vulnerability_type != TAG  # a candidate counts for no chain (spec 201)
            for vector_id in target.vector_ids
        }
        self._door, self._free = asyncio.Lock(), asyncio.Lock()
        self._together = 0  # attempts that share the adapter now

    def in_turns(self, attacks: Sequence[AttackVector]) -> list[AttackVector]:
        """The first vector of each chain, then the second of each, then those aimed at none. A
        vector waits for its chain in a slot of the phase, so a row of one chain's would fill it."""
        turns: Counter[str | None] = Counter()

        def turn(attack: AttackVector) -> tuple[bool, int]:
            key = self._keys.get(attack.id)
            turns[key] += key is not None
            return key is None, turns[key]

        return sorted(attacks, key=turn)

    def can_bound(self, vector_id: str) -> bool:
        """Whether there is a threshold, and a failure of the vector can count towards it."""
        record, key = self._steering.scheduler, self._keys.get(vector_id)
        if record is None or record.stop_below is None or key is None:
            return False
        return record.can_fail(key)

    @asynccontextmanager
    async def adapter(self, *, alone: bool = False) -> AsyncIterator[None]:
        """Hold the adapter for one attempt, *alone* or beside others that share it. One that waits
        stands in the door, so later ones queue behind it and it gets its turn."""
        async with self._door:
            if alone or not self._together:
                await self._free.acquire()
            self._together += not alone
        try:
            yield
        finally:  # no await: a cancelled attempt always gives it back
            self._together -= not alone
            if not self._together:
                self._free.release()

    @asynccontextmanager
    async def attempt(
        self, vector_id: str, attempt_id: str, *, alone: bool = False
    ) -> AsyncIterator[str | None]:
        """Hold the vector's chain, then the adapter, for one attempt; yields why it must not
        start, or None. The reservation is saved before anything is sent."""
        steering, record, key = self._steering, self._steering.scheduler, self._keys.get(vector_id)
        if key is None or record is None:
            async with self.adapter():
                yield None
            return
        async with self._locks[key], self.adapter(alone=alone):
            made = attempts_by_chain(self._results, record.unmeasured).get(key, ())
            held = record.reservations.get(key, {})
            admitted, reason = should_run(
                vector_id,
                steering,
                self._results,
                {key: outstanding(held, made)},
                attempt_id=attempt_id,
                stop_below=record.stop_below,
                chain_queries=record.chain_queries,
                spent=self._spent(),
            )
            if reason is not None:
                record.missed[vector_id] = reason
            if admitted and record.chain_queries is not None:
                need = max_queries(steering.vectors.get(vector_id), record.encodings)
                assert need is not None  # else should_run had refused it
                record.reservations.setdefault(key, {})[attempt_id] = need
                try:
                    self._save()
                except Exception:
                    slot = attempt_id.split("/", 2)[-1]  # vector#trial
                    record.missed[slot] = "the checkpoint could not be written"
                    raise
            yield reason
