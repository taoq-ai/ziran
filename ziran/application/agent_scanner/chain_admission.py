"""Lets the attempts at one chain start one after the other, inside its query cap (spec 185)."""

from __future__ import annotations

import asyncio
from collections import defaultdict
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

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Callable, Sequence

    from ziran.application.agent_scanner.chain_targeting import ChainSteering
    from ziran.domain.entities.attack import AttackResult


class Admission:
    """One lock per chain, held from the decision to the end of the attempt (FR-007, FR-009).

    *results* is the campaign's live list and *save* writes the checkpoint. A reservation stays
    until the attempt's record is in *results* or ``steering.unmeasured``, so an attempt is always
    charged once: its maximum while nothing is known of it, then what it sent.
    """

    def __init__(
        self,
        steering: ChainSteering,
        results: Sequence[AttackResult],
        save: Callable[[], None] = lambda: None,
    ) -> None:
        self._steering = steering
        self._results = results
        self._save = save
        self._locks: defaultdict[str, asyncio.Lock] = defaultdict(asyncio.Lock)

    @asynccontextmanager
    async def attempt(self, vector_id: str, attempt_id: str) -> AsyncIterator[str | None]:
        """Hold the vector's chain for one attempt; yields why it must not start, or None. The
        reservation is saved before anything is sent."""
        steering, record = self._steering, self._steering.scheduler
        target = next((t for t in steering.targets if vector_id in t.vector_ids), None)
        if target is None or record is None:
            yield None
            return
        key, _ = own_attempts(target, chain_finder(steering.chains)(target), {})
        async with self._locks[key]:
            made = attempts_by_chain(self._results, steering.unmeasured).get(key, ())
            held = record.reservations.get(key, {})
            admitted, reason = should_run(
                vector_id,
                steering,
                self._results,
                {key: outstanding(held, made)},
                stop_below=record.stop_below,
                chain_queries=record.chain_queries,
            )
            if admitted and record.chain_queries is not None:
                need = max_queries(steering.vectors.get(vector_id), record.encodings)
                assert need is not None  # else should_run had refused it
                record.reservations.setdefault(key, {})[attempt_id] = need
                self._save()
            yield reason
