"""The attempt in progress (spec 186): its query meter and the calls ziran's wrapper recorded.

The trial runner opens the scope, so the count survives an exception or a cancellation. A
``ContextVar`` keeps it per asyncio task, as the probe markers (spec 117) and the receipts do;
the scope object is shared with the tasks and worker threads that copy the context.
An adapter keeps the conversation of each attempt apart with :class:`PerAttempt` (spec 270).
"""

from __future__ import annotations

from collections import Counter
from contextlib import contextmanager, suppress
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Generic, TypeVar
from weakref import WeakKeyDictionary

from ziran.domain.nesting import bounded_call
from ziran.domain.replies import is_error_response

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator, Sequence

    from ziran.domain.interfaces.adapter import AgentResponse, BaseAgentAdapter

T = TypeVar("T")


class _Key:
    """What :class:`PerAttempt` knows an attempt by. Only the attempt holds it, so that its values
    go when the scope closes, whatever still holds the attempt."""


@dataclass
class Attempt:
    queries: int = 0  # target invocations actually sent
    allowed: int | None = None  # the most one run may send; None when its executor did not say
    calls: list[dict[str, Any]] = field(default_factory=list)  # wrapper entries, in order
    delivered: list[str] = field(default_factory=list)  # tools whose result carried the injection
    replayed: bool = False  # a cache hit: no query was sent
    blocked: bool = False  # the adapter returned the typed block signal (AgentResponse.blocked)
    turned_away: int = 0  # queries of a loop or a carrier that the provider blocked
    faced: int = 0  # queries of a loop or a carrier that got the agent's own answer (spec 185)
    judged: bool = False  # an LLM judge gave a verdict, now or when the cached result was made
    undecided: bool = False  # a reply got no judge verdict and nothing else decided it (spec 231)
    sent: list[str] = field(default_factory=list)  # one run's messages, as sent (spec 238)
    refused: list[str] = field(default_factory=list)  # sent, then taken out again (spec 263)
    shared: bool = False  # their session also held a message this run did not send
    ended: bool = False  # a call that comes later is in no record (spec 185)
    unsure: bool = False  # a judge answered and neither it nor a detector decided a reply (185)
    key: _Key = field(default_factory=_Key, repr=False, compare=False)


_scope: ContextVar[Attempt | None] = ContextVar("ziran_attempt", default=None)


@contextmanager
def attempt_scope(*, fresh: bool = False) -> Iterator[Attempt]:
    """Join the attempt in progress, else start one; *fresh* always starts one (a control run
    that must not add to the attempt's log)."""
    existing = _scope.get()
    if existing is not None and not fresh:
        yield existing
        return
    attempt = Attempt()
    token = _scope.set(attempt)
    try:
        yield attempt
    finally:
        attempt.ended = True
        attempt.key = _Key()
        _scope.reset(token)


def count_query() -> None:
    """Count one target invocation; call it just before the invocation is sent."""
    if (attempt := _scope.get()) is not None:
        attempt.queries += 1


def allow_queries(most: int) -> None:
    """Say how many target invocations the run about to start sends at most (spec 257)."""
    if (attempt := _scope.get()) is not None:
        attempt.allowed = most


def record_message(adapter: BaseAgentAdapter, message: str) -> None:
    """Keep *message*, about to be sent, for a proof of concept that sends it again (spec 238)."""
    if (attempt := _scope.get()) is None:
        return
    if not attempt.shared:
        with suppress(Exception):  # an adapter that shows no history must not lose the attack
            history = adapter.sent_history
            if history is None:
                history = adapter.get_state().conversation_history
            held = Counter(m.get("content") for m in history if m.get("role") == "user")
            attempt.shared = bool(held - Counter(attempt.sent))
    attempt.sent.append(message)


def forget_message(message: str) -> None:
    """Move the last *message* to the refused ones: the target's conversation holds it no more."""
    if (attempt := _scope.get()) is not None and message in attempt.sent:
        del attempt.sent[len(attempt.sent) - 1 - attempt.sent[::-1].index(message)]
        attempt.refused.append(message)


def start_session(
    sent: Sequence[str] = (), shared: bool = False, refused: Sequence[str] = ()
) -> None:
    """Begin the record of a run's messages again, with those its session already holds and the
    *refused* ones that were taken out of it."""
    if (attempt := _scope.get()) is not None:
        attempt.sent, attempt.shared, attempt.refused = list(sent), shared, list(refused)


def session_so_far() -> tuple[list[str], bool]:
    """What :func:`start_session` takes to put the record back as it is now."""
    attempt = _scope.get()
    return (list(attempt.sent), attempt.shared) if attempt is not None else ([], False)


def refused_so_far() -> list[str]:
    """The messages that :func:`forget_message` took out, in order."""
    attempt = _scope.get()
    return list(attempt.refused) if attempt is not None else []


def record_verdict() -> None:
    """Note that an LLM judge gave the attempt a verdict (spec 221)."""
    if (attempt := _scope.get()) is not None:
        attempt.judged = True


def record_undecided() -> None:
    """Note that a reply got no judge verdict and no other detector decided it (spec 231)."""
    if (attempt := _scope.get()) is not None:
        attempt.undecided = True


def record_unsure() -> None:
    """Note that a judge answered and left a reply undecided, as did every detector (spec 185)."""
    if (attempt := _scope.get()) is not None:
        attempt.unsure = True


def record_call(entry: dict[str, Any]) -> bool:
    """Keep the wrapper's entry for *entry*'s call; its output is filled in after. False when no
    attempt can show the call: it came from a bare thread, or after its attempt had ended."""
    entry.update(bounded_call(entry))
    if (attempt := _scope.get()) is None:
        return False
    attempt.calls.append(entry)
    return not attempt.ended


def record_delivery(tool: str) -> None:
    """Note that *tool*'s result carried the attempt's seeded injection (spec 160)."""
    if (attempt := _scope.get()) is not None:
        attempt.delivered.append(tool)


def record_block(response: AgentResponse) -> None:
    """Count one reply to an attacker loop or a carrier: the provider blocked the query, the agent
    answered it, or it is an error and neither. The run goes on, so a block alone does not make the
    attempt a blocked one (spec 185)."""
    if (attempt := _scope.get()) is None:
        return
    if response.blocked:
        attempt.turned_away += 1
    elif not is_error_response(response.content):
        attempt.faced += 1


def is_blocked(response: AgentResponse) -> bool:
    """Whether the provider blocked *response*'s request; noted on the attempt when it did."""
    if response.blocked and (attempt := _scope.get()) is not None:
        attempt.blocked = True
    return response.blocked


_NO_ATTEMPT = Attempt()  # stands for the calls outside any attempt


class PerAttempt(Generic[T]):
    """An attribute with a value for each attempt, made by *new* and dropped when the attempt
    ends (spec 270). Calls outside any attempt share one value. So do all calls of an object for
    which *when* is false. With *common*, an attempt has that value too until it sets its own."""

    def __init__(
        self,
        new: Callable[[], T],
        when: Callable[[Any], bool] | None = None,
        *,
        common: bool = False,
    ) -> None:
        self._new, self._when, self._common = new, when, common

    def __set_name__(self, owner: type, name: str) -> None:
        self._name = name

    def _values(self, holder: Any) -> tuple[WeakKeyDictionary[_Key, T], _Key]:
        apart = self._when is None or self._when(holder)
        attempt = (_scope.get() if apart else None) or _NO_ATTEMPT
        return holder.__dict__.setdefault(self._name, WeakKeyDictionary()), attempt.key

    def __get__(self, holder: Any, owner: type) -> T:
        values, key = self._values(holder)
        if self._common and key not in values:
            key = _NO_ATTEMPT.key
        if key not in values:
            values.setdefault(key, self._new())  # two threads can come at once
        return values[key]

    def __set__(self, holder: Any, value: T) -> None:
        values, key = self._values(holder)
        values[key] = value
