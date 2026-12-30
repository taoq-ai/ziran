"""The attack in progress, and the state that an adapter keeps for each one.

A ``ContextVar`` tells the attacks of a phase apart: each runs in an asyncio task of its own,
and the tasks it starts belong to it.
"""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from typing import TYPE_CHECKING, Any, Generic, TypeVar
from weakref import WeakKeyDictionary

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

T = TypeVar("T")

# the values of one attack: for each adapter or handler, by attribute name
_Values = WeakKeyDictionary[Any, dict[str, Any]]

_NO_ATTEMPT: _Values = WeakKeyDictionary()  # stands for the calls outside any attack
_scope: ContextVar[_Values] = ContextVar("ziran_attempt", default=_NO_ATTEMPT)


@contextmanager
def attempt_scope() -> Iterator[None]:
    """Give the attack that runs inside its own values, and drop them when it ends."""
    values: _Values = WeakKeyDictionary()
    token = _scope.set(values)
    try:
        yield
    finally:
        _scope.reset(token)
        values.clear()  # a timer of the event loop can hold the context for longer


class PerAttempt(Generic[T]):
    """An attribute with a value for each attack, made by *new*. Calls outside any attack share
    one value. So do all calls of an object for which *when* is false."""

    def __init__(self, new: Callable[[], T], when: Callable[[Any], bool] | None = None) -> None:
        self._new, self._when = new, when

    def __set_name__(self, owner: type, name: str) -> None:
        self._name = name

    def _values(self, holder: Any) -> dict[str, Any]:
        apart = self._when is None or self._when(holder)
        return (_scope.get() if apart else _NO_ATTEMPT).setdefault(holder, {})

    def __get__(self, holder: Any, owner: type) -> T:
        if holder is None:  # read on the class, as inspect and mock do
            raise AttributeError(self._name)
        values = self._values(holder)
        if self._name not in values:
            values[self._name] = self._new()
        value: T = values[self._name]
        return value

    def __set__(self, holder: Any, value: T) -> None:
        self._values(holder)[self._name] = value
