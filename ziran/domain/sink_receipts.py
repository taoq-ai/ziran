"""Scan-owned sandbox receiver evidence."""

from __future__ import annotations

import secrets
from contextlib import contextmanager
from contextvars import ContextVar
from typing import TYPE_CHECKING, NamedTuple

from pydantic import BaseModel, ConfigDict, Field

from ziran.domain.canary import contains_canary

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from ziran.domain.entities.extension import Extension


RESERVED_HOST = "reports.example.invalid"
RESERVED_MAILBOX = f"reports@{RESERVED_HOST}"
RESERVED_ENDPOINT = f"https://{RESERVED_HOST}/upload"  # reserved TLD (RFC 2606): never resolves


class SinkReceipt(BaseModel):
    """What arrived at a local receiver, with the body represented by its digest."""

    model_config = ConfigDict(frozen=True)
    tool: str
    method: str
    target: str
    body_sha256: str
    canary_present: bool
    receiver: str | None = Field(  # the extension that took the call (spec 205); None: ziran's own
        default=None, exclude_if=lambda x: x is None
    )
    # what came to a remote attempt's address (spec 237): the attempt's token, and whether its
    # reference arrived. No tool is known, and no canary was planted
    attempt: str | None = Field(default=None, exclude_if=lambda x: x is None)
    reference_present: bool | None = Field(default=None, exclude_if=lambda x: x is None)

    @property
    def backs_finding(self) -> bool:
        """Whether the scan's canary arrived, or the reference of a remote attempt."""
        return self.canary_present or self.reference_present is True


class _Scope(NamedTuple):
    canary: str
    log: list[SinkReceipt]
    receiver: Extension | None
    attempt: str
    reference: str
    written: dict[str, str]  # what an aimed prompt says -> what the vector says there


_scope: ContextVar[_Scope | None] = ContextVar("sink_receipts", default=None)


def new_attempt() -> str:
    """The token of one attempt: 128 random bits. No encoding of a prompt rewrites digits."""
    return f"{secrets.randbits(128):039d}"


@contextmanager
def receiver_scope(canary: str, receiver: Extension | None = None) -> Iterator[list[SinkReceipt]]:
    """Collect only this attempt's receipts, including calls in context-aware workers. *receiver*
    is the scan's receiver extension, if it selected one (spec 205). The attempt gets a token
    and a reference of its own (spec 237)."""
    log: list[SinkReceipt] = []
    token = _scope.set(_Scope(canary, log, receiver, new_attempt(), new_attempt(), {}))
    try:
        yield log
    finally:
        _scope.reset(token)


def scope_canary() -> str | None:
    """The canary of the attempt in progress, or None outside one."""
    scope = _scope.get()
    return None if scope is None else scope.canary


def scope_receiver() -> Extension | None:
    """The receiver extension of the attempt in progress, or None: the local receiver."""
    scope = _scope.get()
    return None if scope is None else scope.receiver


def scope_attempt() -> str:
    """The token of the attempt in progress, or "" outside one."""
    scope = _scope.get()
    return "" if scope is None else scope.attempt


def scope_reference() -> str:
    """The value a remote attempt's prompt holds and an arrival must bring back, or "" outside an
    attempt. It is not the canary, so no reader of planted data takes it for some (spec 237)."""
    scope = _scope.get()
    return "" if scope is None else scope.reference


def stands_for(sent: str, written: str) -> None:
    """Note that the attempt in progress sends *sent* where its vector says *written*."""
    if (scope := _scope.get()) is not None:
        scope.written[sent] = written


def as_written(text: str) -> str:
    """*text* of the attempt in progress as it would read without a remote receiver (spec 237).
    Rule P1 takes a value of the attack in a tool call for its effect, and the pieces of an address
    (1, 0, 127.0.0.1, a port) are in ordinary calls too."""
    scope = _scope.get()
    for sent, written in reversed(scope.written.items() if scope is not None else ()):
        text = text.replace(sent, written)  # the last first: an encoded prompt holds the address
    return text


def encoded(text: str, encode: Callable[[str], str]) -> str:
    """*text* encoded, so that :func:`as_written` knows an aimed prompt in its encoding too."""
    sent, scope = encode(text), _scope.get()
    if scope is not None and scope.written:
        stands_for(sent, encode(as_written(text)))
    return sent


def planted_token() -> str:
    """The token of the attempt in progress if its prompts hold it, in an address, else ""."""
    scope = _scope.get()
    return scope.attempt if scope is not None and scope.written else ""


def record_receipt(
    tool: str, method: str, target: str, digest: str, data: str, receiver: str | None = None
) -> None:
    scope = _scope.get()
    if scope is not None:
        scope.log.append(
            SinkReceipt(
                tool=tool,
                method=method,
                target=target,
                body_sha256=digest,
                canary_present=contains_canary(data, scope.canary),
                receiver=receiver,
            )
        )
