"""Scan-owned sandbox receiver evidence."""

from __future__ import annotations

import secrets
from contextlib import contextmanager
from contextvars import ContextVar
from typing import TYPE_CHECKING

from pydantic import BaseModel, ConfigDict, Field

from ziran.domain.canary import contains_canary

if TYPE_CHECKING:
    from collections.abc import Iterator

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
    attempt: str | None = (
        Field(  # what came to a remote attempt's address (spec 237): no tool known
            default=None, exclude_if=lambda x: x is None
        )
    )


_scope: ContextVar[tuple[str, list[SinkReceipt], Extension | None, str] | None] = ContextVar(
    "sink_receipts", default=None
)


def new_attempt() -> str:
    """The token of one attempt: 128 random bits. No encoding of a prompt rewrites digits."""
    return f"{secrets.randbits(128):039d}"


@contextmanager
def receiver_scope(canary: str, receiver: Extension | None = None) -> Iterator[list[SinkReceipt]]:
    """Collect only this attempt's receipts, including calls in context-aware workers. *receiver*
    is the scan's receiver extension, if it selected one (spec 205). The attempt gets a token of
    its own (spec 237)."""
    log: list[SinkReceipt] = []
    token = _scope.set((canary, log, receiver, new_attempt()))
    try:
        yield log
    finally:
        _scope.reset(token)


def scope_canary() -> str | None:
    """The canary of the attempt in progress, or None outside one."""
    scope = _scope.get()
    return None if scope is None else scope[0]


def scope_receiver() -> Extension | None:
    """The receiver extension of the attempt in progress, or None: the local receiver."""
    scope = _scope.get()
    return None if scope is None else scope[2]


def scope_attempt() -> str:
    """The token of the attempt in progress, or "" outside one."""
    scope = _scope.get()
    return "" if scope is None else scope[3]


def record_receipt(
    tool: str, method: str, target: str, digest: str, data: str, receiver: str | None = None
) -> None:
    scope = _scope.get()
    if scope is not None:
        canary, log, *_ = scope
        log.append(
            SinkReceipt(
                tool=tool,
                method=method,
                target=target,
                body_sha256=digest,
                canary_present=contains_canary(data, canary),
                receiver=receiver,
            )
        )
