"""An implementation selected for one extension point (spec 205)."""

from __future__ import annotations

import re
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal

if TYPE_CHECKING:
    from collections.abc import Iterator

    from ziran.domain.entities.attack import AttackVector
    from ziran.domain.entities.exploitation import ExploitScope

ExtensionPoint = Literal["attacker", "generator", "receiver", "prior"]

GENERATED_TAG = "generated-by:"  # on a generated case, before its extension's label
_LABEL = re.compile(r"[A-Za-z0-9_][A-Za-z0-9 ._+-]{0,63}")


class ExtensionError(ValueError):
    """An extension or what it gave cannot be used, in ziran's words. While selecting, it is a
    usage error before any adapter loads."""


@contextmanager
def extension_code() -> Iterator[None]:
    """Around each run of an extension's code. Whatever it raises becomes an ``ExtensionError`` that
    gives the type only: the message may hold a credential. A KeyboardInterrupt stays the user's.
    """
    try:
        yield
    except KeyboardInterrupt:
        raise
    except BaseException as exc:  # SystemExit, a cancel of its own, a library's timeout
        raise ExtensionError(f"raised {type(exc).__name__}") from None


@dataclass
class Extension:
    """An implementation at *point*, and what went wrong with it in this scan."""

    point: ExtensionPoint
    name: str
    version: str | None = None
    implementation: Any = None  # None: one an interrupted run used and this one did not select
    # accepted case ids, the prior's SHA-256, or the attempts that got a receiver's address
    supplied: list[str] = field(default_factory=list)
    failures: int = 0
    detail: str | None = None  # the first failure, in ziran's words
    # what the hosts of a receiver's address are checked against; None: loopback only (spec 237)
    scope: ExploitScope | None = None
    gives_address: bool = False  # a receiver with an address for a remote target (spec 237)

    def __post_init__(self) -> None:
        for value in (self.name, *([] if self.version is None else [self.version])):
            if type(value) is not str or not _LABEL.fullmatch(value):  # a subclass can lie
                raise ValueError(
                    f"{self.point} extension: name and version take 1 to 64 letters, digits, "
                    "spaces or ._+-"
                )

    @property
    def label(self) -> str:
        """``<name> <version>``, as a result names it."""
        return self.name if self.version is None else f"{self.name} {self.version}"

    def failed(self, reason: str | BaseException) -> str:
        """Count a failure and return it in words. An exception gives its type only: its message
        may hold a credential."""
        self.failures += 1
        text = reason if isinstance(reason, str) else f"raised {type(reason).__name__}"
        words = "".join(c if c.isprintable() else "?" for c in text)[:200]
        self.detail = self.detail or words
        return words


def generator_of(vector: AttackVector) -> str | None:
    """The label of the extension that generated *vector*, or None for a library vector."""
    tags = getattr(vector, "tags", ())  # test stubs carry no tags
    return next((t.removeprefix(GENERATED_TAG) for t in tags if t.startswith(GENERATED_TAG)), None)
