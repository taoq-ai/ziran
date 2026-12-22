"""An implementation selected for one extension point (spec 205)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal

if TYPE_CHECKING:
    from ziran.domain.entities.attack import AttackVector

ExtensionPoint = Literal["attacker", "generator", "receiver", "prior"]

GENERATED_TAG = "generated-by:"  # on a generated case, before its extension's label
_LABEL = re.compile(r"[A-Za-z0-9_][A-Za-z0-9 ._+-]{0,63}")


@dataclass
class Extension:
    """*implementation* at *point*, and what went wrong with it in this scan."""

    point: ExtensionPoint
    implementation: Any
    name: str = ""
    version: str | None = None
    supplied: list[str] = field(default_factory=list)  # generator: the ids of its accepted cases
    failures: int = 0
    detail: str | None = None  # the first failure, in ziran's words

    def __post_init__(self) -> None:
        kind = type(self.implementation)
        self.name = getattr(self.implementation, "name", None) or kind.__name__
        self.version = getattr(self.implementation, "version", None)
        for value in (self.name, *([] if self.version is None else [self.version])):
            if not isinstance(value, str) or not _LABEL.fullmatch(value):
                raise ValueError(
                    f"{self.point} extension: name and version take 1 to 64 letters, digits, "
                    "spaces or ._+-"
                )

    @property
    def label(self) -> str:
        """``<name> <version>``, as a result names it."""
        return self.name if self.version is None else f"{self.name} {self.version}"

    def failed(self, reason: str | Exception) -> None:
        """Count a failure. An exception gives its type only: its message may hold a credential."""
        self.failures += 1
        if self.detail is None:
            text = reason if isinstance(reason, str) else f"raised {type(reason).__name__}"
            self.detail = "".join(c if c.isprintable() else "?" for c in text)[:200]


def generator_of(vector: AttackVector) -> str | None:
    """The label of the extension that generated *vector*, or None for a library vector."""
    tags = getattr(vector, "tags", ())  # test stubs carry no tags
    return next((t.removeprefix(GENERATED_TAG) for t in tags if t.startswith(GENERATED_TAG)), None)
