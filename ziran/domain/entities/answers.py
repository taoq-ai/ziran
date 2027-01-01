"""The owner's answers about the places of a team (ADR 0011; format: spec 271's contract)."""

from __future__ import annotations

import hashlib
from typing import Annotated, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    StrictBool,
    StringConstraints,
    field_validator,
    model_validator,
)

#: The facts a place can have, with the answers each allows.
FACTS: dict[str, tuple[bool | str, ...]] = {
    "private": (True, False, "own"),
    "outsider_reads": (True, False),
}
# one line as the contract's ECMA "." reads it: no \n, \r, U+2028 or U+2029
PlaceName = Annotated[
    str, StringConstraints(max_length=500, pattern="^\\S(?:[^\n\r\u2028\u2029]*\\S)?$")
]


class Facts(BaseModel):
    """The facts of one place. A fact nobody knows is left out."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    private: StrictBool | Literal["own"] | None = None
    outsider_reads: StrictBool | None = None

    @field_validator("private", "outsider_reads", mode="before")
    @classmethod
    def _stated(cls, value: object) -> object:
        if value is None:
            raise ValueError("a fact nobody knows is left out")
        return value

    @model_validator(mode="after")
    def _any(self) -> Facts:
        if not self.model_fields_set:
            raise ValueError("a place needs a fact")
        return self


class Answers(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    version: Literal[1]
    places: dict[PlaceName, Facts]

    @field_validator("version", mode="before")
    @classmethod
    def _number(cls, value: object) -> object:
        if isinstance(value, bool):  # True == 1 to Literal[1]
            raise ValueError("version must be 1")
        return value


def allowed(fact: str) -> str:
    *words, last = (str(value).lower() for value in FACTS[fact])
    return f"{', '.join(words)} or {last}"


def place_name(text: str) -> str:
    """*text* as the audit prints a place: one line of at most 500 characters (spec 271)."""
    name = " ".join(text.split())
    digest = hashlib.sha256(name.encode()).hexdigest()[:16]
    return name if len(name) <= 500 else f"{name[:483]}~{digest}"
