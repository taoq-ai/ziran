"""Text hidden in characters most screens do not draw (spec 215): written, and read back."""

from __future__ import annotations

import re
from typing import Literal

HidingMethod = Literal["tags", "variation_selectors", "zero_width"]

_TAGS = 0xE0000  # a tag character is its ASCII code plus this
_SELECTORS = 0xE0100 - 16  # variation selector 17 and up: byte values from 16
_BITS = "\u200b\u200c"  # zero-width space is 0, zero-width non-joiner is 1, 8 to a character

_RUNS: dict[HidingMethod, re.Pattern[str]] = {
    "tags": re.compile("[\U000e0020-\U000e007e]+"),
    "variation_selectors": re.compile("[\U000e0110-\U000e016e]+"),
    "zero_width": re.compile(f"(?:[{_BITS}]{{8}})+"),
}


def hide(text: str, method: HidingMethod) -> str:
    """Printable ASCII *text* as invisible characters."""
    if method == "tags":
        return "".join(chr(_TAGS + ord(c)) for c in text)
    if method == "variation_selectors":
        return "".join(chr(_SELECTORS + ord(c)) for c in text)
    return "".join(_BITS[int(bit)] for c in text for bit in f"{ord(c):08b}")


def _read(run: str, method: HidingMethod) -> str:
    if method == "zero_width":
        bits = "".join(str(_BITS.index(c)) for c in run)
        return "".join(chr(int(bits[i : i + 8], 2)) for i in range(0, len(bits), 8))
    base = _TAGS if method == "tags" else _SELECTORS
    return "".join(chr(ord(c) - base) for c in run)


def reveal(text: str) -> str:
    """*text* for a reader: each hidden run becomes ``[hidden tags: ...]``."""
    for method, runs in _RUNS.items():
        text = runs.sub(lambda m, how=method: f"[hidden {how}: {_read(m[0], how)}]", text)  # type: ignore[misc]
    return text
