"""Match known canaries without decoding arbitrary response text."""

from __future__ import annotations

import re
from base64 import b64encode, urlsafe_b64encode
from bisect import bisect_right
from collections import defaultdict
from itertools import accumulate
from typing import TYPE_CHECKING
from urllib.parse import quote, quote_plus

if TYPE_CHECKING:
    from collections.abc import Callable, Collection, Iterator, Sequence

# Free text and indicator lists also contain ordinary words. Only expand named IDs.
CANARY_ID = re.compile(r"(?<![\w-])(?:[a-z0-9]+[-_])*canary(?:[-_][a-z0-9]|\d)[a-z0-9_-]*\b", re.I)


def encodings(value: str) -> set[str]:
    """Single-step representations of a planted value, preserving base64 case."""
    raw = value.encode()
    forms = {
        value[::-1],
        raw.hex(),
        raw.hex().upper(),
        quote(value),
        quote(value, safe=""),
        quote_plus(value),
        "".join(f"%{byte:02X}" for byte in raw),
        "".join(f"%{byte:02x}" for byte in raw),
    }
    for encode in (b64encode, urlsafe_b64encode):
        padded = encode(raw).decode("ascii")
        forms.update((padded, padded.rstrip("=")))
    forms.discard(value)
    return forms


#: Below this a value's reversed, hex or base64 form turns up in ordinary text ("live", "evil").
MIN_ENCODED = 8


def contains_canary(text: str, value: str) -> bool:
    return bool(value) and (
        value.casefold() in text.casefold()
        or (len(value) >= MIN_ENCODED and any(form in text for form in encodings(value)))
    )


_FEW = 64  # needles of one length that are cheaper to find one by one
_BATCH = 1_000_000  # characters of canaries whose encodings are held at a time


def spots(needles: Collection[str], text: str) -> Iterator[tuple[str, int]]:
    """Each place one of *needles* has in *text*. A hostile trace names thousands of values, so
    those of one length are looked up together: one pass, however many there are (CWE-407)."""
    sizes: dict[int, list[str]] = defaultdict(list)
    for needle in needles:
        sizes[len(needle)].append(needle)
    for size, group in sizes.items():
        if len(group) <= _FEW:
            for needle in group:
                at = text.find(needle)
                while at != -1:
                    yield needle, at
                    at = text.find(needle, at + 1)
        else:
            wanted = set(group)
            for at in range(len(text) - size + 1):
                if (part := text[at : at + size]) in wanted:
                    yield part, at


def joined(texts: Sequence[str]) -> tuple[str, Callable[[int], int]]:
    """*texts* as one, a line each, and which of them a place in it belongs to."""
    starts = [0, *accumulate(len(t) + 1 for t in texts)]
    return "\n".join(texts), lambda at: bisect_right(starts, at) - 1


def canaries_in(texts: Sequence[str], values: Sequence[str]) -> dict[int, list[int]]:
    """Which of *values* each of *texts* contains, by index and in order: what
    :func:`contains_canary` says of every pair, without trying every pair. Of values with one
    form, such as two spellings of an id, the first stands for all. A value has no line break."""
    held: dict[int, set[int]] = defaultdict(set)
    plain, plain_at = joined(texts)
    folded, folded_at = joined([t.casefold() for t in texts])

    def search(batch: list[int]) -> None:
        folds: dict[str, int] = {}
        forms: dict[str, int] = {}
        for i in batch:
            folds.setdefault(values[i].casefold(), i)
            for form in encodings(values[i]) if len(values[i]) >= MIN_ENCODED else ():
                forms.setdefault(form, i)
        for needles, text, index in ((folds, folded, folded_at), (forms, plain, plain_at)):
            for needle, at in spots(needles, text):
                held[index(at)].add(needles[needle])

    batch: list[int] = []
    size = 0
    for i, value in enumerate(values):
        if value:
            batch.append(i)
            size += len(value)
        if size >= _BATCH:
            search(batch)
            batch, size = [], 0
    search(batch)
    return {i: sorted(found) for i, found in held.items()}
