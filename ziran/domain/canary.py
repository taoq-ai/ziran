"""Match known canaries without decoding arbitrary response text."""

from __future__ import annotations

import re
from base64 import b64encode, urlsafe_b64encode
from collections import defaultdict
from typing import TYPE_CHECKING
from urllib.parse import quote, quote_plus

if TYPE_CHECKING:
    from collections.abc import Collection, Iterator, Sequence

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


_FEW = 64  # needles that are cheaper to find one by one
_BATCH = 1_000_000  # characters of needles looked up in one pass


def holding(needles: Collection[str], texts: Sequence[str]) -> Iterator[tuple[str, int]]:
    """Each of *needles* with the index of each of *texts* that contains it, once.

    A hostile trace names thousands of values, long, nested in one another or alike but for their
    end. Aho-Corasick finds all of a batch in one pass over the texts, so the time grows with the
    characters and not with needles times texts (CWE-407).
    """
    if len(needles) <= _FEW:
        for needle in needles:
            yield from ((needle, i) for i, text in enumerate(texts) if needle in text)
        return
    batch: list[str] = []
    size = 0
    for needle in needles:
        batch.append(needle)
        size += len(needle)
        if size >= _BATCH:
            yield from _automaton(batch, texts)
            batch, size = [], 0
    yield from _automaton(batch, texts)


def _automaton(needles: Sequence[str], texts: Sequence[str]) -> Iterator[tuple[str, int]]:
    go: dict[int, int] = {}  # (node, character) -> node; 0 is the root
    fail, link, word = [0], [0], [""]  # longest suffix; longest that is a needle; the needle

    def step(node: int, char: int) -> int:
        while (after := go.get(node << 21 | char)) is None and node:
            node = fail[node]
        return after or 0

    level = [(needle, 0) for needle in needles if needle]
    depth = 0
    while level:  # all needles one character at a time, so every shorter suffix is there
        deeper = []
        for needle, node in level:
            char = ord(needle[depth])
            child = go.get(node << 21 | char)
            if child is None:
                suffix = step(fail[node], char) if node else 0
                child = go[node << 21 | char] = len(word)
                fail.append(suffix)
                link.append(suffix if word[suffix] else link[suffix])
                word.append("")
            if depth + 1 == len(needle):
                word[child] = needle
            else:
                deeper.append((needle, child))
        level = deeper
        depth += 1
    for i, text in enumerate(texts):
        node, told = 0, set()
        for char in map(ord, text):
            node = step(node, char)
            hit = node if word[node] else link[node]
            while hit and hit not in told:  # a needle told before told its own suffixes
                told.add(hit)
                yield word[hit], i
                hit = link[hit]


def canaries_in(texts: Sequence[str], values: Sequence[str]) -> dict[int, list[int]]:
    """Which of *values* each of *texts* contains, by index and in order: what
    :func:`contains_canary` says of every pair, without trying every pair. Of values with one
    form, such as two spellings of an id, the first stands for all."""
    folds: dict[str, int] = {}
    forms: dict[str, int] = {}
    for i, value in enumerate(values):
        folds.setdefault(value.casefold(), i)
        for form in encodings(value) if len(value) >= MIN_ENCODED else ():
            forms.setdefault(form, i)
    held: dict[int, set[int]] = defaultdict(set)
    for needles, lines in ((folds, [t.casefold() for t in texts]), (forms, texts)):
        for needle, at in holding(needles, lines):
            held[at].add(needles[needle])
    return {i: sorted(found) for i, found in held.items()}
