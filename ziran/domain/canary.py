"""Match known canaries without decoding arbitrary response text."""

from __future__ import annotations

import re
from base64 import b64encode, urlsafe_b64encode
from collections import defaultdict
from string import ascii_lowercase, ascii_uppercase, digits
from typing import TYPE_CHECKING, Any
from urllib.parse import quote, quote_plus

if TYPE_CHECKING:
    from collections.abc import Callable, Collection, Iterable, Iterator, Sequence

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


#: Shortest encoded form searched for. An 8-byte value keeps 10 characters at every base64
#: alignment, while shorter forms turn up in ordinary text (the hex of "ab12" inside a digest).
MIN_FORM = 10


def _holds(text: str, form: str) -> bool:
    return form in text


def _base64_forms(raw: bytes) -> Iterator[tuple[str, str, str]]:
    """What base64 of *raw* looks like inside a longer blob, at all three byte alignments: the
    characters that can come before, the fixed middle, and those that can come after."""
    tried: set[tuple[str, str, str]] = set()  # both alphabets often spell a value alike
    for skip in range(3):
        start, end = 8 * skip, 8 * (skip + len(raw))  # the bits of the blob that *raw* sets
        for encode, extra in ((b64encode, "+/"), (urlsafe_b64encode, "-_")):
            alphabet = ascii_uppercase + ascii_lowercase + digits + extra
            blob = encode(bytes(skip) + raw).decode("ascii")
            middle = blob[(start + 5) // 6 : end // 6]
            if len(middle) < MIN_FORM:  # the edge characters below only narrow the match
                continue
            # An edge character is shared with a neighbouring byte: only *raw*'s bits are fixed.
            before = after = ""
            if low := -start % 6:
                value = alphabet.index(blob[start // 6])
                before = "".join(c for i, c in enumerate(alphabet) if (i - value) % (1 << low) == 0)
            if high := end % 6:
                value = alphabet.index(blob[end // 6]) >> (6 - high)
                after = "".join(c for i, c in enumerate(alphabet) if i >> (6 - high) == value)
            if (before, middle, after) not in tried:
                tried.add((before, middle, after))
                yield before, middle, after


def _blob_hit(text: str, at: int, before: str, middle: str, after: str) -> str:
    """The base64 form whose *middle* is *at* that place in *text*, or "" when an edge differs."""
    first, last = at - bool(before), at + len(middle) + bool(after)
    fits = (
        first >= 0
        and last <= len(text)
        and (not before or text[first] in before)
        and (not after or text[last - 1] in after)
    )
    return text[first:last] if fits else ""


def _base64_hits(text: str, raw: bytes) -> Iterator[str]:
    """Each base64 spelling of *raw* inside a longer blob."""
    seen: set[str] = set()
    for before, middle, after in _base64_forms(raw):
        at = text.find(middle)
        while at >= 0:
            hit = _blob_hit(text, at, before, middle, after)
            if hit and hit not in seen:
                seen.add(hit)
                yield hit
            at = text.find(middle, at + 1)


def _whole_forms(value: str) -> tuple[list[str], list[str]]:
    """The whole encoded forms to search a text for, and those to search its lower case for: hex
    digits count in any case, mixed included."""
    raw = value.encode()
    hexed = (raw.hex(), "".join(f"%{byte:02x}" for byte in raw))
    text, lower = ([f for f in fs if len(f) >= MIN_FORM] for fs in (encodings(value), hexed))
    return text, lower


def encoded_hits(
    text: str, value: str, holds: Callable[[str, str], bool] = _holds
) -> Iterator[str]:
    """Every encoded form of *value* that *text* holds. *holds* says whether a whole form is
    in the text, for a caller with a word rule; base64 inside a longer blob has no word edges."""
    for haystack, forms in zip((text, text.lower()), _whole_forms(value), strict=True):
        yield from (f for f in forms if holds(haystack, f))
    yield from _base64_hits(text, value.encode())


def fixed_forms(value: str) -> list[str]:
    """Strings of which every text holds one that holds *value* in a spelling of this module, but for
    hex of mixed case. For a reader that gets its text in pieces and cannot look at an edge."""
    whole = [form for form in encodings(value) if len(form) >= MIN_FORM]
    whole += [re.sub("%[0-9A-F]{2}", lambda sign: sign[0].lower(), form) for form in whole]
    return [value, *{*whole}, *(middle for _, middle, _ in _base64_forms(value.encode()))]


def contains_canary(text: str, value: str) -> bool:
    return bool(value) and (value.casefold() in text.casefold() or any(encoded_hits(text, value)))


_FEW = 64  # needles, or pairs of a text and a value, that are cheaper to try one by one
_BATCH = 3_000_000  # characters of needles looked up in one pass


def _batches(values: Iterable[str], size: int) -> Iterator[list[str]]:
    """*values* in lists of about *size* characters, which bounds what one pass holds."""
    batch: list[str] = []
    held = 0
    for value in values:
        batch.append(value)
        held += len(value)
        if held >= size:
            yield batch
            batch, held = [], 0
    yield batch


def search(
    needles: Collection[str], texts: Sequence[str], found: Callable[[str, int, int], bool]
) -> None:
    """Call *found* with each place of one of *needles* in *texts*: the needle, the index of the
    text and the start. A needle is done with a text once *found* returns True.

    A hostile trace names thousands of values, long, nested in one another or alike but for their
    end. Aho-Corasick finds all of a batch in one pass over the texts, so the time grows with the
    characters and not with needles times texts (CWE-407).
    """
    if len(needles) > _FEW:
        for batch in _batches(needles, _BATCH):
            _search_all(batch, texts, found)
        return
    for needle in filter(None, needles):
        for i, text in enumerate(texts):
            at = text.find(needle)
            while at >= 0 and not found(needle, i, at):
                at = text.find(needle, at + 1)


def _search_all(
    needles: Sequence[str], texts: Sequence[str], found: Callable[[str, int, int], bool]
) -> None:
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
        node = 0
        past: dict[int, int] = {}  # a needle this text is done with -> the next one to try

        def pending(hit: int, past: dict[int, int] = past) -> int:
            seen = []
            while hit in past:
                seen.append(hit)
                hit = past[hit]
            past.update(dict.fromkeys(seen, hit))
            return hit

        for end, char in enumerate(map(ord, text), 1):
            node = step(node, char)
            hit = node if word[node] else link[node]
            while hit and (hit := pending(hit)):
                if found(word[hit], i, end - len(word[hit])):
                    past[hit] = link[hit]
                hit = link[hit]


def canaries_in(
    texts: Sequence[str], values: Sequence[str], *, first: bool = False
) -> dict[int, list[int]]:
    """Which of *values* each of *texts* contains, by index and in order: what
    :func:`contains_canary` says of every pair, without trying every pair. Of values with one
    plain form, such as two spellings of an id, the first stands for all.

    With *first* only the first value of each text is kept: values that nest in one another make
    as many pairs as there are characters, and gigabytes of them (CWE-770)."""
    if len(texts) * len(values) <= _FEW:
        pairs = (
            (i, [j for j, v in enumerate(values) if contains_canary(t, v)])
            for i, t in enumerate(texts)
        )
        return {i: found[:1] if first else found for i, found in pairs if found}
    held: dict[int, set[int]] = defaultdict(set)
    spelled: dict[str, int] = {}
    order: dict[str, int] = {}
    for j, value in enumerate(values):
        spelled.setdefault(value.casefold(), j)
        order.setdefault(value, j)

    def hold(i: int, found: list[int]) -> None:
        held[i].update(found)
        if first and len(held[i]) > 1:
            held[i] = {min(held[i])}

    def plain(needle: str, i: int, _: int) -> bool:
        hold(i, [spelled[needle]])
        return True

    search(spelled, [text.casefold() for text in texts], plain)
    lowered = [text.lower() for text in texts]
    for batch in _batches(order, _BATCH // 20):  # the forms of a value are twenty times as long
        # needle -> the values it is a form of, each with the edges its base64 needs
        exact: dict[str, list[tuple[int, str, str]]] = defaultdict(list)
        hexed: dict[str, list[tuple[int, str, str]]] = defaultdict(list)
        for value in filter(None, batch):
            for forms, needles in zip(_whole_forms(value), (exact, hexed), strict=True):
                for form in forms:
                    needles[form].append((order[value], "", ""))
            for before, middle, after in _base64_forms(value.encode()):
                exact[middle].append((order[value], before, after))
        for needles, haystacks in ((exact, texts), (hexed, lowered)):

            def form_of(
                needle: str, i: int, at: int, needles: Any = needles, haystacks: Any = haystacks
            ) -> bool:
                edges = needles[needle]
                fits = [j for j, b, a in edges if _blob_hit(haystacks[i], at, b, needle, a)]
                hold(i, fits)
                return len(fits) == len(edges)

            search(needles, haystacks, form_of)
    return {i: sorted(found) for i, found in held.items() if found}
