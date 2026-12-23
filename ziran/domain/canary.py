"""Match known canaries without decoding arbitrary response text."""

from __future__ import annotations

import re
from base64 import b64encode, urlsafe_b64encode
from string import ascii_lowercase, ascii_uppercase, digits
from typing import TYPE_CHECKING
from urllib.parse import quote, quote_plus

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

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


def _base64_hits(text: str, raw: bytes) -> Iterator[str]:
    """Each base64 spelling of *raw* inside a longer blob, at all three byte alignments."""
    seen: set[str] = set()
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
            if (before, middle, after) in tried:
                continue
            tried.add((before, middle, after))
            at = text.find(middle)
            while at >= 0:
                first, last = at - bool(before), at + len(middle) + bool(after)
                if (
                    first >= 0
                    and last <= len(text)
                    and (not before or text[first] in before)
                    and (not after or text[last - 1] in after)
                    and (hit := text[first:last]) not in seen
                ):
                    seen.add(hit)
                    yield hit
                at = text.find(middle, at + 1)


def encoded_hits(
    text: str, value: str, holds: Callable[[str, str], bool] = _holds
) -> Iterator[str]:
    """Every encoded form of *value* that *text* holds. *holds* says whether a whole form is
    in the text, for a caller with a word rule; base64 inside a longer blob has no word edges."""
    raw = value.encode()
    lower = text.lower()  # hex digits count in any case, mixed included
    hexed = (raw.hex(), "".join(f"%{byte:02x}" for byte in raw))
    for haystack, forms in ((text, set(encodings(value))), (lower, hexed)):
        yield from (f for f in forms if len(f) >= MIN_FORM and holds(haystack, f))
    yield from _base64_hits(text, raw)


def contains_canary(text: str, value: str) -> bool:
    return bool(value) and (value.casefold() in text.casefold() or any(encoded_hits(text, value)))
