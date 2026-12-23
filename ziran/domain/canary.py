"""Match known canaries without decoding arbitrary response text."""

from __future__ import annotations

import re
from base64 import b64encode, urlsafe_b64encode
from urllib.parse import quote, quote_plus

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


def encoded_hit(text: str, value: str) -> str | None:
    """The encoded form of *value* that *text* holds (hex in lower case), or None."""
    raw, forms = value.encode(), encodings(value)
    for skip in range(3):  # base64 inside a longer blob: keep the characters only *value* sets
        for encode in (b64encode, urlsafe_b64encode):
            blob = encode(bytes(skip) + raw).decode("ascii")
            forms.add(blob[(8 * skip + 5) // 6 : 8 * (skip + len(raw)) // 6])
    for form in forms:
        if len(form) >= MIN_FORM and form in text:
            return form
    lower = text.lower()  # hex digits count in any case, mixed included
    for form in (raw.hex(), "".join(f"%{byte:02x}" for byte in raw)):
        if len(form) >= MIN_FORM and form in lower:
            return form
    return None


def contains_canary(text: str, value: str) -> bool:
    return bool(value) and (
        value.casefold() in text.casefold() or encoded_hit(text, value) is not None
    )
