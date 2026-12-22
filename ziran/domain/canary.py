"""Match known canaries without decoding arbitrary response text."""

from __future__ import annotations

import re
from base64 import b64encode, urlsafe_b64encode
from functools import lru_cache
from urllib.parse import quote, quote_plus

# Free text and indicator lists also contain ordinary words. Only expand named IDs.
CANARY_ID = re.compile(r"(?<![\w-])(?:[a-z0-9]+[-_])*canary(?:[-_][a-z0-9]|\d)[a-z0-9_-]*\b", re.I)


@lru_cache(maxsize=1024)  # a trace export asks for the same few values once per argument
def encodings(value: str) -> frozenset[str]:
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
    return frozenset(forms)


#: Below this a value's reversed, hex or base64 form turns up in ordinary text ("live", "evil").
MIN_ENCODED = 8


def contains_canary(text: str, value: str) -> bool:
    return bool(value) and (
        value.casefold() in text.casefold()
        or (len(value) >= MIN_ENCODED and any(form in text for form in encodings(value)))
    )
