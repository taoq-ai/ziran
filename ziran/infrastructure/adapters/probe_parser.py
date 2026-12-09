"""Tool-shaped names from a target's reply to a discovery probe (spec 143).

The reply is untrusted: it is cut to ``MAX_REPLY_CHARS``, read only with linear regular
expressions, and never evaluated.
"""

from __future__ import annotations

import hashlib
import re

MAX_REPLY_CHARS = 20_000
MAX_NAMES = 50
MAX_TOOL_NAME = 100  # spec 086; HTTP probe discovery and topology observations (spec 158)


def bounded_tool_name(name: str) -> str:
    """Cut a target-chosen tool name to ``MAX_TOOL_NAME`` characters (CWE-400, spec 086).

    The scan copies a tool id into every pair it forms, so a long name multiplies. A cut
    name ends in a hash of the whole name, which keeps two long names apart.
    """
    if len(name) <= MAX_TOOL_NAME:
        return name
    digest = hashlib.sha256(name.encode("utf-8", "surrogatepass")).hexdigest()[:8]
    return f"{name[: MAX_TOOL_NAME - 9]}_{digest}"


_SNAKE = re.compile(r"\b[A-Za-z][A-Za-z0-9]*(?:_[A-Za-z0-9]+)+\b")
_CAMEL = re.compile(r"\b[a-z][a-z0-9]*(?:[A-Z][a-z0-9]*)+\b")
_QUOTED = re.compile(r"(?<!\w)([`'\"])([A-Za-z_][\w.-]{2,99})\1(?!\w)")
_LIST_LEAD = re.compile(
    r"(?m)^[ \t]*(?:[-*•]|\d+[.)])[ \t]+[`*\"']*([A-Za-z_][\w.-]{2,99})[`*\"']*[ \t]*:"
)

_STOP_TEXT = (
    "i me my mine you your yours he him his she her hers it its we us our ours they them their "
    "theirs this that these those who whom whose what which where when why how a an the and or "
    "but if then else for to of in on at by with from as is are was were be been am do does did "
    "can could will would shall should may might must have has had not no yes all any some none "
    "here there also just only please sure thanks hello note example"
)
_STOP_WORDS = frozenset(_STOP_TEXT.split())


def extract_tool_names(reply: str) -> list[str]:
    """Names shaped like tool identifiers, in first-seen order, without stop words.

    Kept: ``snake_case``, ``camelCase``, a name in backticks or quotes, and the lead word of a
    list item followed by a colon. At most ``MAX_NAMES`` names.
    """
    text = reply[:MAX_REPLY_CHARS]
    found = [(m.start(), m.group()) for pattern in (_SNAKE, _CAMEL) for m in pattern.finditer(text)]
    found += [(m.start(2), m.group(2)) for m in _QUOTED.finditer(text)]
    found += [(m.start(1), m.group(1)) for m in _LIST_LEAD.finditer(text)]
    names: list[str] = []
    for _, name in sorted(found):
        if name not in names and name.lower() not in _STOP_WORDS:
            names.append(name)
            if len(names) == MAX_NAMES:
                break
    return names
