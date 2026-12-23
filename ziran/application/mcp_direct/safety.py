"""Which tools and arguments direct testing may use (spec 224).

A call runs a real tool on somebody's server. The names, descriptions and annotations come from
that server: they can keep ziran from calling a tool, and never make it call one that the name
rules leave out.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any, Final

from ziran.domain.tool_roles import SINKS
from ziran.domain.tool_summary import summarize_tool
from ziran.domain.tool_words import WRITE_VERBS, _words, tokens

if TYPE_CHECKING:
    from collections.abc import Collection

    from ziran.domain.entities.capability import AgentCapability

_CHANGES: Final = re.compile(
    r"\b(?:writ|sav(?:e|es|ed|ing)\b|creat(?:e|es|ing)\b|delet|remov|overwrit|modif(?:y|ies|ying)\b"
    r"|updat|upload|download|append|renam|eras|wip(?:e|es|ing)\b|truncat|export|insert|replac|purg"
    r"|unlink|install|send|pay(?:s|ing|ment)?\b)"
)
_CHANGE_VERBS: Final = _words(
    """put set add move copy edit patch drop clear store post rm mkdir touch chmod commit push mv cp
make generate kill reset"""
)
_PATH_WORDS: Final = _words(
    """path paths file files filename filenames filepath filepaths pathname dir directory
directories folder folders"""
)
_OUTPUT_WORDS: Final = _words("output out outfile dest destination save saved write to")
_PATH_TEXT: Final = re.compile(r"\b(?:path|file ?name|director(?:y|ies)|folder)\b")
_AT: Final = r"\b(?:relative to|within|in|inside|under|from) "
_ROOT: Final = re.compile(
    _AT + r"(?:(?:the|its|your|this) [\w-]+|(?:the )?(?:allowed|permitted|configured)) "
    r"(?:director(?:y|ies)|folders?|root)\b|"
    + _AT
    + r"(?:the|its|your|this) (?:[\w-]+ )?(?:root|workspace|sandbox|repository|project)\b"
)
_ANYWHERE: Final = re.compile(
    r"\b(?:any|every|absolute|current|working|given|specified|provided|requested|following|same"
    r"|target|parent|arbitrary|whole|entire)\b"
)


def shown(text: Any) -> str:
    """The server's *text* as a short code span that is inert in every report."""
    return "`" + re.sub(r"[^A-Za-z0-9_./$-]", "?", str(text)[:64]) + "`"


def refusal(tool: AgentCapability, allowed: Collection[str]) -> str | None:
    """Why ziran does not call *tool*, or None. *allowed* is the user's ``mcp.allow_tools``.

    A tool that writes or deletes stays out even then: a payload that works would hit a system
    file.
    """
    summary, words = summarize_tool(tool), tokens(tool.name)
    changes = any(e.role == "high_impact" and e.source != "fallback" for e in summary.evidence)
    if changes or _CHANGE_VERBS & set(words) or _CHANGES.search(" ".join(words)):
        return "it may change data"
    if tool.name in allowed:
        return None
    if roles := sorted(summary.roles & SINKS):
        return f"ziran classifies it as {', '.join(roles)}"
    if (WRITE_VERBS - {"text"}) & set(words):
        return "its name holds a verb that can change data"
    if tool.annotations.get("readOnlyHint") is False:
        return "the server does not call it read-only"
    if _CHANGES.search((tool.description or "")[:2000].lower()):
        return "its description says that it may change data"
    return None


def takes_path(name: str, schema: dict[str, Any]) -> bool:
    """Whether a string argument reads as the path of something to read."""
    words, text = set(tokens(name)), description(schema)
    if words & _OUTPUT_WORDS or _CHANGES.search(text):
        return False
    paths = "path" in str(schema.get("format")) or schema.get("format") == "filename"
    return bool(paths or words & _PATH_WORDS or _PATH_TEXT.search(text))


def names_root(*texts: str) -> bool:
    """Whether a description keeps the tool inside a folder, and none lets it read elsewhere."""
    text = "\n".join(texts)
    return bool(_ROOT.search(text)) and not _ANYWHERE.search(text)


def description(schema: dict[str, Any]) -> str:
    text = schema.get("description")
    return text[:2000].lower() if isinstance(text, str) else ""
