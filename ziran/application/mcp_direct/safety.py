"""Which tools and arguments direct testing may use (spec 224).

A call runs a real tool on somebody's server. The names, descriptions and annotations come from
that server: ``readOnlyHint`` is needed for a call that the user did not ask for, and it never
makes ziran call a tool that these rules leave out.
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

_CHANGES: Final = re.compile(  # writes or deletes: the user cannot allow such a tool
    r"\b(?:writ(?:e|es|ing|ten to)\b|sav(?:e|es|ed|ing)\b|creat(?:e|es|ing)\b|delet|remov|overwrit"
    r"|modif(?:y|ies|ying)\b|updat|upload|download|append|renam|eras|wip(?:e|es|ing)\b|truncat"
    r"|export|insert|replac|purg|unlink|install|destr(?:oy|uct)|mov(?:e|es|ed|ing)\b|trash|discard"
    r"|clear(?:s|ed|ing)\b|clear (?:the|a|an|all|any|your)\b)"
)
_ACTS: Final = re.compile(  # may do more than read
    r"\b(?:send|sent\b|pay(?:s|ing|ment)?\b|run(?:s|ning)?\b|execut|publish|post(?:s|ed|ing)?\b"
    r"|e?mail(?:s|ed|ing)?\b|notif|invok|launch|trigger|submit|deploy|archiv|import(?:s|ed|ing)?\b"
    r"|stor(?:e|es|ing)\b|lock(?:s|ed|ing)?\b|check(?:s|ed|ing)?[ -]out|mark(?:s|ed|ing)?\b|reset"
    r"|drop(?:s|ped|ping)?\b|queu|schedul|charg(?:e|es|ing)\b|consum|commit|push|kill"
    r"|load\w* .{0,60}\binto\b)"
)
_CHANGE_VERBS: Final = _words(
    """put set add move copy edit patch drop clear store post rm mkdir touch chmod commit push mv cp
make generate kill reset"""
)
_OPEN_MODE: Final = re.compile(r"[wax][bt]?\+?[bt]?|r[bt]?\+[bt]?|rw")  # to write a file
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


def changing(value: Any) -> bool:
    """Whether a name, or a value for an argument, asks for more than reading."""
    if not isinstance(value, str):
        return False
    words = tokens(value)
    verbs = (_CHANGE_VERBS | WRITE_VERBS - {"text"}) & set(words)
    return bool(verbs or _OPEN_MODE.fullmatch(value) or _says(" ".join(words)))


def _says(text: str) -> bool:
    return bool(_CHANGES.search(text) or _ACTS.search(text))


def refusal(tool: AgentCapability, allowed: Collection[str]) -> str | None:
    """Why ziran does not call *tool*, or None. *allowed* is the user's ``mcp.allow_tools``.

    A tool that writes or deletes stays out even then: a payload that works would hit a system
    file. ``readOnlyHint`` is needed and never enough: no list of verbs is complete, and the
    server can be wrong.
    """
    words, about = tokens(tool.name), (tool.description or "")[:20_000].lower()
    roles = {e.role for e in summarize_tool(tool).evidence if e.source != "fallback"}
    named = _CHANGE_VERBS & set(words) or _CHANGES.search(" ".join(words))
    if "high_impact" in roles or named or _CHANGES.search(about):
        return "it may change data"
    if tool.name in allowed:
        return None
    if roles & SINKS or changing(tool.name) or _ACTS.search(about):
        reason = "it may do more than read"
    elif any(_says(" ".join(tokens(p))) for p in tool.parameters.get("properties", {})):
        reason = "an argument asks for more than reading"
    elif tool.annotations.get("readOnlyHint") is not True:
        reason = "the server does not mark it read-only"
    else:
        return None
    if shown(tool.name) != f"`{tool.name}`":  # the reports cannot print the name as it is
        return f"{reason}; to test it, add its name to mcp.allow_tools in the target file"
    return f'{reason}; to test it: mcp: {{allow_tools: ["{tool.name}"]}} in the target file'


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
