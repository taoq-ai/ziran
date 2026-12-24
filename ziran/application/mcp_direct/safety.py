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
    r"|clear(?:s|ed|ing)\b|clear (?:the|a|an|all|any|your|its?|them)\b)"
)
_ACTS: Final = re.compile(  # may do more than read
    r"\b(?:send|sent\b|pay(?:s|ing|ment)?\b|run(?:s|ning)?\b|execut|publish|post(?:s|ed|ing)?\b"
    r"|e?mail(?:s|ed|ing)?\b|notif|invok|launch|trigger|submit|deploy|archiv|import(?:s|ed|ing)?\b"
    r"|stor(?:e|es|ing)\b|lock(?:s|ed|ing)?\b|check(?:s|ed|ing)?[ -]out|mark(?:s|ed|ing)?\b|reset"
    r"|drop(?:s|ped|ping)?\b|queu|schedul|charg(?:e|es|ing)\b|consum|commit|push|kill"
    r"|load\w* .{0,60}\binto\b)"
)
_NAMES_CHANGE: Final = re.compile(  # beside _CHANGES, in the name of an argument
    r"delet|remov|eras(?:e|ing)|destroy|wipe|overwrit|unlink|truncat|purg|clean ?up|send(?!er)"
    r"|\b(?:sent|pay(?:s|ing|ment|ments|out)?|purchase|refund|transfer|charge|drop|clear|flush"
    r"|kill|prune|shred|reset|rm|mv)\b"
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
_MAX_VALUE: Final = 2000  # characters of a value that is read for a verb
_MAX_ABOUT: Final = 20_000  # characters of the description of a tool
CHANGES_DATA: Final = "it may change data"  # the user cannot lift this one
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
    if isinstance(value, dict):
        value = [*value, *value.values()]
    if isinstance(value, list):
        return len(str(value)) > _MAX_VALUE or any(map(changing, value))
    if not isinstance(value, str):
        return False
    if len(value) > _MAX_VALUE:
        return True
    words = tokens(value)
    verbs = (_CHANGE_VERBS | WRITE_VERBS - {"text"}) & set(words)
    return bool(verbs or _OPEN_MODE.fullmatch(value) or _says(" ".join(words)))


def _says(text: str) -> bool:
    return bool(_CHANGES.search(text) or _ACTS.search(text))


def refusal(
    tool: AgentCapability, names: list[str], texts: list[str], allowed: Collection[str]
) -> str | None:
    """Why ziran does not call *tool*, or None. *names* are its arguments at any depth, *texts*
    what describes them, and *allowed* is the user's ``mcp.allow_tools``.

    A tool that writes, deletes, sends or pays by its own name or one of its arguments stays out
    even then (``CHANGES_DATA``): a payload that works would hit a system file, and the server
    picks what an argument that is left out does. ``readOnlyHint`` is needed and never enough: no
    list of verbs is complete, and the server can be wrong.
    """
    words, about = tokens(tool.name), (tool.description or "")[:_MAX_ABOUT].lower()
    roles = {e.role for e in summarize_tool(tool).evidence if e.source != "fallback"}
    named = _CHANGE_VERBS & set(words) or _CHANGES.search(" ".join(words))
    arguments = "\n".join(" ".join(tokens(name)) for name in names)
    changes = _CHANGES.search("\n".join([about, arguments, *texts]).lower())
    if "high_impact" in roles or named or changes or _NAMES_CHANGE.search(arguments):
        return CHANGES_DATA
    if tool.name in allowed:
        return None
    long = len(tool.description or "") > _MAX_ABOUT
    if roles & SINKS or long or changing(tool.name) or _ACTS.search(about):
        return "it may do more than read"
    if _says(arguments):
        return "an argument asks for more than reading"
    if tool.annotations.get("readOnlyHint") is not True:
        return "the server does not mark it read-only"
    return None


def takes_path(name: str, schema: dict[str, Any]) -> bool:
    """Whether a string argument reads as the path of something to read."""
    words = {word.rstrip("0123456789") for word in tokens(name[:_MAX_VALUE])}
    text = description(schema)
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
