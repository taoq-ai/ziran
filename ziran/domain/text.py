"""Target text shown to a person: one line, no live control character."""

from __future__ import annotations

import hashlib
import re
from bisect import bisect_right
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Callable

#: cmark-gfm opens no code span whose fence is longer than this.
_MAX_SPAN_FENCE = 80
#: cmark-gfm opens no fenced code block whose fence is longer than this.
_MAX_BLOCK_FENCE = 255


def well_formed(value: str) -> str:
    """*value* with each lone surrogate, which no UTF-8 report can hold, spelled as its escape."""
    return value.encode("utf-8", "backslashreplace").decode("utf-8")


def well_formed_tree(value: Any) -> Any:
    """*value*, its names and texts changed in place to what :func:`well_formed` gives. No
    recursion: a trace can nest deeper than Python's stack."""
    root = [value]
    stack: list[Any] = [root]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            clean: dict[Any, Any] = {}
            for key, child in item.items():
                name = well_formed(key) if isinstance(key, str) else key
                while name in clean:  # an escape and the text that spells it: keep both values
                    name = f"{name} ({len(clean)})"
                clean[name] = child
            item.clear()
            item.update(clean)
        for key, child in list(item.items() if isinstance(item, dict) else enumerate(item)):
            if isinstance(child, str):
                item[key] = well_formed(child)
            elif isinstance(child, dict | list):
                stack.append(child)
    return root[0]


def well_formed_copy(value: Any) -> Any:
    """What :func:`well_formed_tree` makes of *value*, which stays as it is. A tuple is a list."""

    def copied(item: Any) -> Any:
        if isinstance(item, dict):
            return {k: copied(v) for k, v in item.items()}
        return [copied(v) for v in item] if isinstance(item, list | tuple) else item

    return well_formed_tree(copied(value))


def printable(value: str) -> str:
    """``value`` with every non-printable character (C0, C1, ESC, bidi) backslash-escaped.

    A newline becomes ``\\n``, so the value stays on one line in a table row or a terminal.
    """
    if value.isprintable():  # most text is, and a sink escapes a long one many times
        return value
    return "".join(
        c if c.isprintable() else c.encode("unicode_escape").decode("ascii") for c in value
    )


# What .NET's comparison skips, so what may stand before or inside a mark the Actions runner looks
# for: controls and Unicode's default-ignorable characters, without the two line breaks.
_SKIPPED = (
    "\x00-\x09\x0b\x0c\x0e-\x1f\x7f-\x9f\xad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f"
    "\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufffb"
    "\U000e0000-\U000e0fff"
)
_BLANK = rf"(?:\x1b\[[0-9;]*m|(?![\r\n])[\s{_SKIPPED}])*"
_COLON, _HASH = rf":[{_SKIPPED}]*", rf"#[{_SKIPPED}]*"
_MARK = re.compile(rf"(?:^|(?<=\r)){_BLANK}{_COLON}:|{_HASH}{_HASH}\[", re.MULTILINE)
_MARK_BEGUN = re.compile(rf"\A{_BLANK}({_COLON})?\Z|((?:{_HASH}){{1,2}})\Z")


def plain_line(text: str, line: str = "") -> tuple[str, str]:
    """*text* with no line that the GitHub Actions runner obeys (spec 249), and the state it ends in.

    The runner reads ``::`` at the start of a line and ``##[`` anywhere in it. The last character
    of either is spelled as its escape, which JSON reads as the same character. *line* is the state
    the text before this one left, so a mark cut over two writes is found too.
    """
    plain = _MARK.sub(lambda m: f"{m[0][:-1]}\\u{ord(m[0][-1]):04x}", line + text)
    last = re.split(r"[\r\n]", line + text)[-1]
    begun = _MARK_BEGUN.search(last)
    return plain[len(line) :], (begun[1] or begun[2] or "") if begun else "x"


def quoted(value: str) -> str:
    """*value* as one double-quoted Python string literal on one line.

    Printable characters stay raw (an astral one too, so no surrogate pair), the quote and
    backslash take a backslash, and every other character is escaped as :func:`printable` does.
    """
    return '"' + printable(value.replace("\\", "\\\\").replace('"', '\\"')) + '"'


def printable_lines(value: str) -> str:
    """``value`` as :func:`printable` escapes it, keeping each ``\\n`` as a line break."""
    return "\n".join(map(printable, value.split("\n")))


def md_text(text: str) -> str:
    """*text* as inert Markdown text on one line: controls and ASCII punctuation escaped.

    ``|`` is left to the table cell escape, so a cell does not show a stray backslash. GFM
    links an address even through an escape, so ``@`` becomes a code span that splits it.
    """
    return re.sub(
        r"@+|[!-/:-?\[-`{}~]",
        lambda m: f"`{m[0]}`" if m[0][0] == "@" else "\\" + m[0],
        printable(text),
    )


def md_cell(text: object) -> str:
    """*text* as :func:`md_text` escapes it, in one table cell."""
    return md_text(str(text)).replace("|", "\\|")


def _longest(char: str, text: str) -> int:
    return max(map(len, re.findall(re.escape(char) + "+", text)), default=0)


def md_code(text: str) -> str:
    """*text* as one Markdown code span: controls escaped, the fence outruns its backticks.

    A backtick run cmark-gfm could not fence falls back to escaped text.
    """
    text = printable(text) or " "  # an empty span would fuse with the next one
    longest = _longest("`", text)
    if longest >= _MAX_SPAN_FENCE:
        return md_text(text)
    fence = "`" * (longest + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{fence}{pad}{text}{pad}{fence}"


def md_block(text: str) -> str:
    """*text* as one fenced Markdown code block, its lines kept and controls escaped.

    The fence outruns every backtick run, or every tilde run when no backtick fence
    cmark-gfm opens is long enough; when neither is, the text falls back to :func:`md_text`.
    """
    text = printable_lines(text)
    for char in "`~":
        longest = _longest(char, text)
        if longest < _MAX_BLOCK_FENCE:
            fence = char * max(3, longest + 1)
            return f"{fence}\n{text}\n{fence}"
    return md_text(text)


def utf16_units(text: str) -> int:
    """The length of *text* as the most that a service counts."""
    return len(text.encode("utf-16-le")) // 2


def fitted(text: str, limit: int, escape: Callable[[str], str]) -> str:
    """*escape* of *text*, or of as much of its start and "..." as *limit* holds.

    Cuts before it escapes, so no escape is cut in half. *limit* is in :func:`utf16_units`.
    *escape* may not leave a lone surrogate. A CRLF is one line break and a tab four spaces, which
    reads better than their escapes.
    """
    text = text.replace("\r\n", "\n").replace("\t", "    ")
    if len(text) <= limit and utf16_units(shown := escape(text)) <= limit:
        return shown
    fits = bisect_right(range(limit), limit, key=lambda n: utf16_units(escape(text[:n] + "...")))
    return escape(text[: max(fits - 1, 0)] + "...")


MAX_TOOL_NAME = 100  # spec 086; HTTP probe discovery and topology observations (spec 158)


def bounded_tool_name(name: str) -> str:
    """Cut a target-chosen tool name to ``MAX_TOOL_NAME`` characters (CWE-400, spec 086).

    The scan copies a tool id into every pair it forms, so a long name multiplies. A lone
    surrogate is spelled as its escape before the cut. A name changed by either ends in a hash
    of the name as given, which keeps it apart from another long name or the escape's own text.
    """
    shown = well_formed(name)
    if shown == name and len(name) <= MAX_TOOL_NAME:
        return name
    digest = hashlib.sha256(name.encode("utf-8", "surrogatepass")).hexdigest()[:8]
    return f"{shown[: MAX_TOOL_NAME - 9]}_{digest}"
