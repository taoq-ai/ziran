"""Target text on the console: controls escaped, Rich markup inert, no line a CI command."""

from __future__ import annotations

import codecs
import sys
from typing import TYPE_CHECKING, Any, TextIO, cast

from rich.markup import escape

from ziran.domain.text import plain_line, printable, well_formed

if TYPE_CHECKING:
    from collections.abc import Iterable


def term(value: object) -> str:
    """*value* for a Rich string: controls and bidi backslash-escaped, markup shown as text."""
    return escape(printable(str(value)))


class PlainLines:
    """A text stream whose lines, as they reach the log, are no workflow command (spec 249)."""

    def __init__(self, stream: TextIO) -> None:
        self.stream = stream
        self._line = ""

    def write(self, text: str) -> int:
        plain, self._line = plain_line(well_formed(text), self._line)
        self.stream.write(plain)
        return len(text)

    def writelines(self, lines: Iterable[str]) -> None:
        for line in lines:
            self.write(line)

    def __getattr__(self, name: str) -> Any:
        return getattr(self.stream, name)


def guard_streams() -> None:
    """Put :class:`PlainLines` around stdout and stderr, for the rest of the process.

    They stay after ``cli.main(standalone_mode=False)`` returns: a caller that wants its own streams
    back sets ``sys.stdout`` and ``sys.stderr`` again.
    """
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name)
        if stream is None or isinstance(stream, PlainLines):
            continue
        if codecs.lookup(getattr(stream, "encoding", None) or "utf-8").name == "ascii":
            stream.reconfigure(encoding="utf-8")  # click would write past us to do the same
        setattr(sys, name, PlainLines(stream))


def print_command(line: str) -> None:
    """Print a workflow command that ziran built itself."""
    print(line, file=cast("TextIO", getattr(sys.stdout, "stream", sys.stdout)))
