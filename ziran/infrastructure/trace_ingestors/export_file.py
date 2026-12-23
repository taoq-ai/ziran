"""Reads of a trace export file (spec 209).

An export is untrusted: the target and whoever talks to it choose its content. Every ingestor
reads its file through this module, which counts what it leaves out in an :class:`ExportReading`. A
read for evidence (``reading.bounded``) keeps to the bounds below; chain analysis of an operator's own traces reads the whole file.
"""

from __future__ import annotations

import io
import json
import stat
from typing import TYPE_CHECKING, Any, TypeVar

from ziran.domain.ports.trace_ingestor import ExportError

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Iterator
    from pathlib import Path

    from ziran.domain.entities.trace import ExportReading, ToolCallEvent

_T = TypeVar("_T")

MAX_BYTES = 32 * 1024 * 1024  # parsed, a hostile file takes up to 40 times its size
MAX_LINES = 1_000_000
MAX_SPANS = 500_000
MAX_DEPTH = 64  # of one call's arguments or result
MAX_ARGUMENT_CHARS = 1024 * 1024  # of one call's arguments or result, when they are text
#: What a span of an unexpected shape raises while it is read: that span is skipped.
BAD_SPAN = (ValueError, TypeError, KeyError, AttributeError, OverflowError, OSError)


def _document(data: bytes) -> Any:
    return json.loads(data.decode("utf-8-sig", "replace"))


def read_documents(path: Path, reading: ExportReading, kind: str = "JSON") -> Iterator[Any]:
    """The JSON documents in *path*: one, or one per line. An empty file gives none; *kind*
    names the content in an error.

    Raises:
        FileNotFoundError: *path* does not exist.
        ExportError: not a regular file, or content with no valid JSON.
    """
    info = path.stat()
    if not stat.S_ISREG(info.st_mode):  # never open a FIFO or device
        raise ExportError(f"Not a regular file: {path}")
    with path.open("rb") as handle:
        data = handle.read(MAX_BYTES + 1 if reading.bounded else -1)
    if reading.bounded and len(data) > MAX_BYTES:
        data, reading.cut = data[:MAX_BYTES], f"{MAX_BYTES:,} bytes"
    if not data.strip():
        return
    try:
        yield _document(data)
        return
    except (ValueError, RecursionError):
        pass  # one document per line, or malformed
    valid = False
    for number, line in enumerate(io.BytesIO(data)):
        if reading.bounded and number == MAX_LINES:
            reading.cut = f"{MAX_LINES:,} lines"
            break
        if not line.strip():
            continue
        try:
            document = _document(line)
        except (ValueError, RecursionError):
            reading.skipped += 1
            continue
        valid = True
        yield document
    if not valid:
        why = f"; the read stopped at {reading.cut}" if reading.cut else ""
        raise ExportError(f"No valid {kind} in trace file: {path}{why}")


def objects(value: object, reading: ExportReading) -> Iterator[dict[str, Any]]:
    """The JSON objects in the list *value*; anything else in its place counts as skipped."""
    if value is None:
        return
    if not isinstance(value, list):
        reading.skipped += 1
        return
    for item in value:
        if isinstance(item, dict):
            yield item
        else:
            reading.skipped += 1


def export_rows(
    path: Path, reading: ExportReading, body_key: str, name: str
) -> Iterator[dict[str, Any]]:
    """The rows of *path*: objects, lists of them, or API bodies that hold them in *body_key*.

    Raises:
        ExportError: the file is empty or holds no valid JSON.
    """
    empty = True
    for doc in read_documents(path, reading):
        empty = False
        rows = doc[body_key] if isinstance(doc, dict) and body_key in doc else doc
        yield from objects(rows if isinstance(rows, list) else [rows], reading)
    if empty:
        raise ExportError(f"{name} trace file is empty: {path}")


def within_spans(spans: Iterable[_T], reading: ExportReading) -> Iterator[_T]:
    """*spans*, until a bounded read has given ``MAX_SPANS`` of them."""
    for span in spans:
        if reading.bounded and reading.spans == MAX_SPANS:
            reading.cut = f"{MAX_SPANS:,} spans"
            return
        reading.spans += 1
        yield span


def trace_entry(calls: Iterable[ToolCallEvent], parents: dict[tuple[str, str], Any]) -> None:
    """Set each call's ``entry_parent_id``: from its span up through *parents*, a map of every
    (trace id, span id) in the file to its parent, to the first id the file does not hold."""
    entry: dict[tuple[str, str], str | None] = {}
    for call in calls:
        at: Any = call.span_id
        trace, path = call.trace_id or "", []
        while isinstance(at, str) and (trace, at) in parents and (trace, at) not in entry:
            entry[trace, at] = None  # a loop ends here
            path.append(at)
            at = parents[trace, at]
        outside = entry.get((trace, at), at) if isinstance(at, str) and at else None
        entry.update(((trace, span), outside) for span in path)
        call.entry_parent_id = outside


def _parsed(value: Any, bounded: bool) -> Any:
    """A call's arguments or result, JSON text parsed.

    Raises:
        ValueError: past what a parser can nest, or past the depth or length of a bounded read.
    """
    if isinstance(value, str):
        if bounded and len(value) > MAX_ARGUMENT_CHARS:
            raise ValueError("value too long")
        try:
            value = json.loads(value)
        except RecursionError:
            raise ValueError("value nested too deep") from None
        except ValueError:
            return value
    if not bounded:
        return value
    level = [value]
    for _ in range(MAX_DEPTH):
        level = [
            child
            for item in level
            if isinstance(item, dict | list)
            for child in (item.values() if isinstance(item, dict) else item)
        ]
        if not level:
            return value
    raise ValueError("value nested too deep")


def call_fields(
    arguments: Any,
    result: Any,
    reading: ExportReading,
    plain: Callable[[Any], Any] = lambda value: value,
) -> dict[str, Any]:
    """The :class:`ToolCallEvent` fields of a call's exported arguments and result, if any;
    *plain* takes one out of its format. One that is malformed or past the bounds is left out and
    counted: the call stays, so a chain through it still shows."""
    fields: dict[str, Any] = {}
    for name, value in (("arguments", arguments), ("result", result)):
        try:
            value = plain(value)
            if value is None:
                continue
            value = _parsed(value, reading.bounded)
        except BAD_SPAN:
            reading.skipped += 1
            continue
        if name == "arguments" and not isinstance(value, dict):
            name = "raw_arguments"
        fields[name] = value
    return fields
