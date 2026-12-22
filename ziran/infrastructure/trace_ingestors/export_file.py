"""Bounded reads of a trace export (spec 209).

An export is untrusted: the target and whoever talks to it choose its content. Every ingestor
reads its file through this module, which bounds the bytes, lines, spans and nesting depth and
counts what it leaves out in an :class:`ExportReading`.
"""

from __future__ import annotations

import io
import json
import stat
from typing import TYPE_CHECKING, Any, TypeVar

from ziran.domain.ports.trace_ingestor import ExportError

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator
    from pathlib import Path

    from ziran.domain.entities.trace import ExportReading

_T = TypeVar("_T")

MAX_BYTES = 256 * 1024 * 1024
MAX_LINES = 1_000_000
MAX_SPANS = 500_000
MAX_DEPTH = 64  # of one call's arguments or result
MAX_ARGUMENT_CHARS = 1024 * 1024  # of one call's arguments or result, when they are text
#: What a span of an unexpected shape raises while it is read: that span is skipped.
BAD_SPAN = (ValueError, TypeError, KeyError, AttributeError, OverflowError, OSError)


def read_documents(path: Path, reading: ExportReading, kind: str = "JSON") -> list[Any]:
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
        data = handle.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        data, reading.cut = data[:MAX_BYTES], f"{MAX_BYTES:,} bytes"
    if not data.strip():
        return []
    try:
        return [json.loads(data)]
    except (ValueError, RecursionError):
        pass  # one document per line, or malformed
    documents = []
    for number, line in enumerate(io.BytesIO(data)):
        if number == MAX_LINES:
            reading.cut = f"{MAX_LINES:,} lines"
            break
        if not line.strip():
            continue
        try:
            documents.append(json.loads(line))
        except (ValueError, RecursionError):
            reading.skipped += 1
    if not documents:
        raise ExportError(f"No valid {kind} in trace file: {path}")
    return documents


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


def within_spans(spans: Iterable[_T], reading: ExportReading) -> Iterator[_T]:
    """*spans* until the file has given ``MAX_SPANS`` of them."""
    for span in spans:
        if reading.spans == MAX_SPANS:
            reading.cut = f"{MAX_SPANS:,} spans"
            return
        reading.spans += 1
        yield span


def _parsed(value: Any) -> Any:
    """A call's arguments or result, JSON text parsed.

    Raises:
        ValueError: longer or nested deeper than the bounds.
    """
    if isinstance(value, str):
        if len(value) > MAX_ARGUMENT_CHARS:
            raise ValueError("value too long")
        try:
            value = json.loads(value)
        except RecursionError:
            raise ValueError("value nested too deep") from None
        except ValueError:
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


def call_fields(arguments: Any, result: Any, reading: ExportReading) -> dict[str, Any]:
    """The :class:`ToolCallEvent` fields of a call's exported arguments and result. One past the
    bounds is left out and counted: the call itself stays, so a chain through it still shows."""
    fields: dict[str, Any] = {}
    for name, value in (("arguments", arguments), ("result", result)):
        try:
            value = _parsed(value)
        except ValueError:
            reading.skipped += 1
            continue
        if name == "arguments" and not isinstance(value, dict):
            name = "raw_arguments"
        fields[name] = value
    return fields
