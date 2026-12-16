"""Bounded local calibration inputs. Keep the original bytes for digest checks."""

import json
import os
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, BinaryIO, TypeVar

from pydantic import BaseModel

LIMIT = 1 << 20
T = TypeVar("T", bound=BaseModel)


class InputError(ValueError):
    """Invalid file input, distinct from a well-formed but stale release."""


@contextmanager
def regular_file(path: Path) -> Iterator[BinaryIO]:
    try:
        if not stat.S_ISREG(path.lstat().st_mode):
            raise InputError("Expected a regular file")
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
        with os.fdopen(os.open(path, flags), "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise InputError("Expected a regular file")
            yield stream
    except OSError as exc:
        raise InputError("Cannot read calibration input") from exc


def read_bytes(path: Path) -> bytes:
    with regular_file(path) as stream:
        data = stream.read(LIMIT + 1)
    if not data or len(data) > LIMIT:
        raise InputError("Expected a nonempty file of at most 1 MiB")
    return data


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    values = dict(pairs)
    if len(values) != len(pairs):
        raise InputError("Duplicate JSON key")
    return values


def _invalid_constant(value: str) -> None:
    raise InputError("Invalid JSON number")


def decode(data: bytes, model: type[T]) -> T:
    try:
        raw = json.loads(
            data.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_invalid_constant
        )
        return model.model_validate(raw)
    except (ValueError, RecursionError) as exc:
        raise InputError("Invalid calibration input") from exc
