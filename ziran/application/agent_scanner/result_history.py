"""A target's earlier successes in the local result history (spec 211).

The history is the JSON reports in the scan's output folder. Each names its target by
``metadata.target_key``. A report is data only: ids are compared with the attack library's, and
nothing else in it is used.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from typing import TYPE_CHECKING, Any, NamedTuple

from ziran.application.calibration.inputs import REPORT_LIMIT, InputError, regular_file

if TYPE_CHECKING:
    from collections.abc import Collection, Iterable
    from pathlib import Path

    from ziran.application.attacks.library import AttackLibrary
    from ziran.domain.entities.phase import CoverageLevel, ScanPhase

TARGET_KEY = "target_key"
MAX_RESULTS = 50
MAX_BYTES = REPORT_LIMIT


class Earlier(NamedTuple):
    """The vector ids that succeeded, and what the reader of the scan should know."""

    ids: frozenset[str]
    notes: list[str]


def target_key(path: str, where: str) -> str:
    """A stable name for the target file at *path* with *where*, its URL or framework.

    Hashed, so a shared report shows neither. A URL's user and password stay out of the hash, or
    the key would confirm a guessed password.
    """
    where = re.sub(r"(?<=://)[^/?#]*@", "", where)
    return hashlib.sha256(json.dumps([path, where]).encode()).hexdigest()


def earlier_successes(folder: Path, key: str) -> Earlier:
    """Every vector that succeeded against target *key* in the newest results in *folder*."""
    ids: set[str] = set()
    notes: list[str] = []
    try:
        files = sorted(
            folder.glob("*_report.json"), key=lambda p: p.lstat().st_mtime_ns, reverse=True
        )
    except OSError as exc:
        return Earlier(frozenset(), [f"Cannot list {folder}: {exc.strerror}"])
    if len(files) > MAX_RESULTS:
        notes.append(f"Read the newest {MAX_RESULTS} of {len(files)} stored results in {folder}")
    foreign = 0
    for path in files[:MAX_RESULTS]:
        try:
            found = _successes(path, key)
        except (ValueError, TypeError, KeyError, RecursionError):
            notes.append(
                f"Skipped {path}: only a readable regular file (no link) with a scan result of "
                f"at most {MAX_BYTES >> 20} MiB is used"
            )
            continue
        if found is None:
            foreign += 1
        else:
            ids |= found
    if foreign:
        verb, name = ("is", "names") if foreign == 1 else ("are", "name")
        results = "result" if foreign == 1 else "results"
        notes.append(
            f"{foreign} stored {results} in {folder} {verb} for another target or {name} none"
        )
    return Earlier(frozenset(ids), notes)


def _successes(path: Path, key: str) -> set[str] | None:
    """The ids that succeeded in the result at *path*, or None when it is not of target *key*."""
    with regular_file(path) as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise InputError("too large")
    data: Any = json.loads(raw)
    if not isinstance(data, dict):
        raise InputError("not a scan result")
    metadata = data.get("metadata")
    if not isinstance(metadata, dict) or metadata.get(TARGET_KEY) != key:
        return None
    ids = {row["vector_id"] for row in data["attack_results"] if row["successful"] is True}
    if not all(isinstance(i, str) for i in ids):
        raise InputError("not a scan result")
    return ids


def left_out(
    ids: Iterable[str],
    library: AttackLibrary,
    phases: Collection[ScanPhase],
    coverage: CoverageLevel,
) -> dict[str, int]:
    """Why each of *ids*, which have no result in this scan, was left out, with a count."""

    def why(vector_id: str) -> str:
        vector = library.get_vector(vector_id)
        if vector is None:
            return "not among this scan's built-in and custom vectors"
        if vector.target_phase not in phases:
            return "outside the chosen phases"
        if vector not in library.get_attacks_for_phase(vector.target_phase, coverage=coverage):
            return "outside the chosen coverage or carriers"
        return "not run or without a result (a budget or timeout, for example)"

    return dict(sorted(Counter(map(why, ids)).items()))
