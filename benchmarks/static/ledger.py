"""Private, append-only flag confirmations. Roles are reserved for spec 199."""

import json
import os
from collections.abc import Callable, Iterable, Mapping
from datetime import date
from pathlib import Path
from typing import Any, Literal

from pydantic import Field

from .linkage import sha
from .schema import Model, Row


class Outcome(Model):
    status: Literal["looked", "carried", "untested"]
    source: str | None = None
    outcome: Any = None


class Entry(Model):
    id: str
    date: str
    code_hash: str
    data_version: str
    typing_plan_sha256: str
    flags_plan_sha256: str
    pre_look_digest: str
    issued_digest: str
    rows_digest: str
    roles_digest: str | None = None
    flags: dict[str, Outcome]
    roles: dict[str, Outcome] = Field(default_factory=dict)
    components_read: tuple[str, ...]
    reserve_read: dict[Literal["flags", "roles"], tuple[str, ...]]
    kind: Literal["confirmatory", "descriptive"] = "confirmatory"
    error: str | None = None


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def rows_digest(rows: Iterable[Row | Mapping[str, Any]]) -> str:
    records = []
    for row in rows:
        data = row.model_dump() if isinstance(row, Row) else row
        records.append(
            canonical(
                [data[k] for k in ("item", "source", "sink", "policy", "mode", "tier")]
                + [data.get("level")]
            )
        )
    return sha(canonical(sorted(records)).encode())


def read(path: Path) -> list[Entry]:
    return (
        [Entry.model_validate_json(line) for line in path.read_bytes().splitlines()]
        if path.exists()
        else []
    )


def issue(
    *,
    path: Path,
    data_version: str,
    code_hash: str,
    typing_plan_sha256: str,
    flags_plan_sha256: str,
    components: tuple[str, ...],
    reserve: tuple[str, ...],
    digest: str,
    pre_look_digest: str,
    look: Callable[[tuple[str, ...]], dict[str, Any]],
    cells: tuple[str, ...] = (),
    issued_hash: Callable[[dict[str, Outcome]], str] | None = None,
) -> Entry:
    """Serialize issuance. A crash leaves a lock for manual exposure review."""
    lock = path.with_name(path.name + ".lock")
    lock.touch(exist_ok=False)
    history = read(path)
    same = [e for e in history if e.data_version == data_version and e.kind == "confirmatory"]

    def entry_id(selected: tuple[str, ...]) -> str:
        return sha(canonical([data_version, pre_look_digest, sorted(selected)]).encode())

    for entry in same:
        requested = (
            components if entry.components_read else reserve if entry.reserve_read["flags"] else ()
        )
        if entry.id == entry_id(requested):
            lock.unlink()
            if entry.error:
                raise ValueError("previous look failed")
            return entry
    source = next(
        (
            e
            for e in same
            if e.flags_plan_sha256 == flags_plan_sha256
            and e.rows_digest == digest
            and not e.error
            and any(f.status == "looked" for f in e.flags.values())
        ),
        None,
    )
    flags = {}
    test: tuple[str, ...] = ()
    fresh: tuple[str, ...] = ()
    if source:
        flags = {
            k: Outcome(status="carried", source=source.id, outcome=v.outcome)
            for k, v in source.flags.items()
        }
    elif not same:
        test = tuple(sorted(components))
    elif not any(e.reserve_read["flags"] for e in same):
        fresh = tuple(sorted(reserve))
    selected = test or fresh
    used = {
        k
        for e in history
        for k in (*e.components_read, *e.reserve_read["flags"], *e.reserve_read["roles"])
    }
    if used.intersection(selected) or len(set(selected)) != len(selected):
        lock.unlink()
        raise ValueError("component already exposed")
    failure = None
    try:
        if selected:
            flags = {k: Outcome(status="looked", outcome=v) for k, v in look(selected).items()}
        elif not source:
            flags = {
                k: Outcome(status="untested")
                for k in cells or (tuple(same[-1].flags) if same else ())
            }
        issued = (
            issued_hash(flags)
            if issued_hash
            else sha(
                canonical([pre_look_digest, {k: v.model_dump() for k, v in flags.items()}]).encode()
            )
        )
    except Exception as exc:
        failure = exc
        issued = ""
    entry = Entry(
        id=entry_id(selected),
        date=date.today().isoformat(),
        code_hash=code_hash,
        data_version=data_version,
        typing_plan_sha256=typing_plan_sha256,
        flags_plan_sha256=flags_plan_sha256,
        rows_digest=digest,
        pre_look_digest=pre_look_digest,
        issued_digest=issued,
        flags=flags,
        components_read=test,
        reserve_read={"flags": fresh, "roles": ()},
        error=type(failure).__name__ if failure else None,
    )
    with path.open("ab") as out:
        out.write(entry.model_dump_json().encode() + b"\n")
        out.flush()
        os.fsync(out.fileno())
    lock.unlink()
    if failure:
        raise failure
    return entry
