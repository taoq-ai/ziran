"""Private, append-only flag confirmations and role reports."""

import os
from collections.abc import Callable, Iterable, Mapping
from datetime import date
from pathlib import Path
from typing import Any, Literal

from pydantic import Field

from ziran.application.calibration.inputs import LIMIT, InputError, decode, regular_file

from .linkage import canonical, sha
from .schema import Model, PanelRecord, Row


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


def roles_digest(panels: Iterable[PanelRecord]) -> str:
    from .role_calibration import proofs

    records = []
    for panel in panels:
        for binding in panel.bindings:
            if binding.label is not None:
                raise ValueError("use label-free panel inputs")
            records.append((binding.binding_id, sorted(proofs(binding))))
    return sha(canonical(sorted(records)).encode())


def read(path: Path) -> list[Entry]:
    if not path.exists() and not path.is_symlink():
        return []
    entries = []
    with regular_file(path) as stream:
        while line := stream.readline(LIMIT + 1):
            record = line.removesuffix(b"\n")
            if len(record) > LIMIT:
                raise InputError("Ledger record exceeds 1 MiB")
            entries.append(decode(record, Entry))
    if not entries or any(set(e.reserve_read) != {"roles", "flags"} for e in entries):
        raise InputError("Invalid reserve history")
    return entries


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
    prior_digest: str | None = None,
    role_keys: tuple[str, ...] = (),
    role_components: tuple[str, ...] = (),
    role_reserve: tuple[str, ...] = (),
    role_digest: str | None = None,
    role_look: Callable[[tuple[str, ...]], dict[str, Any]] | None = None,
    issued_hash: Callable[[dict[str, Outcome]], str] | None = None,
) -> Entry:
    """Serialize issuance. A crash leaves a lock for manual exposure review."""
    lock = path.with_name(path.name + ".lock")
    lock.touch(exist_ok=False)
    try:
        history = read(path)
    except InputError:
        lock.unlink()
        raise
    same = [e for e in history if e.data_version == data_version and e.kind == "confirmatory"]

    if prior_digest is not None and not any(
        e.issued_digest == prior_digest and e.roles_digest and not e.error for e in same
    ):
        lock.unlink()
        raise ValueError("Reconcile ledger with the locked issuance before opening labels")

    def entry_id(selected: tuple[str, ...]) -> str:
        return sha(canonical([data_version, pre_look_digest, sorted(selected)]).encode())

    if (components or cells) and (not pre_look_digest or not flags_plan_sha256 or not digest):
        lock.unlink()
        raise ValueError("freeze flags before a look")
    if role_digest is not None and (not pre_look_digest or not role_look):
        lock.unlink()
        raise ValueError("freeze roles before a look")
    for entry in same:
        if entry.pre_look_digest != pre_look_digest:
            continue
        requested = tuple(k for k in (*components, *role_components) if k in entry.components_read)
        if entry.reserve_read["flags"]:
            requested += reserve
        if entry.reserve_read["roles"]:
            requested += role_reserve
        if entry.id == entry_id(requested):
            lock.unlink()
            if entry.error:
                raise ValueError("previous look failed")
            return entry

    def choose(
        part: Literal["flags", "roles"],
        panel: tuple[str, ...],
        backup: tuple[str, ...],
        keys: tuple[str, ...],
    ) -> tuple[dict[str, Outcome], tuple[str, ...], tuple[str, ...]]:
        is_role = part == "roles"
        previous = [
            e
            for e in same
            if (
                e.roles_digest is not None
                if is_role
                else e.flags or e.reserve_read["flags"] or (e.error and e.rows_digest)
            )
        ]
        for e in previous:
            unchanged = (
                e.roles_digest == role_digest and e.typing_plan_sha256 == typing_plan_sha256
                if is_role
                else e.rows_digest == digest and e.flags_plan_sha256 == flags_plan_sha256
            )
            # A fresh artifact nonce cannot turn a failed look into a new experiment.
            if unchanged and e.error:
                lock.unlink()
                raise ValueError("previous look failed")
            outcomes = e.roles if is_role else e.flags
            if keys and outcomes.keys() != set(keys):
                continue
            if unchanged and any(v.status == "looked" for v in outcomes.values()):
                return (
                    {
                        k: Outcome(status="carried", source=e.id, outcome=v.outcome)
                        for k, v in outcomes.items()
                    },
                    (),
                    (),
                )
        if not previous:
            return {}, tuple(sorted(panel)), ()
        if backup and not any(e.reserve_read[part] for e in previous):
            return {}, (), tuple(sorted(backup))
        return {k: Outcome(status="untested") for k in keys or getattr(previous[-1], part)}, (), ()

    flags, test, fresh = (
        choose("flags", components, reserve, cells) if components or cells else ({}, (), ())
    )
    roles, rtest, rfresh = (
        choose("roles", role_components, role_reserve, role_keys)
        if role_digest is not None
        else ({}, (), ())
    )
    selected = test + fresh + rtest + rfresh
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
        if test or fresh:
            flags = {k: Outcome(status="looked", outcome=v) for k, v in look(test or fresh).items()}
        if (rtest or rfresh) and role_look:
            roles = {
                k: Outcome(status="looked", outcome=v)
                for k, v in role_look(rtest or rfresh).items()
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
        roles=roles,
        roles_digest=role_digest,
        components_read=test + rtest,
        reserve_read={"flags": fresh, "roles": rfresh},
        error=type(failure).__name__ if failure else None,
    )
    record = entry.model_dump_json().encode()
    if len(record) > LIMIT:
        # Keep the exposure even when the outcome itself cannot be stored.
        failure = InputError("Ledger record exceeds 1 MiB")
        entry = entry.model_copy(
            update=dict(flags={}, roles={}, issued_digest="", error="InputError")
        )
        record = entry.model_dump_json().encode()
        if len(record) > LIMIT:
            raise failure  # Leave the lock for manual exposure review.
    with path.open("a+b") as out:
        if history:
            out.seek(-1, os.SEEK_END)
            if out.read(1) != b"\n":
                out.write(b"\n")
        out.write(record + b"\n")
        out.flush()
        os.fsync(out.fileno())
    lock.unlink()
    if failure:
        raise failure
    return entry
