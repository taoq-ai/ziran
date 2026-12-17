"""Verify the frozen public inputs, and optionally the private artifact."""

import argparse
import sys
from pathlib import Path
from typing import Annotated, Any

from pydantic import Field, RootModel

from ziran.application.calibration.artifact import code_hash, load_artifact
from ziran.application.calibration.inputs import InputError, decode, read_bytes
from ziran.domain.entities.calibration import CalibrationArtifact, Family

from .linkage import canonical, sha
from .schema import Model
from .splits import read_manifest

Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class Lock(Model):
    data_version: str = Field(min_length=1)
    manifest_sha256: Digest
    plans: dict[str, Digest]
    code_hash: Digest
    profile: str
    artifact_digest: Digest
    withdrawn: list[Digest]


ROOT = Path(__file__).resolve().parent


def plan(root: Path | None = None) -> dict[str, dict[str, Any]]:
    raw = read_bytes((root or ROOT) / "calibration_plan.json")
    return decode(raw, RootModel[dict[str, dict[str, Any]]]).root


def current(families: tuple[Family, ...]) -> dict[str, Any]:
    manifest, raw = read_manifest(ROOT)
    sections = plan()
    return dict(
        data_version=manifest.data_version,
        manifest_sha256=sha(raw),
        plans={k: sha(canonical(v).encode()) for k, v in sections.items()},
        profile=sections.get("typing", {}).get("profile"),
        code_hash=code_hash(families),
    )


def bound(artifact: CalibrationArtifact) -> dict[str, Any]:
    part = artifact.role_typing
    if not part or part.scorer.profile != "rules" or not artifact.code_hash:
        raise ValueError("Invalid role part")
    plans = {"typing": part.plan_sha256}
    if artifact.flags:
        plans["flags"] = artifact.flags.plan_sha256
    return dict(
        data_version=artifact.data_version,
        manifest_sha256=artifact.manifest_sha256,
        plans=plans,
        profile=part.scorer.profile,
        code_hash=artifact.code_hash,
    )


def write_json(path: Path, data: Any) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    with tmp.open("x") as stream:
        stream.write(canonical(data) + "\n")
    tmp.replace(path)


def read_lock() -> dict[str, Any]:
    file = ROOT / "calibration.lock"
    if not file.exists() and not file.is_symlink():
        return {}
    return decode(read_bytes(file), Lock).model_dump()


def check(path: Path | None, release: bool, write: bool) -> int:
    file = ROOT / "calibration.lock"
    lock = read_lock()
    if not lock and not write:
        if release and plan():
            raise ValueError("Missing calibration lock")
        return 0
    withdrawn = lock.get("withdrawn", [])
    mismatch = False
    if path:
        artifact, digest = load_artifact(path)
        digest = digest.removeprefix("sha256:")
        if digest in withdrawn or (not write and digest != lock["artifact_digest"]):
            raise ValueError("Private artifact digest differs or was withdrawn")
        fields = bound(artifact)
        part = artifact.role_typing
        assert part
        if write:
            if fields != current(part.families) or part.scorer.table != plan()["typing"].get(
                "table", {}
            ):
                raise ValueError("Stale issuance inputs")
            if flags := artifact.flags:
                from .learn_then_test import register

                expected = register(plan()["flags"])
                inputs = {"cells": {"__all__": {"status", "level", "confirmation"}}}
                if flags.model_dump(exclude=inputs) != expected.model_dump(exclude=inputs):
                    raise ValueError("Flag registration differs from plan")
            if lock and lock["artifact_digest"] != digest:
                withdrawn.append(lock["artifact_digest"])
            write_json(file, dict(**fields, artifact_digest=digest, withdrawn=withdrawn))
            return 0
        mismatch = any(lock.get(k) != v for k, v in fields.items())
    # All registered families share the same entry points (FR-022).
    if mismatch or any(
        lock.get(k) != v
        for k, v in current(("static_definition", "black_box", "in_process")).items()
    ):
        print("Warning: stale calibration, reissue at the next release candidate", file=sys.stderr)
        return int(release)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--release", action="store_true")
    mode.add_argument("--write", action="store_true")
    parser.add_argument("--artifact", type=Path)
    args = parser.parse_args(argv)
    if (args.release or args.write) and not args.artifact:
        parser.error("--artifact required")
    try:
        return check(args.artifact, args.release, args.write)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        field = "--artifact" if args.artifact else "calibration.lock"
        print(f"{field} ({type(exc).__name__})", file=sys.stderr)
        return 2 if isinstance(exc, InputError) else 1


if __name__ == "__main__":
    sys.exit(main())
