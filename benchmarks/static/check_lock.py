"""Verify the frozen public inputs, and optionally the private artifact."""

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from ziran.application.calibration.artifact import code_hash, load_artifact
from ziran.domain.entities.calibration import CalibrationArtifact, Family

from .ledger import canonical
from .linkage import sha

ROOT = Path(__file__).resolve().parent


def plan() -> dict[str, Any]:
    return json.loads((ROOT / "calibration_plan.json").read_bytes())


def current(families: tuple[Family, ...]) -> dict[str, Any]:
    manifest = (ROOT / "manifest.json").read_bytes()
    sections = plan()
    return dict(
        data_version=json.loads(manifest)["data_version"],
        manifest_sha256=sha(manifest),
        plans={k: sha(canonical(v).encode()) for k, v in sections.items()},
        profile=sections.get("typing", {}).get("profile"),
        code_hash=code_hash(families),
    )


def bound(artifact: CalibrationArtifact) -> dict[str, Any]:
    part = artifact.role_typing
    if not part or part.scorer.profile != "rules" or not artifact.code_hash:
        raise ValueError("Invalid role part")
    return dict(
        data_version=artifact.data_version,
        manifest_sha256=artifact.manifest_sha256,
        plans={"typing": part.plan_sha256},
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
    return json.loads(file.read_bytes()) if file.exists() else {}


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
        print(f"Calibration check failed ({type(exc).__name__})", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
