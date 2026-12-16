"""Read a local artifact once and project only the public fields."""

from collections.abc import Iterable
from hashlib import sha256
from pathlib import Path

from ziran.application.calibration import family
from ziran.domain.entities.calibration import (
    CalibrationArtifact,
    CalibrationBlock,
    Family,
    PartStatus,
    RoleBlock,
    RoleBlockEntry,
)

LIMIT = 1 << 20


def code_hash(families: Iterable[Family]) -> str:
    digest = sha256()
    try:
        for path in family.hashed_paths(families):
            digest.update((family.ROOT / path).read_bytes())
    except (OSError, SyntaxError, ImportError):
        return ""
    return digest.hexdigest()


def load_artifact(path: Path, scanned_root: Path | None = None) -> tuple[CalibrationArtifact, str]:
    try:
        if scanned_root and (
            path.absolute().is_relative_to(scanned_root.absolute())
            or path.resolve().is_relative_to(scanned_root.resolve())
        ):
            raise ValueError("Calibration file inside the scanned root")
        if not path.is_file():
            raise ValueError("Expected a regular calibration file")
        with path.open("rb") as stream:
            data = stream.read(LIMIT + 1)
    except (OSError, RuntimeError) as exc:
        raise ValueError("Cannot read calibration file") from exc
    if len(data) > LIMIT:
        raise ValueError("Calibration file exceeds 1 MiB")
    return CalibrationArtifact.model_validate_json(data), "sha256:" + sha256(data).hexdigest()


def block(
    loaded: tuple[CalibrationArtifact, str], kind: Family | None, typed: bool
) -> CalibrationBlock:
    artifact, digest = loaded
    part = artifact.role_typing
    roles = None
    if part:
        status: PartStatus = "applied"
        if part.scorer.profile != "rules":
            status = "unsupported_profile"
        elif not artifact.code_hash or artifact.code_hash != code_hash(part.families):
            status = "stale_calibration"
        elif kind not in part.families:
            status = "unsupported_population"
        roles = RoleBlock(
            status=status,
            profile=part.scorer.profile,
            population=part.population,
            plan_sha256=part.plan_sha256,
            roles={
                r: RoleBlockEntry(status=e.status, alpha=e.alpha, delta=e.delta)
                for r, e in part.roles.items()
            },
        )
    return CalibrationBlock(
        artifact_digest=digest,
        data_version=artifact.data_version,
        code_hash=artifact.code_hash,
        family=kind,
        typed=typed,
        role_typing=roles,
    )
