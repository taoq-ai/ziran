"""Read a local artifact once and project only the public fields."""

from __future__ import annotations

from hashlib import sha256
from typing import TYPE_CHECKING, NamedTuple, get_args

from ziran.application.calibration import family
from ziran.application.calibration.inputs import InputError, decode, read_bytes
from ziran.application.knowledge_graph.chain_flag import Chain, apply_flags
from ziran.domain.entities.calibration import (
    CalibrationArtifact,
    CalibrationBlock,
    Family,
    FlagBlock,
    FlagCalibration,
    FlagStatus,
    FlagTierBlock,
    PartStatus,
    RoleBlock,
    RoleBlockEntry,
)
from ziran.domain.entities.capability import Tier

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence
    from pathlib import Path

    from ziran.application.static_analysis.analyzer import AnalysisReport
    from ziran.domain.entities.tool_inventory import ToolInventory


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
    except (OSError, RuntimeError) as exc:
        raise InputError("Cannot resolve calibration path") from exc
    data = read_bytes(path)
    return decode(data, CalibrationArtifact), "sha256:" + sha256(data).hexdigest()


def block(
    loaded: tuple[CalibrationArtifact, str], kind: Family | None, typed: bool
) -> CalibrationBlock:
    artifact, digest = loaded
    part = artifact.role_typing
    roles = None
    flags = None
    families = part.families if part else ()
    if artifact.flags:
        families += tuple(c.family for c in artifact.flags.cells)
    stale = not artifact.code_hash or artifact.code_hash != code_hash(set(families))
    if part:
        status: PartStatus = "applied"
        if part.scorer.profile != "rules":
            status = "unsupported_profile"
        elif stale:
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
    if fp := artifact.flags:
        cells = {c.tier: c for c in fp.cells if c.family == kind and c.typed == typed}
        tiers = {}
        for tier in get_args(Tier):
            cell = cells.get(tier)
            status_flag: FlagStatus = (
                "stale_calibration"
                if stale
                else (cell.status if cell else "unsupported_population")
            )
            tiers[tier] = FlagTierBlock(
                status=status_flag,
                alpha=cell.alpha if cell else None,
                delta=cell.delta if cell else None,
                level=cell.level if cell and status_flag == "certified" else None,
                confirmation=cell.confirmation if cell and status_flag == "certified" else None,
            )
        flags = FlagBlock(
            status="stale_calibration"
            if stale
            else "applied"
            if cells
            else "unsupported_population",
            population=fp.population,
            plan_sha256=fp.plan_sha256,
            tiers=tiers,
        )
    return CalibrationBlock(
        flags=flags,
        artifact_digest=digest,
        data_version=artifact.data_version,
        code_hash=artifact.code_hash,
        family=kind,
        typed=typed,
        role_typing=roles,
    )


class Annotation(NamedTuple):
    """Keep the private ladder separate from the block sent to serializers."""

    info: CalibrationBlock | None
    part: FlagCalibration | None

    def apply(
        self,
        chains: Sequence[Chain],
        complete: bool,
        inventories: Sequence[ToolInventory],
        owners: Sequence[str | None] | None = None,
        aliases: dict[str, str] | None = None,
    ) -> CalibrationBlock | None:
        info = self.info
        if not info or not info.flags or not self.part:
            return info
        if not complete:
            tiers = {
                tier: FlagTierBlock(status="incomplete_analysis", alpha=c.alpha, delta=c.delta)
                for tier, c in info.flags.tiers.items()
            }
            return info.model_copy(update={"flags": info.flags.model_copy(update={"tiers": tiers})})
        if info.flags.status == "applied":
            apply_flags(
                chains,
                self.part,
                info.family,
                info.typed,
                complete,
                {i.agent: i.tools for i in inventories},
                owners,
                aliases=aliases,
            )
        return info

    def audit(self, report: AnalysisReport) -> CalibrationBlock | None:
        if not self.part:
            return self.info
        rows = report.findings + report.possible_findings
        return self.apply(
            [vars(f) for f in rows],
            report.chain_analysis["complete"],
            report.tool_inventories,
            [f.agent for f in rows],
        )
