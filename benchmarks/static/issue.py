"""Private release job. Only this step replaces the calibration lock."""

import argparse
import json
import logging
import os
import secrets
import sys
from collections.abc import Iterable
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from ziran.application.calibration.inputs import InputError
from ziran.domain.entities.calibration import CalibrationArtifact, FlagCell

from . import check_lock, ledger
from . import learn_then_test as ltt
from .ledger import roles_digest
from .linkage import Origin, canonical, sha
from .role_calibration import fit_roles, report, validated
from .schema import PanelRecord, Split
from .splits import draw, load, read_manifest


def release_status(gate: str, cells: Iterable[FlagCell], *, stale: bool = False) -> str:
    """Single status for the private job, after verification."""
    if stale:
        return "stale-calibration"
    if gate in ("fail", "blocked", "review"):
        return "fail"
    cells = tuple(cells)
    if any(c.status == "withdrawn" for c in cells):
        return "contradicted"
    if any(c.confirmation in ("empty", "pending") for c in cells):
        return "unconfirmed"
    return "inconclusive" if gate == "inconclusive" else "pass"


def frozen_files(root: Path, split: Split, kind: str) -> list[bytes]:
    paths = sorted((root / f"{kind}_inputs" / split).glob("*.json"))
    files = [p.read_bytes() for p in paths]
    frozen = json.loads((root / "linkage.json").read_bytes())[f"{kind}_inputs_sha256"]
    if sha(canonical([sha(data) for data in files]).encode()) != frozen.get(split):
        raise ValueError("Inputs differ from frozen linkage")
    return files


def inputs(root: Path, split: Split) -> list[PanelRecord]:
    files = frozen_files(root, split, "panel")
    panels = [PanelRecord.model_validate_json(data) for data in files]
    if any(b.label is not None for p in panels for b in p.bindings):
        raise ValueError("Panel inputs must be label-free")
    if any(p.provider_type is None for p in panels):
        raise ValueError("Missing provider type for private report")
    return panels


def unlabelled(panels: list[PanelRecord]) -> list[str]:
    return sorted(
        canonical(p.model_dump(mode="json", exclude={"bindings": {"__all__": {"label"}}}))
        for p in panels
    )


def issue(data: Path, out: Path) -> CalibrationArtifact:
    plan = check_lock.plan()
    manifest, raw = read_manifest(data)
    if (
        raw != read_manifest(check_lock.ROOT)[1]
        or set(plan) not in ({"typing"}, {"typing", "flags"})
        or check_lock.plan(data) != plan
    ):
        raise ValueError("Frozen inputs differ from tag")
    typing = plan["typing"]
    part, record = fit_roles(data, typing)
    code = check_lock.code_hash(part.families)
    if not code:
        raise ValueError("Unreadable sources")
    flags = None
    flag_fit = {}
    if "flags" in plan:
        items, ids = load(data, "cal_flags")
        graph = json.loads((data / "linkage.json").read_bytes())
        frame = {k: Origin.model_validate(graph["frame"][k]) for k in graph["splits"]}
        frozen_draw = draw(
            frame,
            plan["flags"]["seed"],
            manifest.common_tools,
            manifest.salt_version,
            bands=manifest.bands,
            frozen_components=ids,
        )
        if frozen_draw.components != ids or frozen_draw.splits != graph["splits"]:
            raise ValueError("Invalid system linkage")

        def expected(split: Split) -> set[str]:
            return {k for k in frozen_draw.items if frozen_draw.splits[k] == split}

        if set(items) != expected("cal_flags"):
            raise ValueError("Missing or unexpected calibration system")
        flags, flag_fit = ltt.fit(plan["flags"], items, ids, graph["splits"])
    artifact = CalibrationArtifact(
        flags=flags,
        nonce=secrets.token_hex(32),
        role_typing=part,
        data_version=manifest.data_version,
        code_hash=code,
        manifest_sha256=sha(raw),
    )
    digest = ltt.digest(artifact)
    cells = tuple(ltt.key(c) for c in flags.cells if c.level) if flags else ()
    flag_components: tuple[str, ...] = ()
    flag_reserve: tuple[str, ...] = ()
    rows = ""
    if flags and cells:

        def systems(split: Split) -> dict[str, ltt.System]:
            records = [ltt.System.model_validate_json(b) for b in frozen_files(data, split, "item")]
            bare = {i.id: i for i in records}
            if len(records) != len(bare) or set(bare) != expected(split):
                raise ValueError("Invalid system draw")
            return bare

        test_items = systems("test")
        reserve_items = systems("reserve")
        if not test_items:
            raise ValueError("Missing test system inputs")
        flag_components = tuple(sorted({ids[k] for k in test_items}))
        flag_reserve = tuple(sorted({ids[k] for k in reserve_items}))
        rows = ltt.test_digest(flags, test_items, ids)

    def flag_look(keys: tuple[str, ...]) -> dict[str, Any]:
        assert flags
        split: Split = "test" if keys == flag_components else "reserve"
        bare = test_items if split == "test" else reserve_items
        labelled, components_by_id = load(data, split, items_only=True)
        if components_by_id != ids or bare != {
            k: ltt.System(id=k, family=i.family, replay=i.replay) for k, i in labelled.items()
        }:
            raise ValueError("System inputs differ from frozen records")
        return ltt.look(flags, labelled, ids)

    test = inputs(data, "test")
    reserve = inputs(data, "reserve")
    if not test:
        raise ValueError("Missing test panel inputs")
    components = tuple(p.component for p in test)

    def look(keys: tuple[str, ...]) -> dict[str, Any]:
        split: Split = "test" if set(keys) == set(components) else "reserve"
        labelled = validated(data, split, typing["seed"])
        if unlabelled(labelled) != unlabelled(test if split == "test" else reserve):
            raise ValueError("Panel inputs differ from frozen records")
        return {"report": report(labelled, part, typing["seed"])}

    out.parent.mkdir(parents=True, exist_ok=True)
    lock = check_lock.read_lock()
    entry = ledger.issue(
        path=out.parent / "ledger.jsonl",
        data_version=artifact.data_version,
        code_hash=code,
        typing_plan_sha256=part.plan_sha256,
        flags_plan_sha256=flags.plan_sha256 if flags else "",
        components=flag_components,
        reserve=flag_reserve,
        cells=cells,
        digest=rows,
        pre_look_digest=digest,
        look=flag_look,
        prior_digest=lock["artifact_digest"]
        if lock.get("data_version") == artifact.data_version
        else None,
        role_keys=("report",),
        role_digest=roles_digest(test),
        role_components=components,
        role_reserve=tuple(p.component for p in reserve),
        role_look=look,
        issued_hash=lambda outcomes: ltt.digest(ltt.issued(artifact, outcomes)),
    )
    artifact = ltt.issued(artifact, entry.flags)
    if ltt.digest(artifact) != entry.issued_digest:
        raise ValueError("Ledger and issuance differ")
    frozen = artifact.model_dump(mode="json", exclude_none=True)
    private_record = dict(fit=record, test=entry.roles["report"].model_dump(), entry=entry.id)
    if flags:
        private_record["flags"] = dict(
            fit=flag_fit, test={k: v.model_dump() for k, v in entry.flags.items()}
        )
    record_path = out.with_suffix(".record.json")
    lock_path = check_lock.ROOT / "calibration.lock"
    with (
        TemporaryDirectory(dir=out.parent) as private,
        TemporaryDirectory(dir=lock_path.parent) as public,
        ExitStack() as rollback,
    ):
        staged = Path(private) / out.name
        check_lock.write_json(staged, frozen)
        # Both writers replace files by rename. Keep the originals on their own
        # filesystems until the nonce-bearing artifact is safely in place.
        for target, folder in ((lock_path, public), (record_path, private)):
            if target.exists():
                backup = Path(folder) / target.name
                backup.hardlink_to(target)
                rollback.callback(backup.replace, target)
            else:
                rollback.callback(target.unlink, missing_ok=True)
        for action in ("--write", "--release"):
            if check_lock.main([action, "--artifact", str(staged)]):
                raise ValueError("Issued pair failed verification")
        check_lock.write_json(
            record_path,
            private_record,
        )
        staged.replace(out)
        rollback.pop_all()
    return artifact


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    previous = logging.root.manager.disable
    try:
        # Replay logs contain private chain counts. Only the job status may leave this step.
        logging.disable(logging.CRITICAL)
        with open(os.devnull, "w") as sink, redirect_stdout(sink), redirect_stderr(sink):
            issue(args.data, args.out)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"--data ({type(exc).__name__})", file=sys.stderr)
        return 2 if isinstance(exc, InputError) else 1
    finally:
        logging.disable(previous)
    return 0


if __name__ == "__main__":
    sys.exit(main())
