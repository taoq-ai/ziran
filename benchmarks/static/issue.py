"""Private release job. Only this step replaces the calibration lock."""

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from ziran.application.calibration.inputs import InputError
from ziran.domain.entities.calibration import CalibrationArtifact

from . import check_lock, ledger
from .ledger import roles_digest
from .linkage import canonical, sha
from .role_calibration import fit_roles, report, validated
from .schema import PanelRecord, Split
from .splits import read_manifest


def inputs(root: Path, split: Split) -> list[PanelRecord]:
    paths = sorted((root / "panel_inputs" / split).glob("*.json"))
    files = [p.read_bytes() for p in paths]
    frozen = json.loads((root / "linkage.json").read_bytes())["panel_inputs_sha256"]
    if sha(canonical([sha(data) for data in files]).encode()) != frozen.get(split):
        raise ValueError("Panel inputs differ from frozen linkage")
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
        or set(plan) != {"typing"}
        or json.loads((data / "calibration_plan.json").read_bytes()) != plan
    ):
        raise ValueError("Frozen inputs differ from tag")
    typing = plan["typing"]
    part, record = fit_roles(data, typing)
    code = check_lock.code_hash(part.families)
    if not code:
        raise ValueError("Unreadable sources")
    artifact = CalibrationArtifact(
        role_typing=part,
        data_version=manifest.data_version,
        code_hash=code,
        manifest_sha256=sha(raw),
    )
    frozen = artifact.model_dump(mode="json", exclude_none=True)
    digest = sha((canonical(frozen) + "\n").encode())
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
        flags_plan_sha256="",
        components=(),
        reserve=(),
        digest="",
        pre_look_digest=digest,
        look=lambda _: {},
        prior_digest=lock["artifact_digest"]
        if lock.get("data_version") == artifact.data_version
        else None,
        role_keys=("report",),
        role_digest=roles_digest(test),
        role_components=components,
        role_reserve=tuple(p.component for p in reserve),
        role_look=look,
        issued_hash=lambda _: digest,
    )
    check_lock.write_json(
        out.with_suffix(".record.json"),
        dict(fit=record, test=entry.roles["report"].model_dump(), entry=entry.id),
    )
    check_lock.write_json(out, frozen)
    for action in ("--write", "--release"):
        if check_lock.main([action, "--artifact", str(out)]):
            raise ValueError("Issued pair failed verification")
    return artifact


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        issue(args.data, args.out)
    except InputError:
        print("Invalid calibration input", file=sys.stderr)
        return 2
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"Issuance failed ({type(exc).__name__})", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
