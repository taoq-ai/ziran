"""Generate dev-only suggestions from unlabelled panel records."""

import argparse
import json
import random
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from ziran.application.calibration.artifact import block, load_artifact
from ziran.application.calibration.inputs import decode, read_bytes
from ziran.domain.role_calibration import role_scores

from .static.role_calibration import proofs
from .static.schema import PanelRecord


def queue(pool: Path, top: int, seed: int, artifact: Path | None) -> list[dict[str, Any]]:
    loaded = load_artifact(artifact, pool) if artifact else None
    candidates = {}
    strata = Counter()
    checked = set()
    for path in sorted(pool.glob("*.json")):
        panel = decode(read_bytes(path), PanelRecord)
        part = loaded[0].role_typing if loaded else None
        if loaded and panel.family not in checked:
            info = block(loaded, panel.family, False).role_typing
            if not info or info.status != "applied":
                raise ValueError("Calibration does not apply to pool")
            checked.add(panel.family)
        for b in panel.bindings:
            if b.label or b.binding_id in candidates:
                continue
            resolved = proofs(b)
            scores = role_scores(resolved, part.scorer.table if part else None)
            near = []
            for role, score in scores.items():
                target = part.roles[role].threshold if part else 0.5
                if target is not None and abs(score - target) <= 0.1:
                    near.append("near_threshold:" + role)
            stratum = f"stratum:{panel.family or 'unknown'}"
            strata[stratum] += 1
            candidates[b.binding_id] = dict(
                id=b.binding_id,
                component=panel.component,
                provider=panel.provider_id,
                sampling=dict(kind="queue"),
                reasons=[*near, stratum],
                evidence=[
                    dict(role=r, source=e.source, detail="<masked>")
                    for r, items in resolved.items()
                    for e in items
                ],
                provenance=panel.provenance.model_dump(mode="json", exclude_none=True),
            )
    ranked = sorted(
        candidates.values(),
        key=lambda row: (-len(row["reasons"]), strata[row["reasons"][-1]], row["id"]),
    )
    shuffled = ranked.copy()
    random.Random(seed).shuffle(shuffled)
    chosen = {}
    counts = Counter()
    for pool_rows, limit, uniform in ((shuffled, top // 5, True), (ranked, top, False)):
        for row in pool_rows:
            if len(chosen) >= limit:
                break
            key = row["id"]
            provider = row["provider"]
            if key not in chosen and counts[provider] < 3:
                chosen[key] = dict(row, random_sample=uniform)
                counts[provider] += 1
    return list(chosen.values())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--top", type=int, required=True)
    parser.add_argument("--pool", type=Path, required=True)
    parser.add_argument("--seed", type=int, default=199)
    parser.add_argument("--calibration", type=Path)
    args = parser.parse_args(argv)
    if not args.pool.is_dir() or args.top < 1:
        parser.error("Expected a pool directory and a positive count")
    try:
        rows = queue(args.pool, args.top, args.seed, args.calibration)
        out = Path("ziran_results/label_queue") / f"queue-{args.seed}.jsonl"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text("".join(json.dumps(row) + "\n" for row in rows))
    except (OSError, ValueError):
        parser.error("Unable to read pool or calibration, or write queue")
    if len(rows) < args.top:
        print(f"shortfall: {args.top - len(rows)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
