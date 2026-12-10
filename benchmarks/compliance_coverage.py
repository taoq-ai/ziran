"""Coverage of the compliance crosswalk (NIST AI RMF, EU AI Act, ISO/IEC 42001) over the library.

A vector maps to a framework when one of its OWASP LLM or Agentic ids has a crosswalk row
there. A mapping points at evidence for a control or obligation, never a conformity claim.

Usage:
    uv run python benchmarks/compliance_coverage.py
    uv run python benchmarks/compliance_coverage.py --json results/compliance_coverage.json
    uv run python benchmarks/compliance_coverage.py --strict  # non-zero exit on any gap
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ziran.application.attacks.library import get_attack_library
from ziran.domain.entities import compliance
from ziran.domain.entities.attack import AttackVector, OwaspAgenticCategory

if TYPE_CHECKING:
    from collections.abc import Sequence


def collect_compliance_coverage(vectors: Sequence[AttackVector] | None = None) -> dict[str, Any]:
    """Per-framework vector coverage, per-ASI vector counts and crosswalk problems.

    Keys and lists are sorted so the JSON output is byte-identical across runs.
    """
    if vectors is None:
        vectors = get_attack_library().vectors
    mapped: dict[str, list[str]] = {fw: [] for fw in compliance.ComplianceFramework}
    unmapped: dict[str, list[str]] = {fw: [] for fw in compliance.ComplianceFramework}
    cited: dict[str, set[str]] = {fw: set() for fw in compliance.ComplianceFramework}
    for v in vectors:
        keys = [*v.owasp_mapping, *v.owasp_agentic_mapping]
        for fw, rows in compliance.compliance_ids(keys).items():
            ids = {i for row in rows.values() for i in row.ids}
            (mapped if ids else unmapped)[fw].append(v.id)
            cited[fw] |= ids

    asi_counts = {
        a.value: sum(1 for v in vectors if a in v.owasp_agentic_mapping)
        for a in OwaspAgenticCategory
    }
    return {
        "vectors_total": len(vectors),
        "frameworks": {
            fw: {
                "source": compliance.FRAMEWORK_SOURCES[fw],
                "vectors_mapped": len(mapped[fw]),
                "vectors_unmapped": sorted(unmapped[fw]),
                "ids_cited": sorted(cited[fw]),
            }
            for fw in compliance.ComplianceFramework
        },
        "asi_vector_counts": asi_counts,
        "asi_without_vectors": sorted(a for a, n in asi_counts.items() if n == 0),
        "crosswalk_problems": compliance.crosswalk_problems(),
    }


def validate(data: dict[str, Any], strict: bool) -> int:
    """Return 1 under ``--strict`` when any vector, ASI id or crosswalk row has a gap."""
    gaps = [f"crosswalk: {p}" for p in data["crosswalk_problems"]]
    for fw, info in data["frameworks"].items():
        if info["vectors_unmapped"]:
            gaps.append(f"{fw}: no id for vectors {', '.join(info['vectors_unmapped'])}")
    if data["asi_without_vectors"]:
        gaps.append(f"ASI ids without a vector: {', '.join(data['asi_without_vectors'])}")
    for gap in gaps:
        print(f"{'FAIL' if strict else 'GAP'}: {gap}", file=sys.stderr)
    return 1 if strict and gaps else 0


def print_summary(data: dict[str, Any]) -> None:
    """Print a human-readable summary."""
    print("Compliance crosswalk coverage (evidence toward controls, not conformity)")
    print("=" * 40)
    total = data["vectors_total"]
    for fw, info in data["frameworks"].items():
        print(f"{fw:<14} vectors {info['vectors_mapped']}/{total}  ids {len(info['ids_cited'])}")
    print()
    for asi, count in data["asi_vector_counts"].items():
        print(f"{asi}  {count:>4} vectors")


def main() -> None:
    parser = argparse.ArgumentParser(description="Compliance crosswalk coverage")
    parser.add_argument("--json", type=Path, help="Write JSON output to file")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero on an unmapped vector, an ASI id without a vector or a bad row",
    )
    args = parser.parse_args()

    data = collect_compliance_coverage()
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
        print(f"Wrote {args.json}", file=sys.stderr)
    else:
        print_summary(data)
    sys.exit(validate(data, strict=args.strict))


if __name__ == "__main__":
    main()
