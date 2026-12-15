"""Score labelled chain endpoints. The release dataset is pending issue #658.

Each JSON case supplies adapter, expected endpoint IDs and raw rows with id and
tier. Build rows with scoring_rows, before the display grouping or any cap.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer

OUTPUT = Path("ziran_results/chain_flows/metrics.json")


def scoring_rows(analyzer: ToolChainAnalyzer, *, truncated: bool = False) -> list[dict[str, str]]:
    if truncated or analyzer.graph.warnings:
        raise ValueError("Cannot score truncated chains")
    rows = []

    def record(tools: tuple[str, ...], vt: str, tier: str) -> None:
        rows.append({"id": json.dumps([tools, vt], separators=(",", ":")), "tier": tier})

    analyzer.analyze_tiers(scoring_feed=record)
    return rows


def metrics(
    expected: set[str], evidenced: set[str], possible: set[str]
) -> dict[str, dict[str, int | float | None]]:
    result: dict[str, dict[str, int | float | None]] = {}
    for tier, found in [
        ("evidenced", evidenced),
        ("possible", possible),
        ("all", evidenced | possible),
    ]:
        tp = len(found & expected)
        result[tier] = {
            "tp": tp,
            "fp": len(found - expected),
            "fn": len(expected - found),
            "precision_denominator": len(found),
            "recall_denominator": len(expected),
            "precision": tp / len(found) if found else None,
            "recall": tp / len(expected) if expected else None,
        }
    return result


def score(cases: list[dict[str, Any]]) -> dict[str, Any]:
    by_adapter: dict[str, dict[str, set[str]]] = {}
    for index, case in enumerate(cases):
        if case.get("truncated"):
            raise ValueError("Cannot score truncated chains")
        for group in {"all", case["adapter"]}:
            sets = by_adapter.setdefault(
                group, {"expected": set(), "evidenced": set(), "possible": set()}
            )
            sets["expected"].update(f"{index}:{key}" for key in case["expected"])
            for row in case["rows"]:
                if row.get("vulnerability_type") == "incomplete_inventory":
                    raise ValueError("Score individual endpoints before grouping")
                sets[row["tier"]].add(f"{index}:{row['id']}")
    return {name: metrics(**sets) for name, sets in by_adapter.items()}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("labels", type=Path)
    args = parser.parse_args()
    data = score(json.loads(args.labels.read_text()))
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(data, indent=2) + "\n")
    print(json.dumps(data, indent=2).replace("null", "undefined"))


if __name__ == "__main__":
    main()
