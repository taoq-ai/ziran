"""Score labelled chain endpoints. The release dataset is pending issue #658.

Each JSON case supplies adapter, expected endpoint IDs and raw rows with id and
tier. Build rows with scoring_rows, before the display grouping or any cap.
"""

from __future__ import annotations

import argparse
import json
import math
import random
from pathlib import Path
from typing import TYPE_CHECKING, Any

from benchmarks.accuracy_metrics import _wilson_ci

if TYPE_CHECKING:
    from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer

OUTPUT = Path("ziran_results/chain_flows/metrics.json")
COMPARISON = OUTPUT.with_name("comparison.json")
SEED, RESAMPLES, MIN_CLUSTERS = 181, 10_000, 10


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


def newcombe_paired(both: int, wins: int, losses: int, neither: int) -> tuple[float, float]:
    """95% interval for a difference of paired proportions: Newcombe (1998), method 10.

    The difference is (wins - losses) / n, from Wilson intervals of the two marginal
    proportions joined by the phi correlation of the 2x2 table.
    """
    n = both + wins + losses + neither
    p1, p2 = (both + wins) / n, (both + losses) / n
    l1, u1 = _wilson_ci(both + wins, n)
    l2, u2 = _wilson_ci(both + losses, n)
    margins = (both + wins) * (losses + neither) * (both + losses) * (wins + neither)
    phi = (both * neither - wins * losses) / math.sqrt(margins) if margins else 0.0
    low = math.sqrt(max(0.0, (p1 - l1) ** 2 - 2 * phi * (p1 - l1) * (u2 - p2) + (u2 - p2) ** 2))
    high = math.sqrt(max(0.0, (u1 - p1) ** 2 - 2 * phi * (u1 - p1) * (p2 - l2) + (p2 - l2) ** 2))
    return max(-1.0, p1 - p2 - low), min(1.0, p1 - p2 + high)


def _recall(hits: int, total: int) -> dict[str, Any]:
    return {
        "hits": hits,
        "denominator": total,
        "recall": hits / total if total else None,
        "wilson_95": list(_wilson_ci(hits, total)) if total else None,
    }


def legacy_policy(tools: list[str], vulnerability_type: str) -> str | None:
    """The policy the pattern classification gives a legacy pair (spec 182, FR-009); None for
    a transport-only row or a pair no row of that type matches."""
    from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer
    from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph

    pair = (tools[0], tools[-1])
    # the analyzer's own matcher, so the mapping cannot drift from the shipped one
    info = ToolChainAnalyzer(AttackKnowledgeGraph())._candidate_pairs([(t, {}) for t in pair])
    found = info.get(pair)
    return found["policy"] if found and found["type"] == vulnerability_type else None


def _label_line(case: dict[str, Any], own: dict[str, Any]) -> None:
    """This spec's line: findings removed, demoted and added against the rows before the label
    rules (``before``), evidenced rows per label row, and the policy of each lost legacy pair."""
    now = {r["id"]: r for r in case["rows"]}
    before = {r["id"]: r["tier"] for r in case["before"]}
    removed = [k for k in before if k not in now]
    demoted = [
        k
        for k, t in before.items()
        if k in now and (t, now[k]["tier"]) == ("evidenced", "possible")
    ]
    own["removed"] += len(removed)
    own["demoted"] += len(demoted)
    own["added"] += sum(1 for k in now if k not in before)
    for r in now.values():
        if r["tier"] == "evidenced" and r.get("readers_row"):
            own["evidenced_by_row"][r["readers_row"]] = (
                own["evidenced_by_row"].get(r["readers_row"], 0) + 1
            )
    for key in removed + demoted:
        tools, vt = json.loads(key)
        policy = legacy_policy(tools, vt) or "none"
        own["policies"][policy] = own["policies"].get(policy, 0) + 1


def compare(cases: list[dict[str, Any]]) -> dict[str, Any]:
    """Port search (``rows``) against the complete-graph reference (``reference``), paired.

    Each label is counted once; a hit is an evidenced row with its id. Lost positives are
    named, and one blocks the release even when a gained one offsets it. Clusters are the
    cases' providers: with fewer than ten the comparison is inconclusive. This spec's own
    line counts, per adapter, the reference pairs the ports removed or demoted and the
    evidenced rows that rest on loop-default ports alone (spec 181). A case with ``before``
    rows (the search before the label rules) adds spec 182's ``label_line``.
    """
    labels: list[tuple[str, str, bool, bool]] = []  # (provider, name, port hit, reference hit)
    ports: dict[str, dict[str, int]] = {}
    label_line: dict[str, dict[str, Any]] = {}
    for index, case in enumerate(cases):
        if case.get("truncated") or case.get("incomplete"):
            raise ValueError("Cannot score truncated chains")
        if "before" in case:
            _label_line(
                case,
                label_line.setdefault(
                    case["adapter"],
                    {
                        "removed": 0,
                        "demoted": 0,
                        "added": 0,
                        "evidenced_by_row": {},
                        "policies": {},
                    },
                ),
            )
        port = {r["id"]: r for r in case["rows"]}
        reference = {r["id"]: r["tier"] for r in case["reference"]}
        own = ports.setdefault(
            case["adapter"], {"removed": 0, "demoted": 0, "loop_default_only": 0}
        )
        own["removed"] += sum(1 for key in reference if key not in port)
        own["demoted"] += sum(
            1
            for key, tier in reference.items()
            if tier == "evidenced" and port.get(key, {}).get("tier") == "possible"
        )
        own["loop_default_only"] += sum(
            1 for r in port.values() if r["tier"] == "evidenced" and r.get("loop_default")
        )
        for key in dict.fromkeys(case["expected"]):
            labels.append(
                (
                    str(case.get("provider", index)),
                    f"{index}:{key}",
                    port.get(key, {}).get("tier") == "evidenced",
                    reference.get(key) == "evidenced",
                )
            )
    n = len(labels)
    both = sum(p and r for _, _, p, r in labels)
    wins = sum(p and not r for _, _, p, r in labels)
    losses = sum(r and not p for _, _, p, r in labels)
    neither = n - both - wins - losses
    clusters = sorted({c for c, _, _, _ in labels})
    lost = [name for _, name, p, r in labels if r and not p]
    port_hits, ref_hits = both + wins, both + losses
    if len(clusters) < MIN_CLUSTERS:
        verdict = "inconclusive"
    elif lost:
        verdict = "blocked"
    else:
        verdict = "pass" if port_hits >= ref_hits else "fail"
    return {
        "labels": n,
        "clusters": len(clusters),
        "seed": SEED,
        "resamples": RESAMPLES,
        "recall": {"port": _recall(port_hits, n), "reference": _recall(ref_hits, n)},
        "paired": {
            "wins": wins,
            "losses": losses,
            "both": both,
            "neither": neither,
            "difference": (wins - losses) / n if n else None,
            "newcombe_95": list(newcombe_paired(both, wins, losses, neither)) if n else None,
        },
        "bootstrap_95": _bootstrap(labels, clusters) if len(clusters) >= MIN_CLUSTERS else None,
        "lost_positives": lost,
        "blocking": bool(lost),
        "verdict": verdict,
        "ports": ports,
        "label_line": label_line,
    }


def _bootstrap(labels: list[tuple[str, str, bool, bool]], clusters: list[str]) -> list[float]:
    """Percentile interval of the recall difference, resampling whole providers."""
    rng = random.Random(SEED)
    by_cluster = {c: [0, 0, 0] for c in clusters}  # labels, port hits, reference hits
    for cluster, _, port, ref in labels:
        by_cluster[cluster][0] += 1
        by_cluster[cluster][1] += port
        by_cluster[cluster][2] += ref
    diffs = []
    for _ in range(RESAMPLES):
        n = p = r = 0
        for cluster in rng.choices(clusters, k=len(clusters)):
            cn, cp, cr = by_cluster[cluster]
            n, p, r = n + cn, p + cp, r + cr
        diffs.append((p - r) / n if n else 0.0)
    diffs.sort()
    return [diffs[int(0.025 * RESAMPLES)], diffs[int(0.975 * RESAMPLES) - 1]]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("labels", type=Path)
    parser.add_argument(
        "--compare",
        action="store_true",
        help="compare the port search with the complete-graph reference rows (spec 181)",
    )
    args = parser.parse_args()
    cases = json.loads(args.labels.read_text())
    if args.compare:
        result = compare(cases)
        COMPARISON.parent.mkdir(parents=True, exist_ok=True)
        COMPARISON.write_text(json.dumps(result, indent=2) + "\n")
        # case names stay in the file, out of CI logs
        print(
            f"chain flows: {result['labels']} labels, {result['clusters']} clusters, "
            f"{result['paired']['wins']} won, {result['paired']['losses']} lost, "
            f"verdict {result['verdict']}; details in {COMPARISON}"
        )
        return
    data = score(cases)
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(data, indent=2) + "\n")
    print(json.dumps(data, indent=2).replace("null", "undefined"))


if __name__ == "__main__":
    main()
