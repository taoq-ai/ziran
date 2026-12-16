from collections import Counter, defaultdict
from typing import Any

import networkx as nx

from benchmarks.intervals import summary

from .schema import Item, Projection, Resolved, identity, resolve

Cell = tuple[str, str, str, str]


def universe(item: Item) -> dict[str, Resolved]:
    labels = item.labels
    pairs = {
        identity(item.id, f.source, f.sink, f.policy): resolve(f.reachable) for f in labels.flows
    }
    owners = {}
    topology = nx.DiGraph()
    for u in item.replay:
        for i in u.tool_inventories:
            topology.add_node(i.agent)
            owners.update({f"{item.id}:{i.agent}:{t}": i.agent for t in i.tools})
        for edge in u.state.get("edges", []):
            if edge.get("edge_type") == "delegates_to":
                topology.add_edge(edge["source"], edge["target"])
    for a in labels.tools:
        if a.roles["source"] == "no":
            continue
        for b in labels.tools:
            x, y = a.binding_id, b.binding_id
            if x == y or not nx.has_path(topology, owners[x], owners[y]):
                continue
            for policy, roles in (
                ("disclosure", ("egress",)),
                ("integrity", ("exec", "high_impact")),
            ):
                if any(b.roles[r] != "no" for r in roles):
                    pairs.setdefault(
                        identity(item.id, x, y, policy),
                        "negative" if labels.closed_world else "unresolved",
                    )
    return pairs


def counts(item: Item, found: Projection, tier: str) -> Counter[str]:
    candidates = universe(item)
    flags = {r.id: r.truth for r in found.rows if tier in ("union", r.tier)}
    values = Counter(flags.values())
    positives = list(candidates.values()).count("positive")
    benign = item.labels.closed_world and not positives
    return Counter(
        TP=values["positive"],
        FP=values["negative"],
        U_f=values["unresolved"],
        U_m=sum(k not in flags and v == "unresolved" for k, v in candidates.items()),
        P=positives,
        items=1,
        incomplete_analysis=int(not found.complete),
        benign=int(benign),
        flagged_benign=int(benign and any(r.tier == "evidenced" for r in found.rows)),
        **found.uncovered,
    )


def ratios(c: Counter[str]) -> dict[str, tuple[int, int]]:
    tp, fp, u, m, p = (c[k] for k in ("TP", "FP", "U_f", "U_m", "P"))
    n = tp + fp + u
    return dict(
        precision=(tp, n),
        optimistic_precision=(tp + u, n),
        known_precision=(tp, tp + fp),
        recall=(tp, p + m),
        optimistic_recall=(tp + u, p + u),
        known_recall=(tp, p),
        false_per_100=(100 * (fp + u), c["items"]),
        benign_rate=(c["flagged_benign"], c["benign"]),
        coverage=(tp + fp, n),
    )


def cells(items: dict[str, Item]) -> dict[Cell, list[str]]:
    groups = defaultdict(list)
    for key, item in items.items():
        for mode in ("default", "typed"):
            for tier in ("evidenced", "possible", "union"):
                for stratum in ("", *item.strata):
                    groups[mode, tier, item.family or "unmapped", stratum].append(key)
    return groups


def grouped(
    items: dict[str, Item],
    results: dict[str, Projection],
    ids: dict[str, str],
    keys: list[str],
    tier: str,
) -> dict[str, Counter[str]]:
    by_component = defaultdict(Counter)
    for key in sorted(keys):
        by_component[ids[key]].update(counts(items[key], results[key], tier))
    return by_component


def report(
    items: dict[str, Item], results: dict[str, dict[str, Projection]], ids: dict[str, str]
) -> dict[str, Any]:
    table = {}
    for cell, keys in cells(items).items():
        mode, tier, _, _ = cell
        groups = grouped(items, results[mode], ids, keys, tier)
        total = Counter()
        for c in groups.values():
            total.update(c)
        table[identity(*cell)] = dict(
            counts=total,
            metrics={
                name: summary(
                    [ratios(c)[name] for c in groups.values()], proportion=name != "false_per_100"
                )
                for name in ratios(total)
            },
            incomplete_analysis=[k for k in keys if not results[mode][k].complete],
        )
    return table
