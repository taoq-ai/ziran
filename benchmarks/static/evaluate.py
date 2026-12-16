from collections import Counter, defaultdict
from typing import Any

import networkx as nx

from benchmarks.intervals import summary

from .schema import MODES, Item, Mode, Projection, Resolved, Role, identity, resolve

Cell = tuple[Mode, str, str, str]
SINKS: dict[str, tuple[Role, ...]] = {
    "disclosure": ("egress",),
    "integrity": ("exec", "high_impact"),
}


def universe(item: Item) -> dict[str, Resolved]:
    labels = item.labels
    pairs = {
        identity(item.id, f.source, f.sink, f.policy): resolve(f.reachable) for f in labels.flows
    }
    owners = {}
    contexts: dict[str, set[int]] = {}
    topology = nx.DiGraph()
    for u in item.replay:
        names = {n["id"]: n.get("name", n["id"]) for n in u.state.get("nodes", ())}
        flat = u.state.get("context_sets", ())
        for i in u.tool_inventories:
            if flat and len(u.tool_inventories) == 1:
                for tool in i.tools:
                    contexts[f"{item.id}:{i.agent}:{tool}"] = {
                        j for j, group in enumerate(flat) if tool in group
                    }
            topology.add_node(i.agent)
            owners.update({f"{item.id}:{i.agent}:{t}": i.agent for t in i.tools})
        for edge in u.state.get("edges", []):
            if edge.get("edge_type") == "delegates_to":
                topology.add_edge(
                    *(names.get(edge[end], edge[end]) for end in ("source", "target"))
                )
    for a in labels.tools:
        if a.roles["source"] == "no":
            continue
        for b in labels.tools:
            x, y = a.binding_id, b.binding_id
            if x == y or not nx.has_path(topology, owners[x], owners[y]):
                continue
            if (
                owners[x] == owners[y]
                and contexts.get(x)
                and contexts.get(y)
                and contexts[x].isdisjoint(contexts[y])
            ):
                continue
            for policy, roles in SINKS.items():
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
    groups: dict[Cell, list[str]] = defaultdict(list)
    for key, item in items.items():
        for mode in MODES:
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
    by_component: dict[str, Counter[str]] = defaultdict(Counter)
    for key in sorted(keys):
        by_component[ids[key]].update(counts(items[key], results[key], tier))
    return by_component


def report(
    items: dict[str, Item],
    results: dict[Mode, dict[str, Projection]],
    ids: dict[str, str],
    *,
    intervals: bool = False,
) -> dict[str, Any]:
    table = {}
    for cell, keys in cells(items).items():
        mode, tier, _, _ = cell
        groups = grouped(items, results[mode], ids, keys, tier)
        total: Counter[str] = Counter()
        for c in groups.values():
            total.update(c)
        table[identity(*cell)] = dict(
            counts=total,
            inventory={
                k: results[mode][k].inventory
                for k in keys
                if results[mode][k].inventory is not None
            },
            metrics={
                name: summary(
                    [ratios(c)[name] for c in groups.values()],
                    proportion=name != "false_per_100",
                    intervals=intervals,
                )
                for name in ratios(total)
            },
            incomplete_analysis=[k for k in keys if not results[mode][k].complete],
        )
    return table
