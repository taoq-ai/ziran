"""Link only frozen, label-independent metadata."""

import hashlib
import json
from itertools import combinations

import networkx as nx

from .schema import Links, SelectionKind


class Origin(Links):
    fingerprints: tuple[str, ...] = ()
    provider: bool = False
    kind: SelectionKind = "uniform"
    assisted: bool = False
    generated: bool = False
    eligible: bool = True


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def priority(seed: int, key: str) -> str:
    return sha(f"{seed}:{key}".encode())


def components(frame: dict[str, Origin], common: tuple[str, ...] = ()) -> dict[str, str]:
    graph = nx.Graph()
    graph.add_nodes_from(frame)
    seen: dict[tuple[str, str], str] = {}
    tools = {}
    for key, o in frame.items():
        tools[key] = set(o.fingerprints).difference(common)
        for tag, values in (
            ("repo", (o.repository, o.upstream)),
            ("owner", (o.owner,)),
            ("id", (key, *o.parents, *o.providers)),
        ):
            for value in values:
                if value:
                    graph.add_edge(key, seen.setdefault((tag, value), key))
    for a, b in combinations(tools, 2):
        x, y = tools[a], tools[b]
        if x and len(x & y) >= 0.8 * len(x | y):
            graph.add_edge(a, b)
    return {
        k: sha(json.dumps(sorted(group)).encode())[:16]
        for group in nx.connected_components(graph)
        for k in group
    }


def placement(
    new: Origin, frame: dict[str, Origin], frozen: dict[str, str], common: tuple[str, ...] = ()
) -> str | None:
    ids = components({**frame, "": new}, common)
    touched = {frozen[k] for k in frame if ids[k] == ids[""]}
    if not touched:
        return None
    return "dev" if touched == {"dev"} else "quarantine"
