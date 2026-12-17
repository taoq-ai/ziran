from collections import Counter
from collections.abc import Iterable
from typing import Literal, get_args

from .schema import Item, Model, PanelRecord, Role


class Agreement(Model):
    raw: float | None
    prevalence: tuple[float, float] | None
    kappa: float | Literal["undefined"]


def agreement(pairs: list[tuple[str, str]]) -> Agreement:
    n = len(pairs)
    if not n:
        return Agreement(raw=None, prevalence=None, kappa="undefined")
    a, b = map(Counter, zip(*pairs, strict=True))
    matches = sum(x == y for x, y in pairs)
    expected = sum(a[k] * b[k] for k in a)
    return Agreement(
        raw=matches / n,
        prevalence=(a["yes"] / n, b["yes"] / n),
        kappa="undefined"
        if min(len(a), len(b)) < 2
        else (matches * n - expected) / (n * n - expected),
    )


def report(items: Iterable[Item | PanelRecord]) -> dict[str, Agreement]:
    cells: dict[str, list[tuple[str, str]]] = {
        name: [] for name in (*get_args(Role), "disclosure", "integrity")
    }
    for item in items:
        if isinstance(item, Item):
            tools = item.labels.tools
            for f in item.labels.flows:
                cells[f.policy].append((f.first, f.second))
        else:
            tools = tuple(b.label for b in item.bindings if b.label)
        for t in tools:
            for role in t.roles:
                cells[role].append((t.first[role], t.second[role]))
    return {k: agreement(v) for k, v in cells.items()}


def overlap(first: set[str], second: set[str]) -> float | None:
    return len(first & second) / len(first | second) if first or second else None


def freeze(cells: Iterable[Agreement]) -> str:
    values = [c.kappa for c in cells]
    if any(v != "undefined" and v < 0.6 for v in values):
        return "fail"
    return "defer" if not values or "undefined" in values else "pass"
