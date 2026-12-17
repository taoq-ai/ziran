"""Whole-component Bayesian bootstrap. Normalization cancels in a ratio."""

import random
from collections.abc import Iterator
from typing import Any

from ziran.application.stats import wilson

SEED = 198
DRAWS = 10000
Pairs = list[tuple[int, int]]


def bootstrap(*series: Pairs, seed: int = SEED) -> Iterator[tuple[float, ...]]:
    rng = random.Random(seed)
    for _ in range(DRAWS):
        weights = [rng.expovariate(1) for _ in series[0]]
        yield tuple(
            sum(w * a for w, (a, _) in zip(weights, s, strict=True))
            / sum(w * b for w, (_, b) in zip(weights, s, strict=True))
            for s in series
        )


def summary(
    pairs: Pairs, *, proportion: bool = True, intervals: bool = True, seed: int = SEED
) -> dict[str, Any]:
    valid = [(a, b) for a, b in pairs if b]
    k = sum(a for a, _ in pairs)
    n = sum(b for _, b in pairs)
    count = len(valid)
    out: dict[str, Any] = dict(
        components=count,
        excluded=len(pairs) - count,
        numerator=k,
        denominator=n,
        pooled=k / n if n else None,
        mean=sum(a / b for a, b in valid) / count if count else None,
        status="inconclusive"
        if count < 10
        else "counts"
        if count < 30 or not intervals
        else "interval",
    )
    if not n:
        out["reason"] = "zero denominator"
    if intervals and count >= 30:
        if proportion:
            out["descriptive_wilson"] = wilson(k, n)
        values = sorted(x for (x,) in bootstrap(valid, seed=seed))
        lo, hi = values[249], values[9749]
        out.update(interval=(lo, hi), degenerate=lo == hi, seed=seed)
    return out
