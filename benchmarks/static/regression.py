from typing import Literal

from pydantic import Field

from benchmarks.intervals import DRAWS, Pairs, bootstrap

from .evaluate import cells, grouped, ratios, universe
from .mutants import MUTANTS, mutation
from .replay import run
from .rows import scoring_rows
from .schema import MODES, Item, Mode, Model, Projection, identity


class Scores(Model):
    schema_version: Literal[1]
    manifest: str
    data_version: str
    results: dict[Mode, dict[str, Projection]]


class Decision(Model):
    verdict: Literal["pass", "inconclusive", "blocked", "review", "fail", "no_base"]
    category: str = ""
    lost: tuple[str, ...] = ()
    transitions: dict[str, tuple[str, str]] = Field(default_factory=dict)


def score(items: dict[str, Item], ids: dict[str, str], manifest: str, version: str) -> Scores:
    return Scores(
        schema_version=1,
        manifest=manifest,
        data_version=version,
        results={
            mode: {
                k: scoring_rows(run(item.replay, mode), item, mode, ids[k])
                for k, item in items.items()
            }
            for mode in MODES
        },
    )


def loss(base: Pairs, head: Pairs) -> bool:
    if base == head or not all(any(b for _, b in side) for side in (base, head)):
        return False
    return sum(a - b > 0.02 for a, b in bootstrap(base, head)) >= 0.95 * DRAWS


def flags(scores: Scores, items: dict[str, Item]) -> dict[tuple[str, str], str]:
    if set(scores.results) != {"default", "typed"} or any(
        set(side) != set(items) for side in scores.results.values()
    ):
        raise ValueError("unpaired items")
    result: dict[tuple[str, str], str] = {}
    for mode, side in scores.results.items():
        for key, p in side.items():
            for r in p.rows:
                if r.item != key or r.mode != mode or (mode, r.id) in result:
                    raise ValueError("invalid row")
                result[mode, r.id] = r.tier
    return result


def deterministic(
    items: dict[str, Item], accepted: set[str], head: Scores, base: Scores | None = None
) -> Decision:
    now = flags(head, items)
    old = flags(base, items) if base else {}
    positives = {k for i in items.values() for k, v in universe(i).items() if v == "positive"}
    if base:
        lost = {k for mode, k in old if k in positives and (mode, k) not in now}
    else:
        lost = positives - {k for _, k in now}
    transitions = {
        identity(*k): (old.get(k, "absent"), now.get(k, "absent"))
        for k in sorted(old.keys() | now.keys())
    }
    if lost - accepted:
        return Decision(
            verdict="blocked",
            category="lost_positive",
            lost=tuple(sorted(lost - accepted)),
            transitions=transitions,
        )
    for mode, side in head.results.items():
        for key, p in side.items():
            if (
                items[key].labels.closed_world
                and "positive" not in universe(items[key]).values()
                and any(
                    r.tier == "evidenced"
                    and old.get((mode, r.id)) != "evidenced"
                    and (base or r.id not in accepted)
                    for r in p.rows
                )
            ):
                return Decision(verdict="fail", category="benign_gain", transitions=transitions)
    return Decision(verdict="pass" if base else "no_base", transitions=transitions)


def head_only(head: Scores, items: dict[str, Item], accepted: set[str]) -> Decision:
    return deterministic(items, accepted, head)


def compare(
    base: Scores, head: Scores, items: dict[str, Item], ids: dict[str, str], accepted: set[str]
) -> Decision:
    if (base.manifest, base.data_version, base.schema_version) != (
        head.manifest,
        head.data_version,
        head.schema_version,
    ):
        raise ValueError("incompatible rows")
    result = deterministic(items, accepted, head, base)
    if result.verdict != "pass":
        return result
    sparse = False
    pairs = []
    for (mode, tier, _, stratum), keys in cells(items).items():
        if stratum or tier == "possible":
            continue
        sides = [grouped(items, s.results[mode], ids, keys, tier) for s in (base, head)]
        before, after = [sum(c["TP"] + c["FP"] for c in groups.values()) for groups in sides]
        if before and not after:
            return Decision(verdict="review", category="vanished", transitions=result.transitions)
        if len(sides[0]) < 10:
            sparse = True
        else:
            for name in ("precision", "recall"):
                pairs.append([[ratios(c)[name] for c in groups.values()] for groups in sides])
    if any(loss(a, b) for a, b in pairs):
        return Decision(verdict="fail", category="paired_loss", transitions=result.transitions)
    if sparse:
        return Decision(verdict="inconclusive", category="sparse", transitions=result.transitions)
    return result


def check_mutants(items: dict[str, Item], ids: dict[str, str], base: Scores) -> dict[str, Decision]:
    results = {}
    for name in MUTANTS:
        with mutation(name):
            changed = score(items, ids, base.manifest, base.data_version)
        results[name] = compare(base, changed, items, ids, set())
    return results
