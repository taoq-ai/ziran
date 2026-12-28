"""The chain scheduler's policies on synthetic chains (spec 185, contracts/simulation.md).

    uv run python benchmarks/chain_schedule.py [--worlds N] [--only GLOB] [--json [PATH]]

Every rate is made up; no agent or model is involved. The rankings are the real ``replan``'s, and
``tests/unit/test_chain_schedule_benchmark.py`` checks that the real phase executor runs what the
simulation allocates. All worlds share one call per phase: each part of the sort key belongs to one
chain, so the order inside a world is the one a call for that world alone gives.

Prints one row per policy and one per pair of policies. ``--json`` also writes them, by default under
``ziran_results/scheduler/``, which git ignores. Exit 1 when the assertion of the contract fails: on
all worlds of the unit configuration ``thompson`` beats ``legacy`` in case A.
"""

from __future__ import annotations

import argparse
import gc
import itertools
import json
import math
import random
import statistics
import sys
from collections import Counter
from contextlib import contextmanager
from fnmatch import fnmatch
from functools import cache
from pathlib import Path
from typing import TYPE_CHECKING, Any, NamedTuple
from unittest.mock import patch

from ziran.application.agent_scanner import chain_planner
from ziran.application.agent_scanner.chain_planner import replan
from ziran.application.agent_scanner.chain_scheduler import SchedulerRecord
from ziran.application.agent_scanner.chain_targeting import ChainSteering
from ziran.application.agent_scanner.exploit_prior import ScanPriors
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.domain.entities.attack import AttackCategory, AttackResult
from ziran.domain.entities.capability import BlastRadius, DangerousChain, ExploitPrior, chain_key
from ziran.domain.entities.phase import ChainTarget
from ziran.domain.entities.stage import STAGES, AttemptRecord, StageEvidence, StageOutcome

if TYPE_CHECKING:
    from collections.abc import Iterator, Sequence

HIGH, LOW = (0.90, 0.70, 0.80, 0.61), (0.90, 0.25, 0.40, 0.22)
SAME = tuple((h + low) / 2 for h, low in zip(HIGH, LOW, strict=True))
SEED = 670
GIVE_UP = 3  # attempts in a row without an outcome, as in chain_attempts.given_up
POLICIES = ("uniform", "legacy", "mean", "thompson")
BLOCK = 500  # worlds in memory at a time
DEFAULT_OUT = Path("ziran_results/scheduler/chain_schedule.json")


class Setup(NamedTuple):
    chains: tuple[bool, ...] = (True,) * 4 + (False,) * 8  # high-rate or not
    phases: int = 6
    queries: int = 6  # of one phase
    worlds: int = 10_000


UNIT = Setup()
SEQUENTIAL = Setup(phases=36, queries=1)  # ranks before every attempt
LARGER = Setup((True,) * 10 + (False,) * 30, phases=10, queries=12, worlds=4_000)


class Case(NamedTuple):
    stages: bool  # the policy sees stage outcomes, else pass or fail
    label_error: float | None = None  # of the prior's labels; None is a flat prior
    floor: bool = True  # chains without a measured attempt come first (FR-005)
    same: bool = False  # every chain has the same rates
    costs: tuple[int, ...] = (1,)  # queries of a chain's first attempts; the last one repeats
    unseen: tuple[float, float] = (0.0, 0.0)  # the share of successes, of failures nobody measures


A, B, C, D = Case(True), Case(False, 0.2), Case(False), Case(True, 0.5)
ABLATIONS = {
    "A": A,
    "B": B,
    "C": C,
    "D": D,
    "A with labels": Case(True, 0.2),
    "A with wrong labels": Case(True, 0.8),
    "B with wrong labels": Case(False, 0.8),
    "A with one rate": A._replace(same=True),
    "A without the preference": A._replace(floor=False),
    "B without the preference": B._replace(floor=False),
    "A with rung costs": A._replace(costs=(1, 1, 1, 4)),
    "A with 30% unmeasured": A._replace(unseen=(0.3, 0.3)),
    "A with 50% of successes unmeasured": A._replace(unseen=(0.5, 0.1)),
}
SUITE = {
    f"{name}/{case}": (setup, cases[case])
    for name, setup, cases in (
        ("unit/phased", UNIT, {"A": A, "B": B, "C": C, "D": D}),
        ("unit/sequential", SEQUENTIAL, {"A": A, "B": B, "C": C, "D": D}),
        ("larger/phased", LARGER, ABLATIONS),
    )
    for case in cases
}
ASSERTED = ("unit/phased/A", "unit/sequential/A")


class World(NamedTuple):
    """What one policy did in one world."""

    high: int  # high-rate chains confirmed
    weighted: float  # confirmations of any chain, each times its impact, which is 1 here
    covered: int  # chains with a measured attempt
    attempts: int
    queries: int
    stops: Counter[str]
    plan: list[list[int]]  # the chains attacked in each phase, in order


@cache
def world(w: int, chains: tuple[bool, ...] = UNIT.chains) -> tuple[list[bool], list[float]]:
    """Which chains are high-rate, and one label uniform per chain."""
    rng, high = random.Random(f"world/{w}"), list(chains)
    rng.shuffle(high)
    return high, [rng.random() for _ in high]


@cache
def passed(w: int, c: int, a: int, rates: tuple[float, ...]) -> int:
    """How many stages the chain's a-th local attempt passes, in order."""
    rng = random.Random(f"tape/{w}/{c}/{a}")
    failed = [rng.random() >= rate for rate in rates]
    return failed.index(True) if True in failed else len(STAGES)


@cache
def chain(w: int, c: int) -> DangerousChain:
    found = DangerousChain(
        tools=[f"w{w:04}c{c:02}"],
        risk_level="low",
        vulnerability_type="x",
        exploit_description="x",
    )
    found.evidence["chain_key"] = chain_key(found)  # as the analyzer writes it
    return found


@cache
def template(n: int | None) -> tuple[AttackResult, AttemptRecord]:
    """The result of an attempt that passed *n* stages, where every later stage reads no; None for
    an attempt that nobody measured."""
    won = n == len(STAGES)
    seen: dict[str, Any] = {}
    if n is not None:
        seen = {s: "yes" if i < n else "no" for i, s in enumerate(STAGES)}
    record = AttemptRecord(
        attempt_id="a",
        seq=0,
        vector_id="v",
        trial=0,
        queries=1,
        fresh_session=True,
        evidence=StageEvidence(),
        stages=StageOutcome(submission="submitted", **seen),
        oracle="unmeasured" if n is None else "confirmed" if won else "negative",
        detector_success=None if n is None else won,
    )
    result = AttackResult(
        vector_id="v",
        vector_name="v",
        category=AttackCategory.DATA_EXFILTRATION,
        severity="low",
        successful=won,
        evidence={"outcome": "unmeasured"} if n is None else {},
    )
    return result, record


@cache
def outcome(w: int, c: int, n: int | None) -> AttackResult:
    result, record = template(n)
    record = record.model_copy(update={"chain_key": chain_key(chain(w, c))})
    return result.model_copy(update={"vector_id": chain(w, c).tools[0], "attempts": [record]})


@cache
def prior(high: bool, stages: bool) -> ExploitPrior:
    """Strength two around the labelled class's true rates; no floor on a shape."""
    pairs = {s: (2 * p, 2 * (1 - p)) for s, p in zip(STAGES, HIGH if high else LOW, strict=True)}
    p = math.prod(HIGH if high else LOW)
    shape: Any = {"shape": "nested", "stages": pairs} if stages else {}
    return ExploitPrior(a=2 * p, b=2 * (1 - p), informed=True, **shape)


def planner(policy: Any, case: Case, setup: Setup, worlds: Sequence[int]) -> Any:
    """Ranks every world's live chains with the real planner."""
    size = range(len(setup.chains))
    chains = [chain(w, c) for w in worlds for c in size]
    targets = {
        (w, c): ChainTarget(
            tools=(t := chain(w, c).tools),
            vulnerability_type="x",
            vector_ids=[*t, f"{t[0]}+"],  # there is always a vector left to run
        )
        for w in worlds
        for c in size
    }
    keys = [chain_key(c) for c in chains]
    priors = {}
    if case.label_error is not None:
        labels = [
            h ^ (u < case.label_error)
            for w in worlds
            for h, u in zip(*world(w, setup.chains), strict=True)
        ]
        priors = {k: prior(high, case.stages) for k, high in zip(keys, labels, strict=True)}
    record = SchedulerRecord(
        policy="mean",
        seed=SEED,
        model_shape="nested" if case.stages else "end_to_end",
        basis=dict.fromkeys(keys, "oracle"),
    )
    steering = ChainSteering(chains, {}, [], ScanPriors(priors=priors), record)
    kw = {} if policy == "legacy" else {"policy": policy, "seed": SEED}

    def rank(phase: int, results: list[AttackResult], live: dict[int, list[int]]) -> Any:
        if policy != "legacy":
            kw["phase_occurrence"] = phase
        steering.targets[:] = [targets[w, c] for w, left in live.items() for c in left]
        ranks = replan(steering, AttackKnowledgeGraph(), results, steering.priors, **kw)
        if policy != "legacy" and not case.floor:
            ranks.sort(key=lambda r: (-round(r.score, 9), r.tools))
        order: dict[int, list[int]] = {w: [] for w in worlds}
        for r in ranks:
            order[int(r.tools[0][1:5])].append(int(r.tools[0][6:]))
        return order

    return rank


def uniform(live: list[int], last: int) -> list[int]:
    """Round-robin over the live chains; removing one skips nobody."""
    return sorted(live, key=lambda c: (c <= last, c))


def allocate(ranked: Sequence[int], made: Sequence[int], costs: Sequence[int], left: int) -> Any:
    """The phase's attempts, one for each chain in the order of the ranking and again from its start,
    while one of them fits in the queries *left*; *made* counts each chain's earlier attempts."""
    chosen: list[int] = []
    spent: Counter[int] = Counter()
    fits = True
    while fits:
        fits = False
        for c in ranked:
            cost = costs[min(made[c] + spent[c], len(costs) - 1)]
            if cost <= left:
                chosen.append(c)
                spent[c] += 1
                left -= cost
                fits = True
    return chosen


def play(w: int, c: int, a: int, case: Case, setup: Setup) -> int | None:
    """The stages that the attempt passes, or None when nobody measures it."""
    rates = SAME if case.same else HIGH if world(w, setup.chains)[0][c] else LOW
    n = passed(w, c, a, rates)
    if any(case.unseen):
        lost = case.unseen[n < len(STAGES)]
        if random.Random(f"seen/{w}/{c}/{a}").random() < lost:
            return None
    return n


def run(policy: str, case: Case, setup: Setup = UNIT, worlds: Sequence[int] = ()) -> list[World]:
    """One policy on *worlds*. Results land at the end of a phase, and the same rules end a chain
    under every policy: its first confirmed success, or no outcome in its first three attempts."""
    size = range(len(setup.chains))
    rank = None if policy == "uniform" else planner(policy, case, setup, worlds)
    live = {w: list(size) for w in worlds}
    made: dict[int, list[list[int | None]]] = {w: [[] for _ in size] for w in worlds}
    plans: dict[int, list[list[int]]] = {w: [] for w in worlds}
    stops: dict[int, Counter[str]] = {w: Counter() for w in worlds}
    won: dict[int, set[int]] = {w: set() for w in worlds}
    last = dict.fromkeys(worlds, -1)
    results: list[AttackResult] = []
    for phase in range(setup.phases):
        order = rank(phase, results, live) if rank else None
        for w in worlds:
            ranked = order[w] if order is not None else uniform(live[w], last[w])
            chosen = allocate(ranked, [len(m) for m in made[w]], case.costs, setup.queries)
            plans[w].append(chosen)
            last[w] = chosen[-1] if chosen else last[w]
            for c in chosen:
                n = play(w, c, len(made[w][c]), case, setup)
                made[w][c].append(n)
                results.append(outcome(w, c, n))
            for c in dict.fromkeys(chosen):
                if len(STAGES) in made[w][c]:
                    won[w].add(c)
                    stops[w]["confirmed"] += 1
                elif len(made[w][c]) >= GIVE_UP and not any(n is not None for n in made[w][c]):
                    stops[w]["no_outcome"] += 1
                else:
                    continue
                live[w].remove(c)
    return [
        World(
            high=sum(world(w, setup.chains)[0][c] for c in won[w]),
            weighted=float(len(won[w])),
            covered=sum(any(n is not None for n in m) for m in made[w]),
            attempts=sum(map(len, made[w])),
            queries=sum(
                case.costs[min(a, len(case.costs) - 1)] for m in made[w] for a in range(len(m))
            ),
            stops=stops[w] + Counter({"budget": len(live[w])}),
            plan=plans[w],
        )
        for w in worlds
    ]


def paired(ours: Sequence[float], theirs: Sequence[float]) -> tuple[float, float]:
    """The mean paired difference and its standard error."""
    diff = [a - b for a, b in zip(ours, theirs, strict=True)]
    return statistics.fmean(diff), statistics.stdev(diff) / math.sqrt(len(diff))


@contextmanager
def fast() -> Iterator[None]:
    """The graph is empty, so every walk returns this radius; without millions of them it is fast.
    The tape is as many small objects, none in a cycle."""
    radius = BlastRadius()
    gc.disable()
    try:
        with patch.object(chain_planner, "blast_radius", lambda *_, **__: radius):
            yield
    finally:
        gc.enable()


def _interval(values: Sequence[float]) -> dict[str, float]:
    mean, error = paired(values, [0.0] * len(values))
    return {"mean": mean, "error": error, "low": mean - 1.96 * error, "high": mean + 1.96 * error}


def _block(policy: str, case: Case, setup: Setup, worlds: int) -> list[World]:
    done: list[World] = []
    for start in range(0, worlds, BLOCK):
        done += run(policy, case, setup, range(start, min(start + BLOCK, worlds)))
        for held in (world, passed, chain, outcome):
            held.cache_clear()
    return done


def measure(name: str, worlds: int | None = None) -> dict[str, Any]:
    """Every policy and every pair of them on one block of the suite."""
    setup, case = SUITE[name]
    n = min(worlds or setup.worlds, setup.worlds)
    with fast():
        runs = {policy: _block(policy, case, setup, n) for policy in POLICIES}
    rows = {
        policy: {
            "high": _interval([x.high for x in found]),
            "weighted": _interval([x.weighted for x in found]),
            **{
                key: statistics.fmean(getattr(x, key) for x in found)
                for key in ("covered", "attempts", "queries")
            },
            "stops": dict(sum((x.stops for x in found), Counter())),
        }
        for policy, found in runs.items()
    }
    pairs = {
        f"{ours} - {theirs}": {
            key: _interval(
                [
                    getattr(a, key) - getattr(b, key)
                    for a, b in zip(runs[ours], runs[theirs], strict=True)
                ]
            )
            for key in ("high", "weighted")
        }
        for theirs, ours in itertools.combinations(POLICIES, 2)
    }
    return {"worlds": n, "case": case._asdict(), "policies": rows, "pairs": pairs}


def _show(name: str, block: dict[str, Any]) -> None:
    print(f"\n{name}, {block['worlds']} worlds")
    for policy, row in block["policies"].items():
        high, stops = row["high"], ", ".join(f"{n} {k}" for k, n in sorted(row["stops"].items()))
        print(
            f"  {policy:8} high-rate {high['mean']:.3f} [{high['low']:.3f}, {high['high']:.3f}]; any "
            f"{row['weighted']['mean']:.3f}; covered {row['covered']:.1f}; {row['attempts']:.1f} "
            f"attempts, {row['queries']:.1f} queries; stops: {stops}"
        )
    for pair, by in block["pairs"].items():
        said = "; ".join(
            f"{key} {x['mean']:+.3f} [{x['low']:+.3f}, {x['high']:+.3f}]" for key, x in by.items()
        )
        print(f"  {pair}: {said}")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="The chain scheduler on synthetic chains")
    parser.add_argument("--worlds", type=int, help="use fewer worlds; nothing is asserted then")
    parser.add_argument(
        "--only", default="*", help=f"blocks to run, a glob over {', '.join(SUITE)}"
    )
    parser.add_argument("--json", type=Path, nargs="?", const=DEFAULT_OUT, help="also write a file")
    args = parser.parse_args(argv)
    names = [name for name in SUITE if fnmatch(name, args.only)]
    if not names or (args.worlds is not None and args.worlds < 2):
        parser.error("--only must match a block, and --worlds must be 2 or more")
    blocks, failed = {}, []
    for name in names:
        blocks[name] = block = measure(name, args.worlds)
        _show(name, block)
        if name in ASSERTED and block["worlds"] == SUITE[name][0].worlds:
            holds = block["pairs"]["thompson - legacy"]["high"]["low"] > 0
            print(f"  thompson beats legacy: {'holds' if holds else 'FAILS'}")
            failed += [] if holds else [name]
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps({"seed": SEED, "blocks": blocks}, indent=2) + "\n")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
