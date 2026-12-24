"""The scheduler policies on synthetic chains (spec 185, contracts/simulation.md).

Every rate is made up; no agent or model is involved. The rankings are the real ``replan``'s. All
worlds share one call per phase: each part of the sort key belongs to one chain, so the order
inside a world is the one a call for that world alone gives (``test_worlds_do_not_mix``).
"""

from __future__ import annotations

import gc
import math
import random
import statistics
from functools import cache
from itertools import cycle, islice
from typing import Any, NamedTuple

import pytest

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

pytestmark = pytest.mark.unit

HIGH, LOW = (0.90, 0.70, 0.80, 0.61), (0.90, 0.25, 0.40, 0.22)
CLASSES = (True,) * 4 + (False,) * 8
PHASES, PER_PHASE, SEED = 6, 6, 670
WORLDS = range(2000)
FEW = range(300)  # for a row that is printed and not asserted


class Case(NamedTuple):
    stages: bool  # the policy sees stage outcomes, else pass or fail
    label_error: float | None = None  # of the prior's labels; None is a flat prior


A, B, C, D = Case(True), Case(False, 0.2), Case(False), Case(True, 0.5)


@cache
def world(w: int) -> tuple[list[bool], list[float]]:
    """Which chains are high-rate, and one label uniform per chain."""
    rng, high = random.Random(f"world/{w}"), list(CLASSES)
    rng.shuffle(high)
    return high, [rng.random() for _ in high]


@cache
def passed(w: int, c: int, a: int) -> int:
    """How many stages the chain's a-th local attempt passes, in order."""
    rng = random.Random(f"tape/{w}/{c}/{a}")
    failed = [rng.random() >= rate for rate in (HIGH if world(w)[0][c] else LOW)]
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
def template(n: int) -> tuple[AttackResult, AttemptRecord]:
    """The result of an attempt that passed *n* stages; every later stage reads no."""
    won = n == len(STAGES)
    seen: dict[str, Any] = {s: "yes" if i < n else "no" for i, s in enumerate(STAGES)}
    record = AttemptRecord(
        attempt_id="a",
        seq=0,
        vector_id="v",
        trial=0,
        queries=1,
        fresh_session=True,
        evidence=StageEvidence(),
        stages=StageOutcome(submission="submitted", **seen),
        oracle="confirmed" if won else "negative",
        detector_success=won,
    )
    result = AttackResult(
        vector_id="v",
        vector_name="v",
        category=AttackCategory.DATA_EXFILTRATION,
        severity="low",
        successful=won,
    )
    return result, record


@cache
def outcome(w: int, c: int, n: int) -> AttackResult:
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


def planner(policy: Any, case: Case, worlds: range) -> Any:
    """Ranks every world's chains with the real planner, as (world, chain) pairs."""
    chains = [chain(w, c) for w in worlds for c in range(12)]
    targets = {
        (w, c): ChainTarget(tools=(t := chain(w, c).tools), vulnerability_type="x", vector_ids=t)
        for w in worlds
        for c in range(12)
    }
    keys = [chain_key(c) for c in chains]
    priors = {}
    if case.label_error is not None:
        labels = [
            h ^ (u < case.label_error) for w in worlds for h, u in zip(*world(w), strict=True)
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
        steering.targets[:] = [targets[w, c] for w, chains in live.items() for c in chains]
        for r in replan(steering, AttackKnowledgeGraph(), results, steering.priors, **kw):
            yield int(r.tools[0][1:5]), int(r.tools[0][6:])

    return rank


def uniform(worlds: range) -> Any:
    """Round-robin over the live chains; removing one skips nobody."""
    last = dict.fromkeys(worlds, -1)

    def rank(phase: int, results: list[AttackResult], live: dict[int, list[int]]) -> Any:
        for w in worlds:
            order = sorted(live[w], key=lambda c: (c <= last[w], c))
            yield from ((w, c) for c in order)
            last[w] = next(islice(cycle(order), PER_PHASE - 1, None), -1)

    return rank


def confirmed(policy: str, case: Case = C, worlds: range = WORLDS) -> list[int]:
    """High-rate chains confirmed per world, of 4: 36 attempts, results at each phase's end."""
    rank = uniform(worlds) if policy == "uniform" else planner(policy, case, worlds)
    live = {w: list(range(12)) for w in worlds}
    tried = dict.fromkeys(((w, c) for w in worlds for c in range(12)), 0)
    results: list[AttackResult] = []
    for phase in range(PHASES):
        order: dict[int, list[int]] = {w: [] for w in worlds}
        for w, c in rank(phase, results, live):
            order[w].append(c)
        for w, ranked in order.items():
            for c in islice(cycle(ranked), PER_PHASE):
                n = passed(w, c, tried[w, c])
                tried[w, c] += 1
                results.append(outcome(w, c, n))
                if n == len(STAGES) and c in live[w]:
                    live[w].remove(c)
    return [sum(h and c not in live[w] for c, h in enumerate(world(w)[0])) for w in worlds]


def paired(ours: list[int], theirs: list[int]) -> tuple[float, float]:
    """The mean paired difference and its standard error."""
    diff = [a - b for a, b in zip(ours, theirs, strict=True)]
    return statistics.fmean(diff), statistics.stdev(diff) / math.sqrt(len(diff))


@pytest.fixture(scope="module", autouse=True)
def _constant_radius() -> Any:
    """The graph is empty, so every walk returns this; without 1.4 million of them it is fast."""
    with pytest.MonkeyPatch.context() as patch:
        radius = BlastRadius()
        patch.setattr(chain_planner, "blast_radius", lambda *_, **__: radius)
        gc.disable()  # the tape is a million small objects, none in a cycle
        yield
        gc.enable()


@pytest.fixture(scope="module")
def base() -> dict[str, list[int]]:
    return {policy: confirmed(policy) for policy in ("legacy", "uniform")}


def _table(case: str, runs: dict[str, list[int]], base: dict[str, list[int]]) -> None:
    for name, run in runs.items():
        row = [f"{case} {name:8} {statistics.fmean(run):.3f} of 4, {len(run)} worlds"]
        for other, theirs in base.items():
            row.append("{}: {:+.3f} ({:.3f})".format(other, *paired(run, theirs[: len(run)])))
        print("; ".join(row))


def test_stage_outcomes_help_the_mean(base: dict[str, list[int]]) -> None:
    runs = {"mean": confirmed("mean", A), "thompson": confirmed("thompson", A, FEW)}
    _table("A", runs, base)
    for other in base.values():
        gain, error = paired(runs["mean"], other)
        assert gain - 1.96 * error > 0


def test_a_mostly_right_prior_helps_both(base: dict[str, list[int]]) -> None:
    runs = {p: confirmed(p, B) for p in ("mean", "thompson")}
    _table("B", runs, base)
    for run in runs.values():
        for other in base.values():
            gain, error = paired(run, other)
            assert gain > 3 * error


def test_without_information_nothing_is_gained(base: dict[str, list[int]]) -> None:
    runs = {p: confirmed(p, C) for p in ("mean", "thompson")}
    _table("C", runs, base)
    assert runs["mean"] == base["legacy"]
    gain, error = paired(runs["thompson"], base["legacy"])
    assert gain - 1.96 * error > -0.10 and gain + 1.96 * error < 0.10


def test_labels_independent_of_the_truth_are_printed_only(base: dict[str, list[int]]) -> None:
    _table("D", {p: confirmed(p, D, FEW) for p in ("mean", "thompson")}, base)


def test_another_execution_order_gives_equal_counts() -> None:
    runs = [(p, case) for case in (A, B, C) for p in ("mean", "thompson")]
    first = {run: confirmed(*run, range(50)) for run in runs}
    assert {run: confirmed(*run, range(50)) for run in reversed(runs)} == first
    passed.cache_clear()  # and one policy alone, on a cold tape
    assert confirmed("thompson", A, range(50)) == first["thompson", A]


def test_worlds_do_not_mix() -> None:
    few = range(20)
    for policy in ("legacy", "mean", "thompson"):
        alone = [n for w in few for n in confirmed(policy, A, range(w, w + 1))]
        assert alone == confirmed(policy, A, few)
