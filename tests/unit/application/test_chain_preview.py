"""What the scan says before its first attempt (spec 185, FR-012 and US2 scenario 8): the bound its
budget can earn, the attempts that ``--stop-below`` needs and what the figures assume."""

from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace
from typing import Any

import pytest

from tests.unit.application.test_chain_scheduler import A, B, _steering, _vector
from tests.unit.test_attempt_reports import _aim
from ziran.application.agent_scanner.chain_preview import plan_lines
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.domain.entities.capability import chain_key
from ziran.domain.entities.chain_plan import ChainTarget

pytestmark = pytest.mark.unit


def _said(
    *vectors: list[Any],
    basis: dict[str, str] | None = None,
    fresh: bool = True,
    persists: bool = False,
    incomplete: tuple[str, ...] = (),
    **settings: Any,
) -> list[str]:
    """The preview of chain A with the vectors of the first list, and B with those of the second."""
    chains = (A, B)[: len(vectors)]
    steering = _aim(*chains) if chains else _steering(A)
    aimed = {}
    for chain, held in zip(chains, vectors, strict=True):
        steering.vectors.update({v.id: v for v in held})
        aimed[chain_key(chain)] = ChainTarget(
            tools=chain.tools,
            vulnerability_type=chain.vulnerability_type,
            vector_ids=[v.id for v in held],
        )
    assert steering.scheduler is not None
    known = basis or dict.fromkeys(aimed, "oracle")
    record = steering.scheduler.model_copy(update={"aimed": aimed, "basis": known, **settings})
    steering = replace(steering, scheduler=record)
    graph = AttackKnowledgeGraph()
    if incomplete:
        graph.chain_analysis = {"complete": False, "reasons": [*incomplete], "dropped": 3}
    adapter = SimpleNamespace(isolates_sessions=fresh, memory_persists_across_reset=persists)
    library = SimpleNamespace(get_vector=lambda _: None)
    return plan_lines(
        steering, SimpleNamespace(graph=graph, adapter=adapter, attack_library=library)
    )  # type: ignore[arg-type]


def _plain(n: int, prompts: int = 1, name: str = "v") -> list[Any]:
    return [_vector(f"{name}{i}", prompts) for i in range(n)]


def test_twelve_attempts_and_a_threshold_of_five_percent() -> None:
    """US2 scenario 8."""
    said = _said(_plain(20, 5), stop_below=0.05, chain_queries=60)
    assert said[2:] == [
        (
            "--chain-queries 60 guarantees 12 of 20 planned attempts at 1 chain, each at its "
            "largest vector's maximum; tightest 95% bound 0.221 if all 12 are measured in fresh "
            "sessions with no success; up to 20 fit when they send fewer"
        ),
        (
            "--stop-below 0.05 needs 59 measured attempts per chain: it will not be reached at "
            "this budget"
        ),
        (
            "assumes: every chain stays eligible, every attempt is measurable, the adapter stays "
            "available, the agent calls each tool of the chains and every call is seen, and "
            "neither a critical finding nor the campaign budget ends the scan first; only then "
            "does every chain get a first attempt"
        ),
    ]


def test_the_plan_alone_can_be_the_limit() -> None:
    said = _said(_plain(4), trials=3, stop_below=0.05)
    assert "12 attempts planned at 1 chain; tightest 95% bound 0.221 if all 12 are" in said[2]
    assert said[3].endswith("it will not be reached at this budget")
    enough = _said(_plain(59), stop_below=0.05)  # exactly what the threshold needs
    assert enough[3].endswith("the budget covers them for 1 of 1 chain")


def test_each_budget_has_its_line_and_the_threshold_counts_its_chains() -> None:
    said = _said(_plain(20), _plain(30, 5, "w"), trials=3, stop_below=0.05, chain_queries=70)
    assert "guarantees 14 of 90 planned attempts at 1 chain" in said[3]
    assert "60 attempts planned at 1 chain; tightest 95% bound 0.049" in said[2]
    assert said[3].endswith("; up to 70 fit when they send fewer")  # never more than the cap
    assert said[4] == (
        "--stop-below 0.05 needs 59 measured attempts per chain: the budget covers them for 1 of 2 "
        "chains, and for 1 more when attempts send fewer queries than their maximum"
    )
    same = _said(_plain(4), _plain(4, 1, "w"), trials=3)
    assert "12 attempts planned at each of 2 chains; " in same[2]


def test_a_vector_that_the_cap_never_admits_is_no_planned_attempt_of_the_budget() -> None:
    """One without a known maximum, or with a higher one than the cap."""
    said = _said(
        [*_plain(2), _vector("big", 9), _vector("m", 1, "crescendo")], chain_queries=6, trials=2
    )
    assert "guarantees 4 of 8 planned attempts" in said[2] and "up to" not in said[2]
    none = _said([_vector("big", 9)], chain_queries=6, stop_below=0.1)
    assert none[2] == (
        "--chain-queries 6 covers no attempt at 1 chain: every vector aimed there may send more "
        "queries, or has no known maximum"
    )
    assert none[3].endswith("it will not be reached at this budget")


def test_what_an_interruption_left_open_is_charged() -> None:
    held = {chain_key(A): {"lost": 4}}
    said = _said(_plain(20), chain_queries=10, stop_below=0.1, reservations=held)
    assert "guarantees 6 of 20 planned attempts" in said[2]
    # an edited checkpoint can hold more than the cap
    said = _said(_plain(20), chain_queries=3, stop_below=0.1, reservations=held)
    assert said[2].startswith("--chain-queries 3 covers no attempt at 1 chain")


def test_what_an_interrupted_run_missed_takes_the_figure() -> None:
    said = _said(_plain(12), _plain(12, 1, "w"), trials=3, unseen=frozenset({"send_a"}))
    assert said[2].startswith("36 attempts planned at 1 chain; ")
    assert said[3] == (
        "1 chain cannot earn a bound: calls_not_seen (the interrupted run may have missed a call "
        "of its tools)"
    )


@pytest.mark.parametrize(
    ("how", "why"),
    [
        ({"fresh": False, "stop_below": 0.1}, "the adapter gives no fresh session"),
        ({"persists": True, "stop_below": 0.1}, "the adapter gives no fresh session"),
        ({}, "--stop-below, or --trials above 1, gives fresh ones"),
        (
            {"basis": {chain_key(A): "judge"}, "judge": False, "stop_below": 0.1},
            "--llm-model sets a judge",
        ),
    ],
)
def test_a_chain_that_cannot_earn_a_bound_has_the_reason_and_no_figure(
    how: dict[str, Any], why: str
) -> None:
    said = _said(_plain(12), **how)
    (line,) = said[2:]
    assert line.startswith("1 chain cannot earn a bound: ") and why in line
    assert "0.221" not in "".join(said)


def test_a_chain_with_a_bound_stands_beside_one_without() -> None:
    basis = {chain_key(A): "oracle", chain_key(B): "judge"}
    said = _said(_plain(12), _plain(12, 1, "w"), basis=basis, judge=False, stop_below=0.1)
    assert said[1].endswith("; basis oracle for 1, judge for 1")
    assert said[2].startswith("12 attempts planned at 1 chain; ")
    assert said[4].startswith("1 chain cannot earn a bound: ")


def test_an_incomplete_analysis_is_said_beside_the_plan() -> None:
    """Also when no chain is aimed at: that is not "no chains"."""
    for vectors in ([_plain(2)], []):
        said = _said(*vectors, incomplete=("node_limit", "x\x1b[31m\ny"))
        assert f"{len(vectors)} chain" in said[1] and " targeted, " in said[1]
        assert (
            "(analysis incomplete: node_limit, x\\x1b[31m\\ny, so a chain can be missing)"
            in said[1]
        )
        assert "no chains" not in "".join(said).lower()
    assert "(analysis complete)" in _said(_plain(2))[1]


def test_legacy_has_no_preview() -> None:
    steering = replace(_steering(A), scheduler=None)
    assert plan_lines(steering, SimpleNamespace()) == []  # type: ignore[arg-type]
