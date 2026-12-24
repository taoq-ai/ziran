"""How the campaign scheduler orders chains (spec 185, ordering part)."""

from __future__ import annotations

import dataclasses
import math
import os
import random
import subprocess
import sys
from types import SimpleNamespace
from typing import Any

import pytest

from ziran.application.agent_scanner import (
    chain_planner,
    chain_scheduler,
    chain_targeting,
    exploit_prior,
)
from ziran.application.agent_scanner.chain_planner import aimed_chains, replan
from ziran.application.agent_scanner.chain_scheduler import (
    SchedulerRecord,
    check_resume,
    schedule,
)
from ziran.application.agent_scanner.chain_targeting import ChainSteering, plan_steering
from ziran.application.agent_scanner.exploit_prior import ScanPriors, scan_priors
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.domain.entities.attack import (
    AttackCategory,
    AttackPrompt,
    AttackResult,
    AttackVector,
)
from ziran.domain.entities.capability import DangerousChain, ExploitPrior, chain_key
from ziran.domain.entities.phase import ChainRank, ChainTarget, CoverageLevel, ScanPhase
from ziran.domain.entities.stage import STAGES, AttemptRecord, StageEvidence, StageOutcome

pytestmark = pytest.mark.unit

IMPACT = 4.0  # critical, and nothing in reach on an empty graph
YES = dict.fromkeys(STAGES, "yes")


def _chain(name: str, risk: str = "critical", **evidence: Any) -> DangerousChain:
    return DangerousChain(
        tools=[f"read_{name}", f"send_{name}"],
        risk_level=risk,
        vulnerability_type="data_exfiltration",
        exploit_description="x",
        evidence=evidence,
    )


def _attempt(chain: DangerousChain, oracle: str = "unmeasured", **fields: Any) -> AttackResult:
    """One result whose record is aimed at *chain*; *fields* are the record's or the stages'."""
    stages = {k: v for k, v in fields.items() if k in StageOutcome.model_fields}
    rest = {k: v for k, v in fields.items() if k not in stages}
    record = AttemptRecord(
        **{
            "attempt_id": "a",
            "seq": 0,
            "vector_id": "v",
            "trial": 0,
            "chain_key": chain_key(chain),
            "queries": 1,
            "fresh_session": True,
            "evidence": StageEvidence(),
            "stages": StageOutcome(**{"submission": "submitted", **stages}),
            "oracle": oracle,
            "detector_success": False,
            **rest,
        }
    )
    return AttackResult(
        vector_id="v",
        vector_name="v",
        category=AttackCategory.DATA_EXFILTRATION,
        severity="high",
        successful=False,
        attempts=[record],
    )


def _steering(
    *chains: DangerousChain,
    basis: str = "oracle",
    shape: str = "end_to_end",
    priors: dict[str, ExploitPrior] | None = None,
) -> ChainSteering:
    targets = [
        ChainTarget(
            tools=c.tools,
            vulnerability_type=c.vulnerability_type,
            vector_ids=[f"v{i}"],
            agent=c.evidence.get("agent"),
        )
        for i, c in enumerate(chains)
    ]
    record = SchedulerRecord(
        policy="mean",
        seed=1,
        model_shape=shape,  # type: ignore[arg-type]
        basis=dict.fromkeys(map(chain_key, chains), basis),  # type: ignore[arg-type]
    )
    return ChainSteering(list(chains), {}, targets, ScanPriors(priors=priors or {}), record)


def _rank(steering: ChainSteering, *results: AttackResult, **kw: Any) -> list[ChainRank]:
    kw = {"policy": "mean", **kw}
    return replan(steering, AttackKnowledgeGraph(), results, steering.priors, **kw)


def _names(ranks: list[ChainRank]) -> list[str]:
    return [r.tools[0].removeprefix("read_") for r in ranks]


A, B, C, D = (_chain(n) for n in "abcd")


class TestCounts:
    def test_the_oracle_basis_counts_confirmations_and_negatives(self) -> None:
        judged = _attempt(A, detector_success=True)  # a judge verdict is no oracle outcome
        results = [_attempt(A, "confirmed"), _attempt(A, "negative"), _attempt(A), judged]
        (rank,) = _rank(_steering(A), *results)
        assert rank.score == pytest.approx(IMPACT * 2 / 4)

    def test_the_judge_basis_counts_the_detector_on_submitted_attempts(self) -> None:
        results = [_attempt(A, detector_success=True), _attempt(A), _attempt(A)]
        (rank,) = _rank(_steering(A, basis="judge"), *results)
        assert rank.score == pytest.approx(IMPACT * 2 / 5)

    @pytest.mark.parametrize("basis", ["oracle", "judge"])
    @pytest.mark.parametrize("shape", ["end_to_end", "nested"])
    def test_replayed_and_unsubmitted_attempts_count_nowhere(self, basis: str, shape: str) -> None:
        ignored = [
            _attempt(A, "confirmed", replayed=True, detector_success=True, **YES),
            *(_attempt(A, submission=s, injection_reached="no") for s in ("refused", "error")),
            _attempt(A, submission="blocked", injection_reached="no"),
            _attempt(B, "negative", injection_reached="no"),  # another chain's attempt
        ]
        steering = _steering(A, basis=basis, shape=shape)
        assert _rank(steering, *ignored) == _rank(steering)

    def test_an_effect_before_an_error_still_counts(self) -> None:
        (rank,) = _rank(_steering(A), _attempt(A, "confirmed", submission="error"))
        assert rank.score == pytest.approx(IMPACT * 2 / 3)

    def test_a_changed_flow_version_starts_a_new_stream(self) -> None:
        flow = [{"key": "k", "kind": "out_port", "node": "read_a"}]
        now = _chain("a", flow=flow, flow_version=2)
        old, new = (_attempt(now, "negative", flow_version=v) for v in (1, 2))
        assert _rank(_steering(now), old) == _rank(_steering(now))
        assert _rank(_steering(now), new)[0].score == pytest.approx(IMPACT / 3)

    def test_two_agents_with_equal_tools_keep_separate_posteriors(self) -> None:
        one, two = _chain("a", agent="one"), _chain("a", agent="two")
        ranks = _rank(_steering(one, two), _attempt(one, "negative"))
        assert [(r.agent, r.score) for r in ranks] == [
            ("two", pytest.approx(IMPACT / 2)),
            ("one", pytest.approx(IMPACT / 3)),
        ]

    def test_a_cross_owner_chain_is_keyed_by_its_scope(self) -> None:
        crossing = _chain("a", scope="one|two")
        (rank,) = _rank(_steering(crossing), _attempt(_chain("a"), "negative"))
        assert rank.score == pytest.approx(IMPACT / 2)  # the unscoped chain's attempt is not its
        (rank,) = _rank(_steering(crossing), _attempt(crossing, "negative"))
        assert rank.score == pytest.approx(IMPACT / 3)


class TestScore:
    def test_the_nested_mean_counts_only_attempts_that_reached_the_stage(self) -> None:
        results = [
            _attempt(A, "negative", **{**YES, "send_done": "no"}),
            _attempt(A, "negative", injection_reached="yes", injection_followed="no"),
            # stage two is unknown, so stage three was not reached whatever it says
            _attempt(A, "negative", injection_reached="yes", read_done="no"),
        ]
        (rank,) = _rank(_steering(A, shape="nested"), *results)
        assert rank.score == pytest.approx(IMPACT * (4 / 5) * (2 / 4) * (2 / 3) * (1 / 3))
        assert rank.draw is None

    def test_the_prior_enters_each_shape(self) -> None:
        stages = {s: (0.5, 1.5) for s in STAGES}
        prior = ExploitPrior(a=1.6, b=0.4, informed=True, shape="nested", stages=stages)
        priors = {chain_key(A): prior}
        (flat,) = _rank(_steering(A, priors=priors))
        (nested,) = _rank(_steering(A, shape="nested", priors=priors))
        assert (flat.score, nested.score) == (
            pytest.approx(IMPACT * 0.8),
            pytest.approx(IMPACT * 0.25**4),
        )

    @pytest.mark.parametrize("shape", ["end_to_end", "nested"])
    def test_a_draw_depends_on_seed_occurrence_chain_and_stage_only(self, shape: str) -> None:
        def expected(seed: int, occurrence: int) -> float:
            keys = STAGES if shape == "nested" else ("end_to_end",)
            head = f"{seed}/1/{occurrence}/{chain_key(A)}"
            return math.prod(random.Random(f"{head}/{s}").betavariate(1, 1) for s in keys)

        for seed, occurrence in ((1, 0), (1, 1), (2, 0)):
            kw = {"policy": "thompson", "seed": seed, "phase_occurrence": occurrence}
            for steering in (_steering(A, shape=shape), _steering(B, A, shape=shape)):
                rank = next(r for r in _rank(steering, **kw) if r.tools == A.tools)
                assert rank.draw == pytest.approx(expected(seed, occurrence))
                assert rank.score == pytest.approx(IMPACT * expected(seed, occurrence))

    def test_a_tied_posterior_is_ordered_by_the_draw(self, monkeypatch: Any) -> None:
        draws = {"a": 0.2, "b": 0.9, "c": 0.5}

        def drawn(key: str, a: float, b: float) -> float:
            return next(v for n, v in draws.items() if f"read_{n}" in key)

        monkeypatch.setattr(chain_planner, "_draw", drawn)
        assert _names(_rank(_steering(A, B, C), policy="thompson", seed=1)) == ["b", "c", "a"]


class TestOrder:
    def test_untried_then_live_then_stopped_then_confirmed(self) -> None:
        low = _chain("low", risk="low")
        steering = _steering(A, B, C, D, low)
        assert steering.scheduler is not None
        steering.scheduler.basis[chain_key(B)] = "judge"
        results = [
            _attempt(A, "confirmed"),
            _attempt(B, detector_success=True),
            *[_attempt(C, "negative")] * 3,
            _attempt(D, "negative"),
        ]
        # low has the least impact and still goes first: it has no measured attempt
        assert _names(_rank(steering, *results)) == ["low", "d", "c", "b", "a"]

    def test_a_confirmation_the_judge_missed_still_goes_last(self) -> None:
        results = [_attempt(A, "confirmed"), _attempt(B, detector_success=True), _attempt(C)]
        assert _names(_rank(_steering(A, B, C, basis="judge"), *results)) == ["c", "b", "a"]

    def test_a_chain_rediscovery_lost_keeps_its_agents_attempts(self) -> None:
        lost = _chain("a", agent="x")
        steering = _steering(lost)
        steering.chains.clear()
        others = [_attempt(A, "negative")] * 2  # the same tools under no agent
        (rank,) = _rank(steering, _attempt(lost, "negative"), *others)
        assert rank.score == pytest.approx(rank.impact / 3)

    def test_two_owners_of_equal_tools_are_told_apart(self) -> None:
        one, two = _chain("a", scope="x|y"), _chain("a", scope="x|z")
        steering = _steering(one, two)
        for target, chain in zip(steering.targets, (one, two), strict=True):
            target.chain_key = chain_key(chain)
        ranks = _rank(steering, _attempt(one, "negative"))
        assert [r.score for r in ranks] == [IMPACT / 2, pytest.approx(IMPACT / 3)]
        scopes = [c["evidence"]["scope"] for c in aimed_chains(steering).values()]
        assert scopes == ["x|y", "x|z"]
        steering.targets.pop()
        record = schedule(steering, _scanner(chain_scheduler="mean"), None)
        assert record is not None and list(record.basis) == [chain_key(one)]

    def test_a_target_holds_its_chains_key_under_a_scheduler_only(self, monkeypatch: Any) -> None:
        chain = _chain("a", scope="x|y")
        monkeypatch.setattr(chain_targeting, "steering_chains", lambda *_: ([chain], {}))
        graph = AttackKnowledgeGraph()
        for tool in chain.tools:
            graph.graph.add_node(tool)
        vector = AttackVector(
            id="v",
            name="v",
            category=AttackCategory.DATA_EXFILTRATION,
            target_phase=ScanPhase.EXECUTION,
            description="d",
            severity="high",
            prompts=[AttackPrompt(template="hi")],
        )
        library: Any = SimpleNamespace(get_attacks_for_phase=lambda *_, **__: [vector])

        def dump(**config: Any) -> dict[str, Any]:
            phases = [ScanPhase.EXECUTION]
            steering = plan_steering(graph, [], library, phases, CoverageLevel.STANDARD, (), config)
            (target,) = steering.targets
            return target.model_dump()

        assert "chain_key" not in dump() and "chain_key" not in dump(chain_scheduler="legacy")
        assert dump(chain_scheduler="mean")["chain_key"] == chain_key(chain)

    def test_float_noise_in_a_score_is_a_tie(self) -> None:
        odds = (A, 0.3), (B, 0.1 + 0.2)  # 0.30000000000000004
        priors = {chain_key(c): ExploitPrior(a=a, b=0.7, informed=True) for c, a in odds}
        assert _names(_rank(_steering(B, A, priors=priors))) == ["a", "b"]

    def test_a_policy_without_a_record_is_refused(self) -> None:
        steering = dataclasses.replace(_steering(A), scheduler=None)
        with pytest.raises(ValueError, match="scheduler"):
            _rank(steering)

    def test_full_ties_follow_the_chain_key_in_any_input_order(self) -> None:
        chains = [_chain("a"), _chain("a", agent="x"), _chain("b"), _chain("a", scope="x|y")]
        ordered = sorted(map(chain_key, chains))
        assert ordered[:2] == [chain_key(chains[0]), chain_key(chains[2])]  # no agent first
        by_key = {chain_key(c): c for c in chains[:3]}
        for given in (chains[:3], chains[2::-1]):
            ranks = _rank(_steering(*given))
            expected = [by_key[k] for k in ordered if k in by_key]
            assert [(r.tools, r.agent) for r in ranks] == [
                (c.tools, c.evidence.get("agent")) for c in expected
            ]

    @pytest.mark.parametrize("policy", ["mean", "thompson"])
    def test_the_ranking_is_the_same_reversed_and_in_another_process(self, policy: str) -> None:
        here = seeded_ranking(policy)
        assert here == seeded_ranking(policy, reverse=True)
        code = f"from {__name__} import seeded_ranking; print(seeded_ranking({policy!r}))"
        env = {**os.environ, "PYTHONHASHSEED": "7", "PYTHONPATH": os.pathsep.join(sys.path)}
        run = subprocess.run(
            [sys.executable, "-c", code], env=env, capture_output=True, text=True, check=True
        )
        assert run.stdout.strip().splitlines()[-1] == str(here)


def seeded_ranking(policy: str, reverse: bool = False) -> list[str]:
    chains = [_chain(f"c{i:02}") for i in range(20)]
    results = [_attempt(c, "negative") for i, c in enumerate(chains) for _ in range(i % 4)]
    given = chains[::-1] if reverse else chains
    return _names(_rank(_steering(*given), *results, policy=policy, seed=670, phase_occurrence=3))


def _scanner(wrapped: tuple[str, ...] = (), **config: Any) -> Any:
    return SimpleNamespace(
        config=config,
        adapter=SimpleNamespace(intercepted_tools=frozenset(wrapped)),
        graph=AttackKnowledgeGraph(),
    )


ALL_TOOLS = (*A.tools, *B.tools)


class TestSchedule:
    def test_off_by_default(self) -> None:
        assert schedule(_steering(A), _scanner(), None) is None
        assert schedule(_steering(A), _scanner(chain_scheduler="legacy"), None) is None

    def test_an_unknown_policy_is_refused(self) -> None:
        with pytest.raises(ValueError, match="policy"):
            schedule(_steering(A), _scanner(chain_scheduler="best"), None)

    def test_the_seed_is_the_given_one_or_drawn_and_recorded(self) -> None:
        given = schedule(_steering(A), _scanner(chain_scheduler="mean", scheduler_seed=0), None)
        assert given is not None and (given.policy, given.seed) == ("mean", 0)
        drawn = {
            schedule(_steering(A), _scanner(chain_scheduler="thompson"), None).seed  # type: ignore[union-attr]
            for _ in range(4)
        }
        assert len(drawn) > 1

    @pytest.mark.parametrize(
        ("scanner", "basis"),
        [
            (_scanner(chain_scheduler="mean"), "judge"),
            (_scanner(("read_a",), chain_scheduler="mean"), "judge"),
            # an attempt is resisted only when every tool on the chain was watched (spec 227)
            (_scanner(("send_a",), chain_scheduler="mean"), "judge"),
            (_scanner(A.tools, chain_scheduler="mean"), "oracle"),
            (_scanner(chain_scheduler="mean", state_checks=["check"]), "oracle"),
            # a receiver can confirm a send and never rule one out
            (_scanner(chain_scheduler="mean", extensions={"receiver": object()}), "judge"),
        ],
    )
    def test_the_basis_is_oracle_where_the_send_can_be_decided(
        self, scanner: Any, basis: str
    ) -> None:
        record = schedule(_steering(A), scanner, None)
        assert record is not None and record.basis == {chain_key(A): basis}

    def test_a_trifecta_with_an_unwatched_egress_tool_is_counted_by_the_judge(self) -> None:
        legs = {"private_data": ["read_a"], "egress": ["send_a", "post_a"]}
        steering = _steering(chain := _chain("a", **legs))
        for wrapped, basis in ((A.tools, "judge"), ((*A.tools, "post_a"), "oracle")):
            record = schedule(steering, _scanner((*wrapped,), chain_scheduler="mean"), None)
            assert record is not None and record.basis == {chain_key(chain): basis}

    def test_one_end_to_end_chain_makes_the_ranking_end_to_end(self) -> None:
        def shape(steering: ChainSteering, *wrapped: str) -> str:
            record = schedule(steering, _scanner(wrapped, chain_scheduler="mean"), None)
            assert record is not None
            return record.model_shape

        assert shape(_steering(A, B), *ALL_TOOLS) == "nested"
        assert shape(_steering(A, B), *A.tools, "send_b") == "end_to_end"
        # with an artifact the priors decide: a chain it does not cover has no stage pairs
        nested = ExploitPrior(shape="nested", stages={s: (1.0, 1.0) for s in STAGES})
        for priors, expected in (
            ({chain_key(A): nested, chain_key(B): nested}, "nested"),
            ({chain_key(A): nested}, "end_to_end"),
        ):
            steering = _steering(A, B, priors=priors)
            steering.priors.artifact = SimpleNamespace(sha256="s")  # type: ignore[assignment]
            assert shape(steering, *ALL_TOOLS) == expected

    def test_an_unranked_chain_has_no_say_in_the_shape(self) -> None:
        steering = _steering(A, B)
        steering.targets[1] = steering.targets[1].model_copy(update={"vector_ids": []})
        record = schedule(steering, _scanner(A.tools, chain_scheduler="mean"), None)  # type: ignore[arg-type]
        assert record is not None
        assert (record.model_shape, list(record.basis)) == ("nested", [chain_key(A)])

    def test_a_resume_keeps_the_seed_occurrence_and_basis_it_started_with(self) -> None:
        stored = SchedulerRecord(
            policy="mean", seed=9, phase_occurrence=2, basis={chain_key(A): "judge"}
        )
        scanner = _scanner(ALL_TOOLS, chain_scheduler="mean")
        record = schedule(_steering(A, B), scanner, stored)
        assert record is not None and (record.seed, record.phase_occurrence) == (9, 2)
        assert record.basis == {chain_key(A): "judge", chain_key(B): "oracle"}

    @pytest.mark.parametrize("seed", ["670", 1.5, True])
    def test_a_seed_that_is_no_integer_is_refused_at_the_start(self, seed: Any) -> None:
        with pytest.raises(ValueError, match="seed"):
            schedule(_steering(A), _scanner(chain_scheduler="mean", scheduler_seed=seed), None)
        stored = SchedulerRecord(policy="mean", seed=670)
        with pytest.raises(ValueError, match=f"seed: 670, now {seed!r}"):
            check_resume({"chain_scheduler": "mean", "scheduler_seed": seed}, stored)

    def test_a_negative_phase_count_is_refused(self) -> None:
        with pytest.raises(ValueError, match="phase_occurrence"):
            SchedulerRecord(policy="mean", seed=1, phase_occurrence=-1)

    @pytest.mark.parametrize(
        ("stored", "wrapped", "expected"),
        [
            ("end_to_end", ALL_TOOLS, "end_to_end"),
            ("nested", ALL_TOOLS, "nested"),
            ("nested", A.tools, "end_to_end"),  # rediscovery found a chain ziran cannot see into
        ],
    )
    def test_a_resume_never_turns_to_stages(self, stored: Any, wrapped: Any, expected: str) -> None:
        before = SchedulerRecord(policy="mean", seed=1, model_shape=stored)
        record = schedule(_steering(A, B), _scanner(wrapped, chain_scheduler="mean"), before)
        assert record is not None and record.model_shape == expected

    def test_a_resume_on_other_ranking_code_is_refused_and_on_another_python_warned(
        self, monkeypatch: Any
    ) -> None:
        warned: list[str] = []
        monkeypatch.setattr(
            chain_scheduler,
            "logger",
            SimpleNamespace(warning=lambda event, **_: warned.append(event)),
        )
        config = {"chain_scheduler": "mean"}
        check_resume(config, SchedulerRecord(policy="mean", seed=1))
        assert not warned
        check_resume(config, SchedulerRecord(policy="mean", seed=1, python="3.0.0"))
        assert warned == ["chain_scheduler_python_changed"]
        with pytest.raises(ValueError, match="policy version: 0, now 1"):
            check_resume(config, SchedulerRecord(policy="mean", seed=1, policy_version=0))

    @pytest.mark.parametrize(
        ("policy", "wrapped", "expected"),
        [("mean", ALL_TOOLS, True), ("mean", ("send_a",), False), ("legacy", ALL_TOOLS, False)],
    )
    def test_a_nested_prior_is_asked_for_only_under_a_scheduler_that_sees_every_tool(
        self, monkeypatch: Any, policy: str, wrapped: tuple[str, ...], expected: bool
    ) -> None:
        asked: list[bool] = []

        def prior(artifact: Any, snap: Any, *, nested_observable: bool = False) -> ExploitPrior:
            asked.append(nested_observable)
            return ExploitPrior()

        monkeypatch.setattr(exploit_prior, "prior_for", prior)
        scan_priors(_steering(A), _scanner(wrapped, chain_scheduler=policy), [])
        assert asked == [expected]
        # a trifecta is seen when its other egress tool is too
        legs = {"private_data": ["read_a"], "egress": ["send_a", "post_a"]}
        for seen, nested in ((wrapped, False), ((*wrapped, "post_a"), expected)):
            scan_priors(_steering(_chain("a", **legs)), _scanner(seen, chain_scheduler=policy), [])
            assert asked.pop() == nested
