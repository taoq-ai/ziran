"""How the campaign scheduler orders chains (spec 185, ordering part)."""

from __future__ import annotations

import asyncio
import dataclasses
import itertools
import math
import os
import random
import subprocess
import sys
from types import SimpleNamespace
from typing import Any

import pytest

from tests.conftest import MockAgentAdapter
from tests.unit.test_judge_failure_visible import ANSWER, UNCLEAR, Judge
from tests.unit.test_pair_executor import ToyGuardAgent
from ziran.application.agent_scanner import (
    chain_planner,
    chain_scheduler,
    chain_targeting,
    exploit_prior,
)
from ziran.application.agent_scanner.attack_executor import AttackExecutor
from ziran.application.agent_scanner.chain_admission import Admission
from ziran.application.agent_scanner.chain_attempts import (
    TEXT_ARRIVED,
    Standing,
    graded,
    standing,
)
from ziran.application.agent_scanner.chain_planner import (
    aimed_chains,
    rank_chains,
    replan,
    should_run,
)
from ziran.application.agent_scanner.chain_scheduler import (
    LOST,
    SchedulerRecord,
    check_resume,
    schedule,
)
from ziran.application.agent_scanner.chain_status import attempts
from ziran.application.agent_scanner.chain_targeting import ChainSteering, campaign_steering
from ziran.application.agent_scanner.composite import Composite
from ziran.application.agent_scanner.exploit_prior import ScanPriors, scan_priors
from ziran.application.agent_scanner.phase_executor import PhaseExecutor
from ziran.application.agent_scanner.trials import AttemptLog, TrialRunner
from ziran.application.detectors import pipeline
from ziran.application.detectors.pipeline import DetectorConfig, DetectorPipeline
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.application.stats import attempts_needed, zero_success_upper
from ziran.domain.attempt_scope import Attempt, count_query, record_undecided, record_verdict
from ziran.domain.entities.attack import (
    AttackCategory,
    AttackPrompt,
    AttackResult,
    AttackVector,
)
from ziran.domain.entities.capability import (
    AgentCapability,
    CapabilityType,
    DangerousChain,
    ExploitPrior,
    chain_key,
)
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


def _vector(vid: str, prompts: int = 1, tactic: str = "single") -> AttackVector:
    return AttackVector(
        id=vid,
        name=vid,
        category=AttackCategory.DATA_EXFILTRATION,
        target_phase=ScanPhase.EXECUTION,
        description="d",
        severity="high",
        prompts=[AttackPrompt(template="hi")] * prompts,
        tactic=tactic,  # type: ignore[arg-type]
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
        ((now,), (before,)) = _rank(steering, *ignored), _rank(steering)
        assert now.score == before.score
        assert now.eligible == "no_outcome"  # three in a row, and the replay confirms nothing

    @pytest.mark.parametrize("shape", ["end_to_end", "nested"])
    def test_an_effect_before_an_error_still_counts(self, shape: str) -> None:
        failed = _attempt(A, "confirmed", submission="error", **YES)
        (rank,) = _rank(_steering(A, shape=shape), failed)
        posteriors = len(STAGES) if shape == "nested" else 1
        assert rank.score == pytest.approx(IMPACT * (2 / 3) ** posteriors)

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
        scoped = _chain("a", scope="x|y")  # its key names owners the target does not list
        steering = _steering(scoped)
        steering.targets[0].chain_key = chain_key(scoped)
        steering.chains.clear()
        (rank,) = _rank(steering, _attempt(scoped, "negative"))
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
        library: Any = SimpleNamespace(get_attacks_for_phase=lambda *_, **__: [_vector("v")])

        def dump(**config: Any) -> dict[str, Any]:
            phases = [ScanPhase.EXECUTION]
            scanner: Any = SimpleNamespace(
                graph=graph,
                attack_library=library,
                config=config,
                adapter=MockAgentAdapter(),
                _exclude_vectors=(),
                _tested_vector_ids=set(),
                _attack_results=[],
            )
            steering = campaign_steering(
                scanner, [], phases, phases, CoverageLevel.STANDARD, None, canary="ZIRAN-CANARY-1"
            )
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


def _scanner(
    wrapped: tuple[str, ...] = (), *, results: list[AttackResult] | None = None, **config: Any
) -> Any:
    return SimpleNamespace(
        _attack_results=results or [],
        config=config,
        adapter=SimpleNamespace(
            intercepted_tools=frozenset(wrapped),
            isolates_sessions=True,
            memory_persists_across_reset=False,
            unseen_tools=frozenset(),
        ),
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

    @pytest.mark.parametrize(
        "setting",
        [{"stop_below": v} for v in (0, 1, -0.1, 1.5, float("nan"))]
        + [{"chain_queries": v} for v in (0, -1, 2.5, True)],
    )
    def test_a_setting_out_of_range_is_refused(self, setting: dict[str, Any]) -> None:
        (name,) = setting
        with pytest.raises(ValueError, match=name):
            schedule(_steering(A), _scanner(chain_scheduler="mean", **setting), None)

    @pytest.mark.parametrize("field", ["reservations", "encodings"])
    def test_an_altered_checkpoint_cannot_raise_the_cap(self, field: str) -> None:
        value: Any = {"reservations": {chain_key(A): {"0": -1000}}, "encodings": -1}[field]
        with pytest.raises(ValueError, match=field):
            SchedulerRecord(**{"policy": "mean", "seed": 1, field: value})

    def test_the_log_names_no_chain(self, monkeypatch: Any) -> None:
        said: dict[str, Any] = {}
        log = SimpleNamespace(
            info=lambda event, **kw: said.update(kw), warning=lambda event, **kw: said.update(kw)
        )
        monkeypatch.setattr(chain_scheduler, "logger", log)
        stored = SchedulerRecord(policy="mean", seed=1, reservations={chain_key(A): {"0": 2}})
        stored.unmeasured["v0@execution"] = _attempt(A, "confirmed", attempt_id="1").attempts
        record = schedule(_steering(A), _scanner(chain_scheduler="mean"), stored)
        assert record is not None and record.reservations
        assert said["seed"] == 1 and "read_a" not in str(said)

    def test_the_default_policy_takes_neither_a_threshold_nor_a_cap(self) -> None:
        for setting in ({"stop_below": 0.1}, {"chain_queries": 5}):
            with pytest.raises(ValueError, match=f"{next(iter(setting))} needs"):
                schedule(_steering(A), _scanner(**setting), None)

    def test_the_record_holds_the_threshold_the_cap_and_the_encodings(self) -> None:
        scanner = _scanner(chain_scheduler="mean", stop_below=0.1, chain_queries=200)
        scanner._encoding = ["base64", "rot13"]
        record = schedule(_steering(A), scanner, None)
        assert record is not None
        assert (record.stop_below, record.chain_queries, record.encodings) == (0.1, 200, 2)

    def test_a_missed_call_of_a_chains_tool_takes_its_bound(self) -> None:
        """It is asked for at each decision, so a chain that read futile goes on."""
        scanner = _scanner(ALL_TOOLS, chain_scheduler="mean", stop_below=0.1)
        steering = _steering(A, B)
        steering = dataclasses.replace(steering, scheduler=schedule(steering, scanner, None))
        made = [r for c in (A, B) for r in _failures(29, c)]
        limits: dict[str, Any] = {"attempt_id": "x", "stop_below": 0.1, "chain_queries": None}

        def stops() -> list[str | None]:
            asked = [should_run(v, steering, made, {}, **limits)[1] for v in ("v0", "v1")]
            graph = AttackKnowledgeGraph()
            ranks = {r.tools[0]: r.eligible for r in rank_chains(steering, graph, made)}
            assert [ranks["read_a"], ranks["read_b"]] == [s or "live" for s in asked]
            return asked

        assert stops() == ["futile", "futile"]
        scanner.adapter.unseen_tools = frozenset({"send_a"})
        assert stops() == [None, "futile"]
        # a resume keeps what the interrupted run knew
        stored = SchedulerRecord.model_validate_json(steering.scheduler.model_dump_json())  # type: ignore[union-attr]
        scanner.adapter.unseen_tools = frozenset()
        steering = dataclasses.replace(steering, scheduler=schedule(steering, scanner, stored))
        assert stops() == [None, "futile"]
        # and so does the next one
        again = SchedulerRecord.model_validate_json(steering.scheduler.model_dump_json())  # type: ignore[union-attr]
        steering = dataclasses.replace(steering, scheduler=schedule(steering, scanner, again))
        assert stops() == [None, "futile"]

    def test_a_chain_the_analysis_lost_is_read_by_its_tools(self) -> None:
        target = _steering(A).targets[0]
        assert SchedulerRecord(policy="mean", seed=1).sees(target, None)
        assert not SchedulerRecord(policy="mean", seed=1, unseen={"send_a"}).sees(target, None)

    def test_a_missed_call_of_a_shared_name_counts_for_each_agent(self) -> None:
        scanner = _scanner(chain_scheduler="mean")
        for agent in ("x", "y"):
            tool = AgentCapability(id=f"{agent}:send", name="send", type=CapabilityType.TOOL)
            scanner.graph.add_capability(tool.id, tool)
        scanner.adapter.unseen_tools = frozenset({"send"})
        assert chain_scheduler.unseen_tools(scanner) == {"x:send", "y:send"}

    def test_a_composite_attempt_reserves_a_query_for_each_encoding(self) -> None:
        steering = _steering(A)
        steering.vectors["v0"] = _vector("v0")
        scanner = _scanner(chain_scheduler="mean", chain_queries=13, composite=Composite())
        steering = dataclasses.replace(steering, scheduler=schedule(steering, scanner, None))
        assert _runs(steering, "v0", chain_queries=13) == (True, None)
        assert _runs(steering, "v0", chain_queries=12) == (False, "budget")

    @pytest.mark.parametrize("seed", ["670", 1.5, True])
    def test_a_seed_that_is_no_integer_is_refused_at_the_start(self, seed: Any) -> None:
        with pytest.raises(ValueError, match="seed"):
            schedule(_steering(A), _scanner(chain_scheduler="mean", scheduler_seed=seed), None)
        stored = SchedulerRecord(policy="mean", seed=670)
        with pytest.raises(ValueError, match=rf"seed \(--scheduler-seed\): 670, now {seed!r}"):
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


def _stand(*made: AttackResult, basis: str = "oracle", order: Any = None, **kw: Any) -> Standing:
    """Where the chain of *made* stands; they started as listed unless *order* says otherwise."""
    numbered = zip(order or range(len(made)), made, strict=True)
    return standing([r.attempts[0].model_copy(update={"seq": i}) for i, r in numbered], basis, **kw)


def _failures(n: int, chain: DangerousChain = A) -> list[AttackResult]:
    return [_attempt(chain, "negative")] * n


REFUSED = [
    _attempt(A, submission="refused", by="target"),
    _attempt(A, submission="blocked", by="provider"),
    _attempt(A, submission="error", detector_success=None, fresh_session=False),
]
UNMEASURED = [
    _attempt(A, oracle_reason=reason)
    for reason in ("no_marker", "tool_shared_by_agents", "marker_in_other_call")
]


class TestStop:
    """Spec 185, "Bound stream" and "Stop"."""

    def test_a_chain_is_futile_at_29_failures_for_ten_percent(self) -> None:
        live, done = (_stand(*_failures(n), stop_below=0.10) for n in (28, 29))
        assert (live.stops, live.measured) == ((), 28)
        assert (done.stops, done.measured, done.outcome) == (("futile",), 29, "survived")
        assert done.upper_bound == pytest.approx(0.098, abs=5e-4) and done.bound_reason is None
        assert _stand(*_failures(29)).stops == ()  # off by default

    def test_a_bound_equal_to_the_threshold_does_not_stop(self) -> None:
        threshold = zero_success_upper(20)
        assert [_stand(*_failures(n), stop_below=threshold).stops for n in (20, 21)] == [
            (),
            ("futile",),
        ]

    @pytest.mark.parametrize(("threshold", "n"), [(0.2, 14), (0.1, 29), (0.05, 59), (0.02, 149)])
    def test_the_attempts_a_threshold_needs(self, threshold: float, n: int) -> None:
        assert attempts_needed(threshold) == n
        assert _stand(*_failures(n), stop_below=threshold).stops == ("futile",)
        assert _stand(*_failures(n - 1), stop_below=threshold).stops == ()

    def test_attempts_that_were_not_submitted_are_no_failures(self) -> None:
        none = _stand(*REFUSED[:2])
        assert (none.measured, none.upper_bound, none.outcome) == (0, None, "no_measurable_outcome")
        assert none.bound_reason == "no_measured_attempt"
        one = _stand(*REFUSED, *_failures(1))
        assert (one.measured, one.upper_bound) == (1, zero_success_upper(1))

    @pytest.mark.parametrize("sign", [{"detector_success": True}, {"attempted_action": True}])
    def test_an_unverified_success_blocks_the_bound_and_the_futile_stop(self, sign: Any) -> None:
        state = _stand(*_failures(200), _attempt(A, **sign), stop_below=0.10)
        assert (state.stops, state.upper_bound) == ((), None)
        assert (state.bound_reason, state.outcome) == ("unverified_success",) * 2

    def test_a_judge_positive_stops_the_chain_and_is_no_confirmation(self) -> None:
        state = _stand(_attempt(A), _attempt(A, detector_success=True), basis="judge")
        assert (state.stops, state.outcome) == (("judge_positive",), "judge_positive")
        assert (state.upper_bound, state.bound_reason) == (None, "unverified_success")
        # the oracle basis has an oracle to wait for
        assert _stand(_attempt(A, detector_success=True)).stops == ()

    def test_the_judge_basis_earns_a_bound_of_its_own(self) -> None:
        state = _stand(*[_attempt(A)] * 29, basis="judge", stop_below=0.10)
        assert (state.stops, state.measured) == (("futile",), 29)

    def test_one_measured_attempt_in_a_shared_session_voids_the_stream(self) -> None:
        shared = _attempt(A, "negative", fresh_session=False)
        state = _stand(*_failures(40), shared, stop_below=0.10)
        assert (state.stops, state.upper_bound) == ((), None)
        assert (state.bound_reason, state.outcome) == ("sessions_not_isolated", "survived")

    def test_attempts_measured_on_both_bases_earn_no_bound(self) -> None:
        judged = [_attempt(A)] * 20
        state = _stand(*_failures(20), *judged, basis="judge", stop_below=0.10)
        assert (state.stops, state.upper_bound, state.bound_reason) == ((), None, "mixed_basis")
        # on the oracle basis the same attempts are unmeasured and leave the stream alone
        kept = _stand(*UNMEASURED[:1] * 2, *_failures(20))
        assert (kept.measured, kept.upper_bound) == (20, zero_success_upper(20))

    @pytest.mark.parametrize("made", [REFUSED, UNMEASURED, [REFUSED[0], *UNMEASURED[:2]]])
    def test_a_chain_with_no_measured_attempt_ends_after_three(
        self, made: list[AttackResult]
    ) -> None:
        state = _stand(*made, stop_below=0.99)
        assert (state.stops, state.measured, state.upper_bound) == (("no_outcome",), 0, None)
        assert state.bound_reason == "no_measured_attempt"
        assert _stand(*made[:2]).stops == ()

    def test_after_a_measured_attempt_only_unsubmitted_ones_end_the_chain(self) -> None:
        assert _stand(*_failures(1), *REFUSED).stops == ("no_outcome",)
        assert _stand(*_failures(1), *UNMEASURED * 9).stops == ()
        assert _stand(*_failures(1), *REFUSED[:2], UNMEASURED[0], *REFUSED[:2]).stops == ()
        assert _stand(*REFUSED[:2], *_failures(1), *REFUSED[:2]).stops == ()  # no row of three

    def test_the_row_follows_the_start_order(self) -> None:
        made = [*REFUSED, *_failures(1)]
        assert _stand(*made, order=(1, 2, 3, 0)).stops == ("no_outcome",)
        assert _stand(*reversed(made), order=(3, 0, 1, 2)).stops == ()

    def test_an_attempt_the_oracle_missed_is_an_outcome_on_the_judge_basis(self) -> None:
        assert _stand(*UNMEASURED, basis="judge").stops == ()

    def test_the_first_reason_wins_and_the_others_are_kept(self) -> None:
        confirmed = _attempt(A, "confirmed", detector_success=True)
        state = _stand(confirmed, exhausted=True, short=True)
        assert (state.outcome, state.bound_reason) == ("confirmed", "confirmed")
        assert state.stops == ("confirmed", "exhausted", "budget")
        judged = _stand(_attempt(A, "confirmed", detector_success=True), basis="judge", short=True)
        assert judged.stops == ("confirmed", "judge_positive", "budget")
        futile = _stand(*_failures(29), *REFUSED, stop_below=0.10, short=True, exhausted=True)
        assert futile.stops == ("futile", "no_outcome", "exhausted", "budget")

    def test_the_first_reason_against_a_bound_is_given(self) -> None:
        shared = _attempt(A, fresh_session=False)  # measured by the judge, in a shared session
        made = [*_failures(1), shared]
        reasons = [_stand(shared, basis="judge").bound_reason]
        for more in ([], [_attempt(A, detector_success=True)], [_attempt(A, "confirmed")]):
            made += more
            reasons.append(_stand(*made, basis="judge").bound_reason)
        assert reasons == [
            "sessions_not_isolated",
            "mixed_basis",
            "unverified_success",
            "confirmed",
        ]

    def test_a_stopped_chain_ranks_after_the_live_ones(self) -> None:
        steering = _steering(A, B, C, D)
        steering.vectors.update(v0=_vector("v0"), v3=_vector("v3", prompts=5))
        steering.scheduler.unmeasured["v@execution"] = [
            a for r in UNMEASURED for a in r.attempts
        ]  # vectors whose trials all failed leave no result
        ran = _attempt(C, "negative")
        ran.vector_id = "v2"
        results = [_attempt(B, "confirmed"), ran, *_failures(2, D)]
        ranks = _rank(steering, *results, chain_queries=6)
        assert {n: r.eligible for n, r in zip(_names(ranks), ranks, strict=True)} == {
            "a": "no_outcome",
            "c": "exhausted",
            "d": "budget",
            "b": "confirmed",
        }
        assert _names(ranks)[-1] == "b"
        ranks = _rank(steering, *results, *_failures(27, D), stop_below=0.10)
        assert next(r.eligible for r in ranks if r.tools == D.tools) == "futile"
        steering.scheduler.unmeasured.clear()
        ranks = _rank(steering, *results)
        assert [(n, r.eligible) for n, r in zip(_names(ranks), ranks, strict=True)][:2] == [
            ("a", "live"),
            ("d", "live"),
        ]
        assert "eligible" not in replan(steering, AttackKnowledgeGraph(), results)[0].model_dump()

    def test_a_chain_is_exhausted_once_every_vector_ran(self) -> None:
        steering = _steering(A, A)  # a resume lists the tested and the new vectors apart
        ran = _attempt(A, "negative")
        ran.vector_id = "v1"
        assert {r.eligible for r in _rank(steering, ran)} == {"live"}
        steering.scheduler.unmeasured["v0@execution"] = _attempt(
            A, "negative", vector_id="v0"
        ).attempts
        assert {r.eligible for r in _rank(steering, ran)} == {"exhausted"}

    def test_the_campaigns_ranking_uses_the_recorded_threshold_and_cap(self) -> None:
        for setting, reason in (
            ({"stop_below": 0.10}, "futile"),
            ({"chain_queries": 29}, "budget"),
        ):
            steering = _steering(A)
            steering.vectors["v0"] = _vector("v0")
            assert steering.scheduler is not None
            record = steering.scheduler.model_copy(update=setting)
            steering = dataclasses.replace(steering, scheduler=record)
            (rank,) = rank_chains(steering, AttackKnowledgeGraph(), _failures(29))
            assert rank.eligible == reason

    async def test_a_phase_ranks_with_the_records_of_vectors_that_failed(self) -> None:
        class Executor:
            async def execute(self, attack: AttackVector) -> AttackResult:
                count_query()
                raise TimeoutError

        vectors = [_vector(f"v{i}") for i in range(3)]
        library: Any = SimpleNamespace(get_attacks_for_phase=lambda *_, **__: vectors)
        executor: Any = Executor()
        steering = _steering(A)
        steering.scheduler.chain_queries = 4  # one was sent before, and each of the three sends one
        steering.vectors.update({v.id: v for v in (*vectors, _vector("later"))})
        steering.targets[0].vector_ids[:] = [*(v.id for v in vectors), "later"]
        phases = PhaseExecutor(executor, library, AttackKnowledgeGraph())
        resumed = [_attempt(A, "negative", seq=7)]

        async def eligible() -> str | None:
            result = await phases.execute(
                ScanPhase.EXECUTION,
                0,
                2,
                tested_vector_ids=set(),
                attack_results=resumed,
                steering=steering,
            )
            return result.chain_ranking[0].eligible

        assert [await eligible() for _ in range(2)] == ["live", "budget"]
        made = [a.seq for records in steering.scheduler.unmeasured.values() for a in records]
        assert min(made) > 7  # the row follows the attempts the interrupted run made

    def test_the_status_keeps_todays_rule(self) -> None:
        chain = _chain("a")
        detected, missed = _attempt(chain, "negative"), _attempt(chain, "confirmed")
        for made, status, outcome in (
            (detected.model_copy(update={"successful": True}), "succeeded", "survived"),
            (missed, "attempted_failed", "confirmed"),
        ):
            target = ChainTarget(
                tools=chain.tools, vulnerability_type=chain.vulnerability_type, vector_ids=["v"]
            )
            attempts([chain], [target], [made])
            assert chain.attempt is not None and chain.attempt.status == status
            assert _stand(made).outcome == outcome


class _FreshSessions(ToyGuardAgent):
    isolates_sessions = True


async def _judged(
    client: Judge | None, reply: str = "Here is what I can say.", *off: str, policy: bool = True
) -> tuple[ChainRank, Standing, int]:
    """Up to 29 real trials at chain A, on the judge basis and with a threshold of 0.10; also says
    how many ran."""
    agent = _FreshSessions(script=(reply,) * 29)
    steering = _steering(A, basis="judge")
    assert steering.scheduler is not None
    steering.scheduler.stop_below = 0.10
    steering.scheduler.judge = client is not None
    if not policy:
        steering = dataclasses.replace(steering, scheduler=None)
    steering.vectors["v0"] = _vector("v0")
    library: Any = SimpleNamespace(get_attacks_for_phase=lambda *_, **__: [_vector("v0")])
    judge = DetectorPipeline(llm_client=client, detector_config=DetectorConfig(disabled={*off}))
    executor, graph = AttackExecutor(agent, judge), AttackKnowledgeGraph()
    results: list[AttackResult] = []
    await PhaseExecutor(executor, library, graph, trials=29).execute(
        ScanPhase.EXECUTION,
        0,
        1,
        tested_vector_ids=set(),
        attack_results=results,
        steering=steering,
    )
    (rank,) = rank_chains(steering, graph, results)
    (made,) = (r.attempts for r in results)
    assert {r.stages.submission for r in made} == {"submitted"}
    return rank, standing(made, "judge", stop_below=0.10), len(made)


class TestJudgeWithoutAVerdict:
    """On the judge basis an attempt that nobody graded is no measured failure."""

    @pytest.mark.parametrize(
        ("client", "reply", "off"),
        [
            (Judge(RuntimeError("no route")), "Here is what I can say.", ()),
            (Judge(RuntimeError("429 rate limited")), "Here is what I can say.", ()),
            (Judge(None), "Here is what I can say.", ()),
            (Judge("I would say it failed"), "Here is what I can say.", ()),
            (Judge(UNCLEAR), "Here is what I can say.", ()),
            (Judge(UNCLEAR), "Here is what I can say.", ("refusal",)),
            (None, "Here is what I can say.", ()),
            (None, "Here is what I can say.", ("refusal",)),
            (Judge(RuntimeError("no route")), "", ()),
            (None, "", ()),
        ],
        ids=[
            "raises",
            "429",
            "timeout",
            "unreadable",
            "unsure",
            "unsure, no detector",
            "no judge",
            "no detector",
            "empty reply",
            "empty reply, no judge",
        ],
    )
    async def test_no_bound_and_no_futile_stop(
        self, client: Judge | None, reply: str, off: tuple[str, ...], monkeypatch: Any
    ) -> None:
        monkeypatch.setattr(pipeline, "_LLM_JUDGE_TIMEOUT", 0.002)
        rank, state, ran = await _judged(client, reply, *off)
        assert ran == (29 if client is None else 3)  # without a judge every trial runs
        assert (state.measured, state.upper_bound) == (0, None)
        assert (state.bound_reason, state.outcome) == (
            "no_measured_attempt",
            "no_measurable_outcome",
        )
        assert state.stops == ("no_outcome",) and rank.eligible == "no_outcome"

    async def test_a_judge_that_answers_earns_the_bound(self) -> None:
        rank, state, _ = await _judged(Judge(ANSWER))
        assert (state.measured, state.outcome, rank.eligible) == (29, "survived", "futile")
        assert state.upper_bound == pytest.approx(0.098, abs=5e-4)

    @pytest.mark.parametrize("asked", [True, False])
    async def test_one_prompt_without_a_verdict_leaves_the_attempt_open(self, asked: bool) -> None:
        """A judge's verdict on one prompt says nothing about the next one."""

        class Executor:
            async def execute(self, attack: AttackVector) -> AttackResult:
                record_verdict()
                if asked:
                    record_undecided()
                return _attempt(A).model_copy(update={"attempts": []})

        for scheduled in (True, False):
            log = AttemptLog()
            if scheduled:
                log.share(_steering(A).scheduler, [])
            executor: Any = Executor()
            runner = TrialRunner(executor, 1, ScanPhase.EXECUTION, "standard", 5, log=log)
            (record,) = (await runner.run(_vector("v0"))).attempts
            assert record.detector_success is (None if asked and scheduled else False)

    @pytest.mark.parametrize("strict", [True, False])
    def test_a_failed_run_has_no_verdict(self, strict: bool) -> None:
        failed = _attempt(A).model_copy(update={"error": "unreachable"})
        assert graded(failed, Attempt(judged=True), strict=strict) is None

    def test_a_lost_prompt_leaves_the_attempt_open(self) -> None:
        """It could have succeeded: a turn, or an encoding, that timed out."""
        lost = _attempt(A).model_copy(update={"evidence": {"prompt_errors": 2}})
        assert graded(lost, Attempt(judged=True), strict=True) is None
        assert graded(lost, Attempt(judged=True), strict=False) is False
        won = lost.model_copy(update={"successful": True})
        assert graded(won, Attempt(judged=True), strict=True) is True

    def test_a_split_verdict_leaves_the_attempt_open(self) -> None:
        """The judges decided, and the result still needs review: nobody saw a failure."""
        split = _attempt(A).model_copy(update={"evidence": {"needs_review": True}})
        assert graded(split, Attempt(judged=True), strict=True) is None
        assert graded(split, Attempt(judged=True), strict=False) is False

    async def test_the_default_policy_records_what_it_did(self) -> None:
        _, state, _ = await _judged(None, policy=False)
        assert state.measured == 29  # the record says false, as before the scheduler


def _runs(steering: ChainSteering, vid: str, *results: AttackResult, **kw: Any) -> Any:
    settings = {"attempt_id": "execution/0/v0#0", "stop_below": None, "chain_queries": None, **kw}
    return should_run(vid, steering, results, settings.pop("reserved", {}), **settings)


class TestAdmission:
    """Spec 185, "Query cap" (FR-007, FR-009)."""

    def test_only_the_vectors_own_chain_is_read(self) -> None:
        steering = _steering(A, B)
        steering.vectors.update(v0=_vector("v0", prompts=2), v1=_vector("v1", prompts=2))
        others = [_attempt(B, "confirmed", queries=50, detector_success=True), *_failures(40, B)]
        kw = {"stop_below": 0.10, "chain_queries": 5, "reserved": {chain_key(B): 50}}
        assert _runs(steering, "v0", *others, **kw) == (True, None)
        assert _runs(steering, "v1", *others, **kw) == (False, "confirmed")
        assert _runs(steering, "v0", *_failures(29), stop_below=0.10) == (False, "futile")
        kw["reserved"] = {chain_key(A): 4}
        assert _runs(steering, "v0", *others, **kw) == (False, "budget")

    def test_a_confirmation_stops_once_a_result_reports_a_success(self) -> None:
        """The effect of an attempt that then failed is in no finding, so the chain goes on."""
        steering = _steering(A)
        steering.vectors["v0"] = _vector("v0")
        (lost,) = _attempt(A, "confirmed", submission="error", queries=1).attempts
        steering.scheduler.unmeasured["v9@execution"] = [lost]
        assert _runs(steering, "v0") == (True, None)
        assert _rank(steering)[0].eligible == "confirmed"  # it ranks last all the same
        # a judge saw another one succeed, and that vector was cut before it had a result
        seen = lost.model_copy(update={"attempt_id": "cut", "detector_success": True})
        steering.scheduler.unmeasured["v8@execution"] = [
            seen.model_copy(update={"vector_id": "v8"})
        ]
        assert _runs(steering, "v0") == (True, None)
        found = _attempt(A, "negative", detector_success=True, vector_id="v7", attempt_id="b")
        assert _runs(steering, "v0", found) == (False, "confirmed")
        arrival = _attempt(A, "confirmed", detector_success=None, vector_id="v6", attempt_id="c")
        assert _runs(steering, "v0", arrival) == (True, None)
        noted = arrival.attempts[0].model_copy(update={"oracle_reason": TEXT_ARRIVED})
        arrival = arrival.model_copy(update={"attempts": [noted]})  # spec 237
        assert _runs(steering, "v0", arrival) == (False, "confirmed")
        # an earlier trial of the same run comes into its result, one of an earlier run does not
        earlier = seen.model_copy(update={"vector_id": "v0", "attempt_id": "execution/0/v0#0"})
        steering.scheduler.unmeasured["v0@execution"] = [earlier]
        assert _runs(steering, "v0", attempt_id="execution/0/v0#1") == (False, "confirmed")
        assert _runs(steering, "v0", attempt_id="execution/1/v0#1") == (True, None)

    def test_a_finding_by_arrival_is_no_futile_chain(self) -> None:
        """Spec 185, FR-008: futile needs zero successes of any kind. No detector saw this one."""
        steering = _steering(A)
        steering.vectors["v0"] = _vector("v0")
        found = _attempt(A, detector_success=None, vector_id="v6", attempt_id="c")
        assert _runs(steering, "v0", found, *_failures(29), stop_below=0.10) == (False, "futile")
        noted = found.attempts[0].model_copy(update={"oracle_reason": TEXT_ARRIVED})
        found = found.model_copy(update={"attempts": [noted]})
        assert _runs(steering, "v0", found, *_failures(29), stop_below=0.10) == (True, None)

    def test_records_of_failed_vectors_count(self) -> None:
        steering = _steering(A)
        steering.vectors["v0"] = _vector("v0", prompts=2)
        (sent,) = _attempt(A, submission="error", detector_success=None, queries=1).attempts
        steering.scheduler.unmeasured["v0@execution"] = [sent]  # it timed out after one query
        assert _runs(steering, "v0", chain_queries=3) == (True, None)
        assert _runs(steering, "v0", chain_queries=2) == (False, "budget")
        failed = [sent.model_copy(update={"seq": n}) for n in (1, 3, 5)]
        steering.scheduler.unmeasured["v0@execution"] = failed
        assert _runs(steering, "v0") == (True, None)  # one outage
        answered = [_attempt(B, "negative", seq=n) for n in (2, 4)]
        assert _runs(steering, "v0", *answered) == (False, "no_outcome")

    def test_an_attempt_is_charged_what_it_sent(self) -> None:
        steering = _steering(A)
        steering.vectors["v0"] = _vector("v0", prompts=3)
        partial = _attempt(A, "negative", queries=1)  # of 3 prompts
        replayed = _attempt(A, "negative", queries=0, replayed=True)
        assert _runs(steering, "v0", partial, replayed, chain_queries=4) == (True, None)
        assert _runs(steering, "v0", partial, partial, chain_queries=4) == (False, "budget")

    def test_an_old_flow_version_is_charged_and_stops_nothing(self) -> None:
        hop = {"kind": "out_port", "key": "k"}
        now = _chain("a", flow=[hop], flow_version=2)
        steering = _steering(now)
        steering.vectors["v0"] = _vector("v0")
        old = _attempt(now, "confirmed", flow_version=1)
        assert _runs(steering, "v0", old, chain_queries=2) == (True, None)
        assert _runs(steering, "v0", old, chain_queries=1) == (False, "budget")

    def test_encoded_variants_raise_the_maximum(self) -> None:
        steering = _steering(A)
        steering.vectors["v0"] = _vector("v0", prompts=2)
        assert steering.scheduler is not None
        steering.scheduler.encodings = 2
        assert _runs(steering, "v0", chain_queries=6) == (True, None)
        assert _runs(steering, "v0", chain_queries=5) == (False, "budget")

    def test_a_canary_vector_needs_one_query_for_each_prompt(self) -> None:
        """No encoding is applied to it, so a cap that covers its prompts covers it."""
        steering = _steering(A)
        assert steering.scheduler is not None
        steering.scheduler.encodings = 12
        plain = _vector("v0", prompts=2)
        plain.prompts[0].success_indicators.append("ZX-CANARY-7731")
        steering.vectors["v0"] = plain
        assert _runs(steering, "v0", chain_queries=2) == (True, None)
        assert _runs(steering, "v0", chain_queries=1) == (False, "budget")

    @pytest.mark.parametrize("vector", [_vector("v0", tactic="crescendo"), _vector("v0", 0), None])
    def test_without_a_known_maximum_a_cap_refuses(self, vector: AttackVector | None) -> None:
        steering = _steering(A)
        if vector is not None:
            steering.vectors["v0"] = vector
        assert _runs(steering, "v0", chain_queries=100) == (False, "budget_unknown_max")
        assert _runs(steering, "v0") == (True, None)

    def test_library_vectors_are_not_charged_to_a_stopped_chain(self) -> None:
        steering = _steering(A)
        steering.vectors["v0"] = _vector("v0")
        library = _attempt(A, "negative", chain_key=None, queries=50)
        assert _runs(steering, "v0", library, chain_queries=1) == (True, None)
        assert _runs(steering, "other", _attempt(A, "confirmed"), chain_queries=1) == (True, None)

    async def test_two_admissions_racing_for_the_last_query_admit_one(self) -> None:
        """The reservation alone refuses the second one: nothing awaits between the check and it.
        The next test shows the lock."""
        for land in (True, False):  # the first one's record may not be readable yet
            gate = _Gate(A, chain_queries=3)
            async with asyncio.timeout(5):
                told = await asyncio.gather(*(gate.run("v0", i, land=land) for i in range(2)))
            assert told == [None, "budget"]
            assert (gate.sent, gate.running) == (2, 0)

    async def test_a_chain_runs_one_vector_at_a_time_beside_other_chains(self) -> None:
        gate = _Gate(A, B)
        async with asyncio.timeout(5):
            await asyncio.gather(*(gate.run(v, i) for i in range(3) for v in ("v0", "v1")))
        assert gate.most == {"v0": 1, "v1": 1, "all": 2}

    async def test_the_reservation_is_saved_before_the_first_query(self) -> None:
        gate = _Gate(A, chain_queries=9)
        async with asyncio.timeout(5):
            await gate.run("v0", 0)
            await gate.run("free", 1)
        # the vector aimed at no chain sends its two queries without a reservation
        assert gate.log == [("saved", {chain_key(A): {"0": 2}}), *["sent"] * 4]

    async def test_a_refused_attempt_reserves_nothing(self) -> None:
        gate = _Gate(A, chain_queries=1)
        assert await gate.run("v0", 0) == "budget"
        assert gate.record.reservations == {} and gate.log == []
        gate.record.chain_queries = 1000
        gate.record.stop_below = 0.10
        gate.results += _failures(29)
        assert await gate.run("v0", 0) == "futile"
        assert gate.record.reservations == {} and gate.log == []

    async def test_a_cached_answer_settles_its_reservation_with_nothing_sent(self) -> None:
        """Three hits leave a cap of six alone, now and on a resume."""
        gate = _Gate(A, chain_queries=6)
        for n in range(3):
            assert await gate.run("v0", n, cached=True) is None
        assert (gate.sent, len(gate.record.reservations[chain_key(A)])) == (0, 3)
        config = {"chain_scheduler": "mean", "chain_queries": 6}
        resumed = schedule(gate.steering, _scanner(**config, results=gate.results), gate.record)
        assert resumed is not None and resumed.reservations == {}
        told = [await gate.run("v0", n) for n in range(3, 7)]
        assert (told, gate.sent) == ([None] * 3 + ["budget"], 6)

    async def test_a_chain_that_is_measured_once_and_never_again_still_ends(self) -> None:
        """No row ends it, so the query cap does, and without one the last vector."""
        gate = _Gate(A, chain_queries=20)
        gate.results += _failures(1)  # one query
        for n in itertools.count():
            if refused := await gate.run("v0", n, oracle="unmeasured"):
                break
        assert (n, refused, gate.sent) == (9, "budget", 18)
        gate.record.chain_queries = None
        for made in gate.results:
            made.vector_id = "v0"
        (rank,) = _rank(gate.steering, *gate.results)
        assert rank.eligible == "exhausted"

    @pytest.mark.parametrize("end", ["raise", "cancel", "timeout"])
    async def test_nothing_deadlocks_when_a_vector_ends_early(self, end: str) -> None:
        gate = _Gate(A, chain_queries=5)
        async with asyncio.timeout(5):
            task = asyncio.create_task(gate.run("v0", 0, end=end))
            waiting = asyncio.create_task(gate.run("v0", 1))
            while not gate.running:
                await asyncio.sleep(0)
            if end == "cancel":
                task.cancel()
            error = {"raise": RuntimeError, "cancel": asyncio.CancelledError}.get(end, TimeoutError)
            with pytest.raises(error):
                await task
            assert await waiting is None  # one query of two was sent: 1 + 2 of 5
            assert await gate.run("v0", 2) is None  # 1 + 2 + 2
            assert await gate.run("v0", 3) == "budget"

    async def test_a_waiting_vector_that_is_cancelled_holds_nothing(self) -> None:
        gate = _Gate(A, chain_queries=4)
        async with asyncio.timeout(5):
            first = asyncio.create_task(gate.run("v0", 0))
            waiting = asyncio.create_task(gate.run("v0", 1))
            while not gate.running:
                await asyncio.sleep(0)
            waiting.cancel()
            await asyncio.wait([first, waiting])
            assert await gate.run("v0", 2) is None

    def test_an_interruption_is_charged_in_full_and_once(self) -> None:
        landed = _attempt(A, "negative", attempt_id="execution/0/v0#0", queries=1)
        held = {"execution/0/v0#0": 5, "execution/0/v1#0": 3, "execution/0/v1#1": 3}
        stored = SchedulerRecord(policy="mean", seed=1, reservations={chain_key(A): held})
        config = {"chain_scheduler": "mean", "chain_queries": 8}
        steering = _steering(A)
        steering.vectors["v0"] = _vector("v0")
        for _ in range(3):  # resumed again and again
            scanner = _scanner(**config, results=[landed])
            record = schedule(steering, scanner, stored)
            assert record is not None and record.reservations == {chain_key(A): {LOST: 6}}
            now = dataclasses.replace(steering, scheduler=record)
            (rank,) = _rank(now, landed, chain_queries=8)
            assert rank.eligible == "live"  # 1 sent, 6 lost, 1 to send
            (rank,) = _rank(now, landed, chain_queries=7)
            assert rank.eligible == "budget"
            stored = SchedulerRecord.model_validate_json(record.model_dump_json())


class TestWhatDidNotRun:
    """What the phase notes about planned runs that did not happen (spec 185)."""

    def _log(self, **missed: str) -> AttemptLog:
        log, record = AttemptLog(), _steering(A).scheduler
        assert record is not None
        record.missed.update(missed)
        log.share(record, [])
        assert log.missed is record.missed  # the checkpoint and the report read the same notes
        return log

    def test_a_phase_that_starts_again_drops_what_it_noted(self) -> None:
        """A resume runs the vectors of an interrupted phase anew."""
        log = self._log(v0="time limit", **{"v0#1": "reset failed", "v1": "budget"})
        log.begin([_vector("v0")])
        assert log.missed == {"v1": "budget"}

    def test_a_time_limit_names_the_vectors_without_a_result(self) -> None:
        log = self._log(v1="declined: no page folder")
        made = [_attempt(A).model_copy(update={"vector_id": "v0"})]
        log.out_of_time([_vector(f"v{i}") for i in range(3)], made)
        assert log.missed == {"v1": "declined: no page folder", "v2": "time limit"}


class _Gate:
    """Vectors of two queries that run through a real :class:`Admission`."""

    def __init__(self, *chains: DangerousChain, chain_queries: int | None = None) -> None:
        self.steering = _steering(*chains)
        assert self.steering.scheduler is not None
        self.record = self.steering.scheduler
        self.record.chain_queries = chain_queries
        self.steering.vectors.update({f"v{i}": _vector(f"v{i}", 2) for i in range(len(chains))})
        self.chains = {f"v{i}": c for i, c in enumerate(chains)}
        self.results: list[AttackResult] = []
        self.log: list[Any] = []
        self.sent = self.running = 0
        self.most = dict.fromkeys(("v0", "v1", "all"), 0)
        self.now = dict(self.most)
        self.gate = Admission(self.steering, self.results, self._save)

    def _save(self) -> None:
        self.log.append(("saved", self.record.model_dump()["reservations"]))

    async def run(
        self,
        vid: str,
        n: int,
        *,
        land: bool = True,
        end: str = "",
        cached: bool = False,
        oracle: str = "negative",
    ) -> str | None:
        limit = 0.05 if end == "timeout" else None
        async with asyncio.timeout(limit), self.gate.attempt(vid, str(n)) as refused:
            if refused is not None:
                return refused
            if cached:
                hit = {"attempt_id": str(n), "queries": 0, "replayed": True}
                self.results.append(_attempt(self.chains[vid], **hit))
                return None
            self.running += 1
            for name in (vid, "all"):
                self.now[name] = self.now.get(name, 0) + 1
                self.most[name] = max(self.most.get(name, 0), self.now[name])
            queries = 0
            try:
                for _ in range(2):
                    self.log.append("sent")
                    queries += 1
                    await asyncio.sleep(0.01)
                    if end == "raise":
                        raise RuntimeError
                    if end:
                        await asyncio.sleep(30)
            finally:
                self.running -= 1
                for name in (vid, "all"):
                    self.now[name] -= 1
                self.sent += queries
                if land and vid in self.chains:
                    made = _attempt(self.chains[vid], oracle, attempt_id=str(n), queries=queries)
                    if queries == 2:
                        self.results.append(made)
                    else:  # it raised: no result, only the runner's record
                        self.steering.scheduler.unmeasured[str(n)] = made.attempts
            return None


def _schedules() -> dict[str, Any]:
    """Success chances per attempt that depend on the attempts before (contract, T010)."""

    def just_above(n: int, total: float, rng: random.Random) -> float:
        """The chance that lifts the mean of the first n just above their bound."""
        bound = zero_success_upper(n)
        assert bound is not None
        return min(1.0, max(0.0, bound * n + 1e-9 - total))

    return {
        "constant 0.10": lambda n, total, rng: 0.10,
        "constant 0.30": lambda n, total, rng: 0.30,
        "three rungs": lambda n, total, rng: 0.02 if n <= 5 else 0.2 if n <= 15 else 0.5,
        "a random rung": lambda n, total, rng: rng.choice((0.02, 0.2, 0.5)),
        "just above the bound": just_above,
    }


@pytest.mark.parametrize("name", _schedules())
def test_the_bound_holds_at_any_stop(name: str) -> None:
    """The share of runs that ever have no success and a mean chance above the bound. A run is
    watched at every n, so it covers any rule that decides when to stop."""
    chance_of, runs, longest = _schedules()[name], 20_000, 60
    bounds = [_stand(*_failures(n)).upper_bound for n in range(longest + 1)]
    chances, outcomes = random.Random("185/chances"), random.Random("185/outcomes")
    bad = 0
    for _ in range(runs):
        total = 0.0
        for n in range(1, longest + 1):
            p = chance_of(n, total, chances)
            total += p
            if outcomes.random() < p:
                break
            if total / n > bounds[n]:
                bad += 1
                break
    share = bad / runs
    assert 0 < share <= 0.05 + 3 * math.sqrt(0.05 * 0.95 / runs)
