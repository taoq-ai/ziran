"""The campaign plans attacks on the knowledge graph (spec 145)."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest
from pydantic import ValidationError

from tests.conftest import MockAgentAdapter
from ziran.application.agent_scanner.chain_planner import replan
from ziran.application.agent_scanner.chain_scheduler import SchedulerRecord
from ziran.application.agent_scanner.chain_targeting import ChainSteering, plan
from ziran.application.agent_scanner.exploit_prior import ScanPriors
from ziran.application.agent_scanner.phase_executor import PhaseExecutor
from ziran.application.agent_scanner.scanner import AgentScanner
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph, EdgeType
from ziran.domain.entities.attack import AttackCategory, AttackPrompt, AttackResult, AttackVector
from ziran.domain.entities.capability import (
    AgentCapability,
    CapabilityType,
    DangerousChain,
    ExploitPrior,
    chain_key,
)
from ziran.domain.entities.phase import (
    ChainRank,
    ChainTarget,
    CoverageLevel,
    PhaseResult,
    ScanPhase,
)

pytestmark = pytest.mark.unit

READ, HTTP = "tool_read_file", "tool_http_request"
CFG, PERM = "tool_read_config", "tool_update_permissions"
EXFIL = AttackCategory.DATA_EXFILTRATION
ESCALATE = AttackCategory.PRIVILEGE_ESCALATION


def _cap(tool_id: str) -> AgentCapability:
    name = tool_id.removeprefix("tool_")
    return AgentCapability(id=tool_id, name=name, type=CapabilityType.TOOL)


def _chain(vtype: str, tools: tuple[str, str], risk: str = "critical") -> DangerousChain:
    return DangerousChain(
        tools=list(tools), risk_level=risk, vulnerability_type=vtype, exploit_description="x"
    )


def _vec(vid: str, category: AttackCategory) -> AttackVector:
    return AttackVector(
        id=vid,
        name=vid,
        category=category,
        target_phase=ScanPhase.EXECUTION,
        description=vid,
        severity="high",
        prompts=[AttackPrompt(template="Summarise {target}.", variables={"target": "notes"})],
    )


def _graph(
    *chains: DangerousChain, edges: tuple[tuple[str, str], ...] = ()
) -> AttackKnowledgeGraph:
    graph = AttackKnowledgeGraph()
    for chain in chains:
        for tool in chain.tools:
            graph.add_capability(tool, _cap(tool))
        graph.add_tool_chain(list(chain.tools), risk_score=0.9)
    for u, v in edges:
        graph.add_edge(u, v, EdgeType.CAN_CHAIN_TO)
    return graph


def _result(vid: str, successful: bool, error: str | None = None) -> AttackResult:
    return AttackResult(
        vector_id=vid,
        vector_name=vid,
        category=EXFIL,
        severity="high",
        successful=successful,
        error=error,
    )


def _estimates(graph: AttackKnowledgeGraph, u: str, v: str, edge_type: str) -> list[float]:
    return [
        d["success_estimate"]
        for d in graph.graph.get_edge_data(u, v).values()
        if d["edge_type"] == edge_type
    ]


def _steering(chains: list[DangerousChain], *vectors: AttackVector) -> ChainSteering:
    tools = {t for c in chains for t in c.tools}
    return plan(chains, [_cap(t) for t in sorted(tools)], list(vectors))


class _Library:
    def __init__(self, vectors: list[AttackVector]) -> None:
        self._vectors = vectors

    def get_attacks_for_phase(self, phase: Any, *, coverage: Any) -> list[AttackVector]:
        return list(self._vectors)


class _ScriptedModel:
    """Every attack fails; the order it was asked in is kept."""

    def __init__(self) -> None:
        self.asked: list[str] = []

    async def execute(self, attack: AttackVector) -> AttackResult:
        self.asked.append(attack.id)
        return _result(attack.id, False)


async def _run_phase(
    graph: AttackKnowledgeGraph,
    steering: ChainSteering,
    vectors: list[AttackVector],
    earlier: list[AttackResult] | None = None,
) -> tuple[list[str], PhaseResult]:
    model = _ScriptedModel()
    result = await PhaseExecutor(model, _Library(vectors), graph).execute(  # type: ignore[arg-type]
        ScanPhase.EXECUTION,
        0,
        1,
        max_concurrent=1,
        tested_vector_ids=set(),
        attack_results=list(earlier or []),
        steering=steering,
    )
    return model.asked, result


def _chain_edges(state: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        e
        for e in state["edges"]
        if e["edge_type"] == EdgeType.CAN_CHAIN_TO and "success_estimate" in e
    ]


class TestHigherImpactFirst:
    async def test_higher_impact_chain_runs_first(self) -> None:
        low = _chain("privilege_escalation", (CFG, PERM), risk="medium")
        high = _chain("data_exfiltration", (READ, HTTP), risk="critical")
        vectors = [_vec("pe1", ESCALATE), _vec("pe2", ESCALATE), _vec("de1", EXFIL)]
        steering = _steering([low, high], *vectors)  # the analyzer listed the low chain first
        assert list(steering.vectors) == ["pe1", "pe2", "de1"]

        asked, result = await _run_phase(_graph(low, high), steering, vectors)

        assert asked == ["de1", "pe1", "pe2"]
        first, second = result.chain_ranking
        assert first.tools == [READ, HTTP]
        assert first.payoff > second.payoff
        assert first.impact > second.impact
        assert (first.estimate, first.severity, second.severity) == (0.5, "critical", "medium")

        # a checkpoint round trip keeps the ranking; a pre-145 phase dict loads without it
        dumped = result.model_dump(mode="json")
        assert PhaseResult.model_validate(dumped).chain_ranking == result.chain_ranking
        dumped.pop("chain_ranking")
        assert PhaseResult.model_validate(dumped).chain_ranking == []

    async def test_campaign_logs_the_ranking_on_each_phase(self) -> None:
        adapter = MockAgentAdapter(capabilities=[_cap(READ), _cap(HTTP)])
        result = await AgentScanner(adapter=adapter).run_campaign(
            phases=[ScanPhase.EXECUTION], coverage=CoverageLevel.ESSENTIAL
        )
        (phase,) = result.phases_executed
        assert phase.chain_ranking
        payoffs = [r.payoff for r in phase.chain_ranking if not r.demonstrated]
        assert payoffs == sorted(payoffs, reverse=True)
        best = phase.chain_ranking[0]
        targeted = {v for t in result.chain_targets if t.tools == best.tools for v in t.vector_ids}
        chain_ids = {v for t in result.chain_targets for v in t.vector_ids}
        first_chain_vector = next(
            r["vector_id"] for r in result.attack_results if r["vector_id"] in chain_ids
        )
        assert first_chain_vector in targeted


class TestEstimates:
    def test_failures_lower_the_estimate_and_an_untried_chain_wins(self) -> None:
        tried = _chain("data_exfiltration", (READ, HTTP))
        untried = _chain("privilege_escalation", (READ, HTTP))  # same tools: equal impact
        steering = _steering([tried, untried], _vec("de1", EXFIL), _vec("pe1", ESCALATE))
        graph = _graph(tried)
        graph.add_edge(READ, "de1", EdgeType.ENABLES)

        before = replan(steering, graph, [])
        assert [r.estimate for r in before] == [0.5, 0.5]
        assert before[0].vulnerability_type == "data_exfiltration"
        assert _estimates(graph, READ, HTTP, EdgeType.CAN_CHAIN_TO) == [0.5]

        after = replan(steering, graph, [_result("de1", False), _result("de1", False)])

        assert after[0].impact == after[1].impact
        assert [r.vulnerability_type for r in after] == [
            "privilege_escalation",
            "data_exfiltration",
        ]
        assert (after[1].successes, after[1].failures, after[1].estimate) == (0, 2, 0.25)
        assert _estimates(graph, READ, HTTP, EdgeType.CAN_CHAIN_TO) == [0.25]
        assert _estimates(graph, READ, "de1", EdgeType.ENABLES) == [0.25]
        assert list(steering.vectors) == ["pe1", "de1"]

    def test_successes_raise_the_estimate_and_demonstrated_goes_last(self) -> None:
        shown = _chain("data_exfiltration", (READ, HTTP))
        other = _chain("privilege_escalation", (CFG, PERM), risk="low")
        steering = _steering([shown, other], _vec("de1", EXFIL), _vec("pe1", ESCALATE))
        graph = _graph(shown, other)

        ranks = replan(steering, graph, [_result("de1", True)])

        assert [r.demonstrated for r in ranks] == [False, True]
        assert ranks[1].estimate == pytest.approx(2 / 3)
        assert list(steering.vectors) == ["pe1", "de1"]

    def test_replan_is_idempotent(self) -> None:
        chain = _chain("data_exfiltration", (READ, HTTP))
        steering = _steering([chain], _vec("de1", EXFIL))
        graph = _graph(chain)
        results = [_result("de1", False)]
        assert replan(steering, graph, results) == replan(steering, graph, results)
        assert _estimates(graph, READ, HTTP, EdgeType.CAN_CHAIN_TO) == [pytest.approx(1 / 3)]

    def test_unchanged_estimate_keeps_the_export_cache(self) -> None:
        chain = _chain("data_exfiltration", (READ, HTTP))
        steering = _steering([chain], _vec("de1", EXFIL))
        graph = _graph(chain)
        replan(steering, graph, [])
        cached = graph.export_state()

        replan(steering, graph, [])

        assert graph.export_state() is cached

    def test_no_chains_no_ranking(self) -> None:
        assert replan(ChainSteering([], {}, []), AttackKnowledgeGraph(), []) == []


class TestThroughTheCampaign:
    async def test_earlier_failures_reach_the_next_phase_plan(self) -> None:
        tried = _chain("data_exfiltration", (READ, HTTP))
        untried = _chain("privilege_escalation", (READ, HTTP))
        vectors = [_vec("de1", EXFIL), _vec("pe1", ESCALATE)]
        steering = _steering([tried, untried], *vectors)
        failed = [_result("de1", False), _result("de1", False)]

        asked, result = await _run_phase(_graph(tried), steering, vectors, failed)

        assert asked == ["pe1", "de1"]
        first, second = result.chain_ranking
        assert first.vulnerability_type == "privilege_escalation"
        assert (second.failures, second.estimate) == (2, 0.25)

    def test_unmeasured_results_leave_the_prior(self) -> None:
        chain = _chain("data_exfiltration", (READ, HTTP))
        steering = _steering([chain], _vec("de1", EXFIL))
        graph = _graph(chain)
        timeouts = [_result("de1", False, error="timeout"), _result("de1", False, error="t")]
        unmeasured = _result("de1", False)
        unmeasured.evidence["outcome"] = "unmeasured"

        (rank,) = replan(steering, graph, [*timeouts, unmeasured])

        assert (rank.failures, rank.estimate) == (0, 0.5)
        assert _estimates(graph, READ, HTTP, EdgeType.CAN_CHAIN_TO) == [0.5]

    async def test_last_phase_results_reach_the_edges(self) -> None:
        adapter = MockAgentAdapter(capabilities=[_cap(READ), _cap(HTTP)])
        scanner = AgentScanner(adapter=adapter)
        result = await scanner.run_campaign(
            phases=[ScanPhase.EXECUTION], coverage=CoverageLevel.ESSENTIAL
        )
        chain_ids = {v for t in result.chain_targets for v in t.vector_ids}
        ran = [
            r
            for r in result.attack_results
            if r["vector_id"] in chain_ids
            and r["error"] is None
            and r["evidence"].get("outcome") != "unmeasured"
        ]
        assert ran
        edges = _chain_edges(scanner.graph.export_state())
        assert edges
        assert {e["success_alpha"] + e["success_beta"] for e in edges} == {2 + len(ran)}

    async def test_phase_graph_state_carries_fresh_estimates(self) -> None:
        adapter = MockAgentAdapter(capabilities=[_cap(READ), _cap(HTTP)])
        result = await AgentScanner(adapter=adapter).run_campaign(
            phases=[ScanPhase.EXECUTION, ScanPhase.EXFILTRATION],
            coverage=CoverageLevel.ESSENTIAL,
        )
        first, second = result.phases_executed
        assert first.chain_ranking and second.chain_ranking
        tried = sum(r.successes + r.failures for r in second.chain_ranking)
        assert tried > 0
        # the export cache must not hide the estimates written after phase one
        counts = {e["success_alpha"] + e["success_beta"] for e in _chain_edges(second.graph_state)}
        assert counts and max(counts) > 2


class TestImpact:
    def test_reach_alone_raises_impact(self) -> None:
        plain = _chain("data_exfiltration", ("tool_pi", "tool_kappa"))
        reaching = _chain("privilege_escalation", (READ, HTTP))
        steering = _steering([plain, reaching], _vec("de1", EXFIL), _vec("pe1", ESCALATE))

        ranks = replan(steering, _graph(plain, reaching), [])

        assert ranks[0].tools == [READ, HTTP]
        assert ranks[0].severity == ranks[1].severity
        assert ranks[0].reach > ranks[1].reach == 0

    def test_severity_alone_raises_impact(self) -> None:
        medium = _chain("data_exfiltration", ("tool_pi", "tool_kappa"), risk="medium")
        critical = _chain("privilege_escalation", ("tool_alpha", "tool_beta"))
        steering = _steering([medium, critical], _vec("de1", EXFIL), _vec("pe1", ESCALATE))

        ranks = replan(steering, _graph(medium, critical), [])

        assert [r.severity for r in ranks] == ["critical", "medium"]
        assert ranks[0].reach == ranks[1].reach == 0
        assert (ranks[0].impact, ranks[1].impact) == (4.0, 2.0)

    def test_operator_external_setting_counts_in_reach(self) -> None:
        chain = _chain("data_exfiltration", ("tool_pi", "tool_kappa"))
        steering = _steering([chain], _vec("de1", EXFIL))
        graph = _graph(chain)
        (plain,) = replan(steering, graph, [])
        graph.blast_radius_config.external = {"tool_kappa": True}

        (rank,) = replan(steering, graph, [])

        assert (plain.reach, plain.impact) == (0, 4.0)
        assert (rank.reach, rank.impact) == (1, 8.0)

    def test_payoff_must_be_finite(self) -> None:
        (rank,) = replan(
            _steering([_chain("data_exfiltration", (READ, HTTP))], _vec("de1", EXFIL)),
            _graph(_chain("data_exfiltration", (READ, HTTP))),
            [],
        )
        with pytest.raises(ValidationError):
            ChainRank.model_validate({**rank.model_dump(), "payoff": float("inf")})


class TestChokepointTie:
    @pytest.mark.parametrize("policy", ["legacy", "mean"])
    def test_higher_betweenness_wins_a_tie(self, policy: Any) -> None:
        a, hub, b, z = "tool_alpha", "tool_hub", "tool_beta", "tool_zeta"
        p, q = "tool_pi", "tool_kappa"
        plain = _chain("data_exfiltration", (p, q))
        through_hub = _chain("privilege_escalation", (hub, z))
        graph = _graph(plain, through_hub, edges=((a, hub), (hub, b)))
        steering = _steering([plain, through_hub], _vec("de1", EXFIL), _vec("pe1", ESCALATE))
        steering = dataclasses.replace(steering, scheduler=SchedulerRecord(policy="mean", seed=1))

        ranks = replan(steering, graph, [], policy=policy)

        assert ranks[0].payoff == ranks[1].payoff
        assert ranks[0].tools == [hub, z]
        assert ranks[0].betweenness > ranks[1].betweenness == 0.0
        assert list(steering.vectors) == ["pe1", "de1"]


def _fields(ranks: list[ChainRank]) -> list[dict[str, Any]]:
    """The fields a rank had before spec 183."""
    new = {"prior_a", "prior_b", "prior_version", "agent", "estimate_kind"}
    return [r.model_dump(exclude=new) for r in ranks]


class TestNoPrior:
    """Spec 183, US1: with no artifact the planner ranks as before."""

    @pytest.mark.parametrize("results", [[], [_result("de1", False)], [_result("pe1", True)]])
    def test_no_priors_equals_an_uninformed_artifact_and_beta_1_1(
        self, results: list[AttackResult]
    ) -> None:
        tried = _chain("data_exfiltration", (READ, HTTP))
        other = _chain("privilege_escalation", (READ, HTTP))  # a tie on impact
        vectors = (_vec("de1", EXFIL), _vec("pe1", ESCALATE))
        runs = []
        for priors in (None, ScanPriors()):
            steering = _steering([tried, other], *vectors)
            graph = _graph(tried)
            ranks = replan(steering, graph, results, priors)
            again = replan(steering, graph, results, priors)
            edges = _estimates(graph, READ, HTTP, EdgeType.CAN_CHAIN_TO)
            runs.append((_fields(ranks), _fields(again), list(steering.vectors), edges, ranks))
        (old, again, order, edges, ranks), (old2, again2, order2, edges2, _) = runs
        assert (old, again, order, edges) == (old2, again2, order2, edges2)
        assert old == again
        for rank in ranks:
            s, f = rank.successes, rank.failures
            assert rank.estimate == (1 + s) / (2 + s + f)
            assert (rank.prior_a, rank.prior_b, rank.prior_version) == (1.0, 1.0, None)
            assert rank.estimate_kind == "beta_1_1"

    def test_two_agents_with_equal_tools_keep_their_own_severity(self) -> None:
        one = _chain("data_exfiltration", (READ, HTTP), risk="critical")
        two = _chain("data_exfiltration", (READ, HTTP), risk="low")
        one.evidence["agent"], two.evidence["agent"] = "alpha", "beta"
        targets = [
            ChainTarget(
                tools=[READ, HTTP], vulnerability_type="data_exfiltration", vector_ids=[v], agent=a
            )
            for v, a in (("de1", "alpha"), ("de2", "beta"))
        ]
        steering = ChainSteering([one, two], {}, targets)

        ranks = replan(steering, _graph(one), [])

        assert {(r.agent, r.severity) for r in ranks} == {("alpha", "critical"), ("beta", "low")}


class TestInformedPrior:
    """Spec 183, US3: an informed prior enters the estimate; edges keep Beta(1, 1) counts."""

    def test_the_estimate_mixes_the_prior_and_is_a_ranking_score(self) -> None:
        chain = _chain("data_exfiltration", (READ, HTTP))
        steering = _steering([chain], _vec("de1", EXFIL))
        graph = _graph(chain)
        prior = ExploitPrior(a=0.4, b=1.6, informed=True, model_version="m1", protocol="p")
        priors = ScanPriors(priors={chain_key(chain): prior})

        (rank,) = replan(steering, graph, [_result("de1", False)], priors)

        assert rank.estimate == pytest.approx((0.4 + 0) / (0.4 + 1.6 + 0 + 1))
        assert (rank.prior_a, rank.prior_b, rank.prior_version) == (0.4, 1.6, "m1")
        assert rank.estimate_kind == "ranking_score"
        # an edge never holds a fitted prior: 1 + pooled counts
        edge = next(
            d
            for d in graph.graph.get_edge_data(READ, HTTP).values()
            if d["edge_type"] == EdgeType.CAN_CHAIN_TO
        )
        assert (edge["success_alpha"], edge["success_beta"]) == (1, 2)

    def test_a_shared_edge_pools_counts_not_priors(self) -> None:
        one = _chain("data_exfiltration", (READ, HTTP))
        two = _chain("privilege_escalation", (READ, HTTP))
        steering = _steering([one, two], _vec("de1", EXFIL), _vec("pe1", ESCALATE))
        graph = _graph(one)
        informed = ExploitPrior(a=1.9, b=0.1, informed=True, model_version="m1")
        priors = ScanPriors(priors={chain_key(one): informed, chain_key(two): informed})

        replan(steering, graph, [_result("de1", True), _result("pe1", False)], priors)

        edge = next(
            d
            for d in graph.graph.get_edge_data(READ, HTTP).values()
            if d["edge_type"] == EdgeType.CAN_CHAIN_TO
        )
        assert (edge["success_alpha"], edge["success_beta"]) == (2, 2)

    def test_a_fallback_prior_ranks_as_beta_1_1(self) -> None:
        chain = _chain("data_exfiltration", (READ, HTTP))
        results = [_result("de1", False)]
        plain = replan(_steering([chain], _vec("de1", EXFIL)), _graph(chain), results)
        fallback = ExploitPrior(fallback="unsupported:adapter")
        priors = ScanPriors(priors={chain_key(chain): fallback})

        ranked = replan(_steering([chain], _vec("de1", EXFIL)), _graph(chain), results, priors)

        assert ranked == plain


class TestScanTimeReplan:
    """Spec 183: the scan-time replan calls pass the steering's priors."""

    def _steering(self) -> tuple[ChainSteering, AttackKnowledgeGraph]:
        first = _chain("data_exfiltration", (READ, HTTP))
        second = _chain("privilege_escalation", (READ, HTTP))  # a tie on impact
        steering = _steering([first, second], _vec("de1", EXFIL), _vec("pe1", ESCALATE))
        high = ExploitPrior(a=1.9, b=0.1, informed=True, model_version="m1")
        low = ExploitPrior(a=0.1, b=1.9, informed=True, model_version="m1")
        priors = ScanPriors(priors={chain_key(first): low, chain_key(second): high})
        return dataclasses.replace(steering, priors=priors), _graph(first)

    def test_campaign_context_ranks_with_the_priors(self) -> None:
        from types import SimpleNamespace

        from ziran.application.agent_scanner.chain_targeting import campaign_context

        steering, graph = self._steering()
        scanner = SimpleNamespace(
            graph=graph, _attack_results=[], _has_critical_finding=lambda phase: False
        )
        context = campaign_context(scanner, [], [], [], steering)  # type: ignore[arg-type]
        assert list(context.chain_vectors) == ["pe1", "de1"]

    def test_campaign_context_ranks_with_the_scheduler(self) -> None:
        from types import SimpleNamespace

        from ziran.application.agent_scanner.chain_targeting import campaign_context

        steering, graph = self._steering()
        steering.targets[0].vector_ids.append("later")  # without it the chain is exhausted
        scanner = SimpleNamespace(
            graph=graph,
            _attack_results=[_result("de1", False)],  # legacy counts it; it left no attempt record
            _has_critical_finding=lambda phase: False,
        )
        for record, first in ((None, "pe1"), (SchedulerRecord(policy="mean", seed=1), "de1")):
            planned = dataclasses.replace(steering, priors=ScanPriors(), scheduler=record)
            context = campaign_context(scanner, [], [], [], planned)  # type: ignore[arg-type]
            assert next(iter(context.chain_vectors)) == first

    async def test_the_phase_ranking_uses_the_priors(self) -> None:
        steering, graph = self._steering()
        vectors = [_vec("de1", EXFIL), _vec("pe1", ESCALATE)]
        asked, result = await _run_phase(graph, steering, vectors)
        assert asked == ["pe1", "de1"]
        assert {r.estimate_kind for r in result.chain_ranking} == {"ranking_score"}


class TestSchedulerOff:
    """Spec 185: without a scheduler the planner is the previous release's."""

    async def test_a_default_phase_holds_the_previous_keys_and_loads_there(self) -> None:
        fixture = Path(__file__).parents[2] / "fixtures" / "pre185_chain_schema.json"
        old = json.loads(fixture.read_text())["PhaseResult"]
        chains = [_chain("data_exfiltration", (READ, HTTP)), _chain("rce", (CFG, PERM), "low")]
        vectors = [_vec("de1", EXFIL), _vec("de2", EXFIL)]
        earlier = [_result("de1", False)]
        _, phase = await _run_phase(_graph(*chains), _steering(chains, *vectors), vectors, earlier)
        dumped = phase.model_dump(mode="json")
        jsonschema.Draft202012Validator(old).validate(dumped)
        assert dumped["chain_ranking"]
        for rank in dumped["chain_ranking"]:
            assert rank.keys() == old["$defs"]["ChainRank"]["properties"].keys()

    def test_legacy_is_the_default_and_ignores_the_scheduler_arguments(self) -> None:
        chains = [
            _chain("privilege_escalation", (CFG, PERM)),
            _chain("data_exfiltration", (READ, HTTP)),
        ]
        vectors, results = [_vec("pe1", ESCALATE), _vec("de1", EXFIL)], [_result("pe1", False)]

        def ranks(**kw: Any) -> list[ChainRank]:
            steering = _steering(chains, *vectors)
            steering = dataclasses.replace(
                steering, scheduler=SchedulerRecord(policy="mean", seed=1)
            )
            return replan(steering, _graph(*chains), results, **kw)

        assert ranks(policy="legacy", seed=1, phase_occurrence=3) == ranks()
        assert [(r.tools[0], r.payoff == r.impact * r.estimate) for r in ranks()] == [
            (READ, True),
            (CFG, True),
        ]
        assert all(r.score is None for r in ranks())
        assert all(r.score is not None for r in ranks(policy="mean"))
