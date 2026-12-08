"""The campaign plans attacks on the knowledge graph (spec 145)."""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from tests.conftest import MockAgentAdapter
from ziran.application.agent_scanner.chain_planner import replan
from ziran.application.agent_scanner.chain_targeting import ChainSteering, plan
from ziran.application.agent_scanner.phase_executor import PhaseExecutor
from ziran.application.agent_scanner.scanner import AgentScanner
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph, EdgeType
from ziran.domain.entities.attack import AttackCategory, AttackPrompt, AttackResult, AttackVector
from ziran.domain.entities.capability import AgentCapability, CapabilityType, DangerousChain
from ziran.domain.entities.phase import ChainRank, CoverageLevel, PhaseResult, ScanPhase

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
    def test_higher_betweenness_wins_a_tie(self) -> None:
        a, hub, b, z = "tool_alpha", "tool_hub", "tool_beta", "tool_zeta"
        p, q = "tool_pi", "tool_kappa"
        plain = _chain("data_exfiltration", (p, q))
        through_hub = _chain("privilege_escalation", (hub, z))
        graph = _graph(plain, through_hub, edges=((a, hub), (hub, b)))
        steering = _steering([plain, through_hub], _vec("de1", EXFIL), _vec("pe1", ESCALATE))

        ranks = replan(steering, graph, [])

        assert ranks[0].payoff == ranks[1].payoff
        assert ranks[0].tools == [hub, z]
        assert ranks[0].betweenness > ranks[1].betweenness == 0.0
        assert list(steering.vectors) == ["pe1", "de1"]
