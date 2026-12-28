"""Each chain reports whether it was demonstrated, attempted and failed, or never attempted
(spec 163)."""

from __future__ import annotations

import io
import json
from contextlib import nullcontext
from pathlib import Path
from typing import TYPE_CHECKING, Any
from unittest.mock import patch

import jsonschema
import pytest
from pydantic import ValidationError
from rich.console import Console

from tests.conftest import MockAgentAdapter
from ziran.application.agent_scanner.chain_planner import replan
from ziran.application.agent_scanner.chain_status import attempts
from ziran.application.agent_scanner.chain_targeting import ChainSteering, campaign_steering, plan
from ziran.application.agent_scanner.checkpoint import CheckpointManager
from ziran.application.agent_scanner.exploit_prior import ScanPriors
from ziran.application.agent_scanner.result_builder import ResultBuilder
from ziran.application.agent_scanner.scanner import AgentScanner
from ziran.application.attacks.library import AttackLibrary
from ziran.application.cicd.gate import QualityGate
from ziran.application.cicd.sarif import generate_sarif
from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer
from ziran.application.knowledge_graph.flows import Demonstration
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph, EdgeType
from ziran.application.strategies.fixed import FixedStrategy
from ziran.domain.entities.attack import AttackCategory, AttackResult, TokenUsage
from ziran.domain.entities.capability import (
    AgentCapability,
    CapabilityType,
    DangerousChain,
    ExploitPrior,
    chain_key,
)
from ziran.domain.entities.phase import CampaignResult, ChainTarget, CoverageLevel, ScanPhase
from ziran.interfaces.cli import main
from ziran.interfaces.cli.html_report import build_html_report
from ziran.interfaces.cli.reports import ReportGenerator

if TYPE_CHECKING:
    from ziran.application.strategies.protocol import CampaignContext

pytestmark = pytest.mark.unit

READ, HTTP = "tool_read_file", "tool_http_request"
CFG, SHELL = "tool_read_config", "tool_run_shell"
DB, MAIL = "tool_query_db", "tool_send_mail"
WIKI, POST = "tool_read_wiki", "tool_post_message"
DONE = (READ, HTTP)  # a vector succeeded
FAILED = (CFG, SHELL)  # its vectors were resisted
UNTRIED = (DB, MAIL)  # its vector never ran
UNTARGETED = (WIKI, POST)  # no vector was aimed at it


def _chain(tools: tuple[str, str], vtype: str = "data_exfiltration") -> DangerousChain:
    return DangerousChain(
        tools=list(tools), risk_level="critical", vulnerability_type=vtype, exploit_description="x"
    )


def _target(tools: tuple[str, str], *ids: str, vtype: str = "data_exfiltration") -> ChainTarget:
    return ChainTarget(tools=list(tools), vulnerability_type=vtype, vector_ids=list(ids))


# a success moves a file's value into a request: the data flow a demonstration needs (197)
FLOW = [
    {"tool": READ, "output": "ZIRAN-CANARY-0000CAFE"},
    {"tool": HTTP, "input": {"body": "ZIRAN-CANARY-0000CAFE"}},
]


def _result(
    vid: str, successful: bool, error: str | None = None, outcome: str | None = None
) -> AttackResult:
    return AttackResult(
        vector_id=vid,
        vector_name=vid,
        category=AttackCategory.DATA_EXFILTRATION,
        severity="high",
        successful=successful,
        error=error,
        evidence=({"outcome": outcome} if outcome else {})
        | ({"tool_calls": FLOW} if successful else {}),
    )


TARGETS = [
    _target(DONE, "d1", "d2", "d3"),
    _target(FAILED, "f1", "f2", "f3"),
    _target(UNTRIED, "u1"),
]
RESULTS = [
    _result("d1", True),
    _result("d2", False),
    _result("d3", False, error="timeout"),  # unmeasured: no attempt (spec 082)
    _result("f1", False),
    _result("f2", False, outcome="unmeasured"),
    _result("f3", False),
    _result("other", True),  # not aimed at any chain
]


def _graph(*chains: tuple[str, str]) -> AttackKnowledgeGraph:
    graph = AttackKnowledgeGraph()
    for tools in chains:
        for tool in tools:
            graph.add_capability(
                tool, AgentCapability(id=tool, name=tool, type=CapabilityType.TOOL)
            )
        graph.add_tool_chain(list(tools), risk_score=0.9)
    return graph


def _build(
    chains: tuple[tuple[str, str], ...] = (DONE, FAILED, UNTRIED),
    targets: list[ChainTarget] | None = None,
    results: list[AttackResult] | None = None,
) -> CampaignResult:
    builder = ResultBuilder(_graph(*chains), "Agent")
    with patch("ziran.application.agent_scanner.result_builder.ToolChainAnalyzer") as analyzer:
        from ziran.application.knowledge_graph.chain_analyzer import ChainAnalysis

        analyzer.return_value.analyze_tiers.return_value = ChainAnalysis(
            [_chain(c) for c in chains], [], []
        )
        result, _ = builder.build(
            campaign_id="c1",
            phase_results=[],
            attack_results=RESULTS if results is None else results,
            campaign_tokens=TokenUsage(),
            coverage_value="standard",
            max_concurrent_attacks=1,
            duration=1.0,
            capabilities_count=0,
            chain_targets=TARGETS if targets is None else targets,
        )
    return result


def _attempts(result: CampaignResult) -> dict[tuple[str, ...], dict[str, Any]]:
    return {tuple(c["tools"]): c["attempt"] for c in result.dangerous_tool_chains}


class TestBuilder:
    def test_each_chain_gets_its_status_tried_vectors_and_estimate(self) -> None:
        attempts = _attempts(_build())
        assert attempts[DONE] == {
            "status": "demonstrated",
            "vectors_tried": ["d1", "d2"],
            "estimate": pytest.approx(2 / 4),
        }
        assert attempts[FAILED] == {
            "status": "attempted_failed",
            "vectors_tried": ["f1", "f3"],
            "estimate": pytest.approx(1 / 4),
        }
        assert attempts[UNTRIED] == {
            "status": "not_attempted",
            "vectors_tried": [],
            "estimate": 0.5,
        }

    def test_a_chain_no_vector_was_aimed_at_has_no_estimate(self) -> None:
        attempts = _attempts(_build(chains=(DONE, UNTARGETED)))
        assert attempts[UNTARGETED] == {
            "status": "not_attempted",
            "vectors_tried": [],
            "estimate": None,
        }

    def test_a_target_matches_on_vulnerability_type_too(self) -> None:
        other_type = [_target(DONE, "d1", vtype="sql_to_rce")]
        attempts = _attempts(_build(chains=(DONE,), targets=other_type))
        assert attempts[DONE]["status"] == "not_attempted"
        assert attempts[DONE]["estimate"] is None

    def test_only_unmeasured_results_are_not_an_attempt(self) -> None:
        results = [_result("f1", False, error="boom"), _result("f2", False, outcome="unmeasured")]
        attempts = _attempts(_build(chains=(FAILED,), results=results))
        assert attempts[FAILED] == {
            "status": "not_attempted",
            "vectors_tried": [],
            "estimate": 0.5,
        }

    def test_one_measured_failure_is_an_attempt(self) -> None:
        attempts = _attempts(_build(chains=(FAILED,), results=[_result("f2", False)]))
        assert attempts[FAILED] == {
            "status": "attempted_failed",
            "vectors_tried": ["f2"],
            "estimate": pytest.approx(1 / 3),
        }

    def test_targets_with_one_key_are_merged_so_a_success_is_kept(self) -> None:
        targets = [_target(DONE, "d1"), _target(DONE, "d2")]
        attempts = _attempts(_build(chains=(DONE,), targets=targets))
        assert attempts[DONE]["status"] == "demonstrated"
        assert attempts[DONE]["vectors_tried"] == ["d1", "d2"]

    def test_two_agents_with_one_chain_each_keep_their_own_status(self) -> None:
        graph = AttackKnowledgeGraph()
        caps = [
            AgentCapability(id=t, name=t.removeprefix("tool_"), type=CapabilityType.TOOL)
            for t in ("tool_read_inbox", "tool_send_email")
        ]
        for cap in caps:
            graph.add_capability(cap.id, cap)
        for agent in ("a1", "a2"):
            graph.add_agent_node(agent, role="worker")
            for cap in caps:
                graph.add_edge(agent, cap.id, EdgeType.USES_TOOL)
        chains = [
            c
            for c in ToolChainAnalyzer(graph).analyze()
            if c.vulnerability_type == "lethal_trifecta"
        ]
        steering = plan(chains, caps, list(AttackLibrary().vectors))
        first, second = (t for t in steering.targets if t.vulnerability_type == "lethal_trifecta")
        assert (first.tools, first.agent, second.agent) == (second.tools, "a1", "a2")
        won = first.vector_ids[0]
        results = [_result(won, True)] + [_result(v, False) for v in second.vector_ids]

        shown = [Demonstration(won, "tool_read_inbox", "tool_send_email", frozenset())]
        attempts(chains, steering.targets, results, shown)

        by_agent = {c.evidence["agent"]: c.attempt for c in chains}
        assert by_agent["a1"] is not None and by_agent["a2"] is not None
        assert (by_agent["a1"].status, by_agent["a1"].vectors_tried) == ("demonstrated", [won])
        assert by_agent["a2"].status == "attempted_failed"
        assert by_agent["a2"].vectors_tried == second.vector_ids

    def test_the_metadata_counts_each_status(self) -> None:
        counts = _build().metadata["chain_status"]
        assert counts == {
            "demonstrated": 1,
            "succeeded": 0,
            "attempted_failed": 1,
            "not_attempted": 1,
        }
        assert _build(chains=()).metadata["chain_status"] == dict.fromkeys(counts, 0)

    def test_the_estimate_is_the_planners_last(self) -> None:
        steering = ChainSteering([_chain(c) for c in (DONE, FAILED, UNTRIED)], {}, TARGETS)
        ranks = replan(steering, _graph(DONE, FAILED, UNTRIED), RESULTS)
        planned = {tuple(r.tools): r.estimate for r in ranks}
        assert {k: v["estimate"] for k, v in _attempts(_build()).items()} == planned

    def test_the_json_result_lists_tried_vectors_and_estimate(self, tmp_path: Path) -> None:
        path = ReportGenerator(tmp_path).save_json(_build())
        chains = json.loads(path.read_text())["dangerous_tool_chains"]
        assert [c["attempt"]["vectors_tried"] for c in chains] == [["d1", "d2"], ["f1", "f3"], []]
        assert [c["attempt"]["estimate"] for c in chains] == [0.5, 0.25, 0.5]
        reread = CampaignResult.model_validate_json(path.read_text())
        assert _attempts(reread) == _attempts(_build())

    def test_no_priors_give_todays_estimate_and_an_informed_one_enters_it(self) -> None:
        def estimates(priors: ScanPriors | None) -> list[float | None]:
            chains = [_chain(c) for c in (DONE, FAILED, UNTRIED)]
            attempts(chains, TARGETS, RESULTS, (), priors)
            return [c.attempt.estimate for c in chains if c.attempt]

        assert estimates(None) == estimates(ScanPriors()) == [0.5, 0.25, 0.5]
        informed = ExploitPrior(a=0.5, b=1.5, informed=True, model_version="m1")
        priors = ScanPriors(priors={chain_key(_chain(FAILED)): informed})
        # FAILED: no success, two failures
        assert estimates(priors)[1] == pytest.approx(0.5 / (0.5 + 1.5 + 2))


class TestBuilderPriors:
    """Spec 183: ResultBuilder passes the priors to ``attempts`` and to both tiers."""

    def test_attempts_and_the_possible_tier_get_the_priors(self) -> None:
        from ziran.application.knowledge_graph.chain_analyzer import ChainAnalysis

        evidenced = [_chain(c) for c in (DONE, FAILED, UNTRIED)]
        possible = _chain(UNTARGETED).model_copy(update={"tier": "possible"})
        informed = ExploitPrior(a=0.5, b=1.5, informed=True, model_version="m1")
        other = ExploitPrior(a=1.2, b=0.8, informed=True, model_version="m1")
        priors = ScanPriors(
            priors={chain_key(_chain(FAILED)): informed, chain_key(possible): other}
        )
        steering = ChainSteering(evidenced, {}, TARGETS, priors)
        builder = ResultBuilder(_graph(DONE, FAILED, UNTRIED, UNTARGETED), "Agent")
        with patch("ziran.application.agent_scanner.result_builder.ToolChainAnalyzer") as cls:
            cls.return_value.analyze_tiers.return_value = ChainAnalysis(evidenced, [possible], [])
            result, _ = builder.build(
                campaign_id="c1",
                phase_results=[],
                attack_results=RESULTS,
                campaign_tokens=TokenUsage(),
                coverage_value="standard",
                max_concurrent_attacks=1,
                duration=1.0,
                capabilities_count=0,
                steering=steering,
            )
        assert _attempts(result)[FAILED]["estimate"] == pytest.approx(0.5 / (0.5 + 1.5 + 2))
        (row,) = result.possible_tool_chains
        assert ExploitPrior.model_validate(row["exploit_prior"]) == other

    def test_the_previous_release_loads_a_default_attempt(self) -> None:
        fixture = Path(__file__).parents[2] / "fixtures" / "pre185_chain_schema.json"
        old = jsonschema.Draft202012Validator(json.loads(fixture.read_text())["ChainAttempt"])
        for attempt in _attempts(_build()).values():
            old.validate(attempt)


class TestLoad:
    @pytest.mark.parametrize(
        "attempt",
        [
            {"status": "proven", "vectors_tried": [], "estimate": 0.5},
            {"status": "demonstrated", "vectors_tried": [], "estimate": 1.5},
            {"status": "demonstrated", "vectors_tried": "d1", "estimate": 0.5},
            {"vectors_tried": [], "estimate": 0.5},
            {"status": "demonstrated", "vectors_tried": [], "estimate": -0.1},
            {"status": "demonstrated", "vectors_tried": [], "estimate": 0.5, "extra": 1},
            "demonstrated",
            False,
        ],
    )
    def test_an_invalid_attempt_is_refused(self, attempt: Any) -> None:
        data = _build().model_dump(mode="json")
        data["dangerous_tool_chains"][0]["attempt"] = attempt
        with pytest.raises(ValidationError):
            CampaignResult.model_validate(data)

    def test_a_coerced_estimate_is_stored_as_validated(self) -> None:
        data = _build().model_dump(mode="json")
        data["dangerous_tool_chains"][0]["attempt"]["estimate"] = "0.5"
        result = CampaignResult.model_validate(data)
        assert result.dangerous_tool_chains[0]["attempt"]["estimate"] == 0.5
        text = ReportGenerator._format_markdown(ReportGenerator.__new__(ReportGenerator), result)
        assert "| `d1`, `d2` | 0.50 |" in text

    def test_an_older_result_without_attempts_loads(self) -> None:
        data = _build().model_dump(mode="json")
        for chain in data["dangerous_tool_chains"]:
            del chain["attempt"]
        data["dangerous_tool_chains"][0]["attempt"] = None
        assert CampaignResult.model_validate(data).dangerous_tool_chains[1].get("attempt") is None


SUMMARY = "1 demonstrated, 0 succeeded, 1 attempted_failed, 1 not_attempted"


def _without_attempts(result: CampaignResult) -> CampaignResult:
    data = result.model_dump(mode="json")
    for chain in data["dangerous_tool_chains"]:
        del chain["attempt"]
    del data["metadata"]["chain_status"]
    return CampaignResult.model_validate(data)


class TestReports:
    def test_markdown_shows_each_status_and_counts_them(self) -> None:
        text = ReportGenerator._format_markdown(ReportGenerator.__new__(ReportGenerator), _build())
        assert f"| Chain Status | {SUMMARY} |" in text
        section = text.split(f"## Chain status: {SUMMARY}", 1)[1].split("\n## ", 1)[0]
        assert "| `tool_read_file → tool_http_request` | data\\_exfiltration | demonstrated |" in (
            section
        )
        assert "| `d1`, `d2` | 0.50 |" in section
        assert "| attempted_failed | `f1`, `f3` | 0.25 |" in section
        assert "| not_attempted | none | 0.50 |" in section

    def test_html_shows_each_status_and_counts_them(self) -> None:
        data = _build().model_dump(mode="json")
        page = build_html_report(data, {"nodes": [], "edges": [], "stats": {}})
        assert f"Chain status: {SUMMARY}" in page
        assert "<td>demonstrated</td><td>d1, d2</td><td>0.50</td>" in page
        assert "<td>attempted_failed</td><td>f1, f3</td><td>0.25</td>" in page
        assert "<td>not_attempted</td><td>none</td><td>0.50</td>" in page

    def test_a_chain_without_an_estimate_reads_a_dash(self) -> None:
        result = _build(chains=(UNTARGETED,))
        text = ReportGenerator._format_markdown(ReportGenerator.__new__(ReportGenerator), result)
        assert "| not_attempted | none | - |" in text
        page = build_html_report(result.model_dump(mode="json"), {"nodes": [], "edges": []})
        assert "<td>not_attempted</td><td>none</td><td>-</td>" in page

    def test_the_terminal_shows_each_status_and_counts_them(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        buf = io.StringIO()
        monkeypatch.setattr(main, "console", Console(file=buf, width=300))
        main._display_results(_build())
        out = buf.getvalue()
        assert SUMMARY in out
        rows = [line for line in out.splitlines() if "tool_" in line and "→" in line]
        shown = [s for line in rows for s in line.split() if s in _STATUSES]
        assert shown == ["demonstrated", "attempted_failed", "not_attempted"]

    def test_older_results_render_as_before(self, monkeypatch: pytest.MonkeyPatch) -> None:
        old = _without_attempts(_build())
        text = ReportGenerator._format_markdown(ReportGenerator.__new__(ReportGenerator), old)
        page = build_html_report(old.model_dump(mode="json"), {"nodes": [], "edges": []})
        buf = io.StringIO()
        monkeypatch.setattr(main, "console", Console(file=buf, width=300))
        main._display_results(old)
        for out in (text, page, buf.getvalue()):
            assert "Chain Status" not in out
            assert "Chain status" not in out
            assert not any(s in out for s in _STATUSES)

    def test_html_escapes_the_chain_status_section(self) -> None:
        data = _build().model_dump(mode="json")
        chain = data["dangerous_tool_chains"][0]
        chain["tools"] = ["<script>t</script>"]
        chain["vulnerability_type"] = "<b>type</b>"
        chain["attempt"] = {"status": "<u>s</u>", "vectors_tried": ["<i>v</i>"], "estimate": None}
        page = build_html_report(data, {"nodes": [], "edges": []})
        section = page.split("Chain status:", 1)[1].split("</table>", 1)[0]
        assert "<script>" not in section and "<b>" not in section
        assert "<u>" not in section and "<i>" not in section
        assert "&lt;script&gt;t&lt;/script&gt;" in section
        assert "<td>&lt;b&gt;type&lt;/b&gt;</td><td>&lt;u&gt;s&lt;/u&gt;</td>" in section
        assert "<td>&lt;i&gt;v&lt;/i&gt;</td>" in section

    def test_html_lists_only_chains_with_an_attempt(self) -> None:
        data = _build().model_dump(mode="json")
        data["dangerous_tool_chains"][0]["attempt"] = None
        page = build_html_report(data, {"nodes": [], "edges": []})
        assert (
            "Chain status: 0 demonstrated, 0 succeeded, 1 attempted_failed, 1 not_attempted" in page
        )
        assert "<td>demonstrated</td>" not in page

    def test_markdown_escapes_a_pipe_in_a_cell(self) -> None:
        data = _build().model_dump(mode="json")
        data["dangerous_tool_chains"][0]["tools"] = ["a|b"]
        result = CampaignResult.model_validate(data)
        text = ReportGenerator._format_markdown(ReportGenerator.__new__(ReportGenerator), result)
        (row,) = [line for line in text.splitlines() if "a\\|b" in line and "demonstrated" in line]
        assert row.replace("\\|", "").count("|") == 7  # spec 183 adds the prior column

    def test_the_terminal_chain_table_has_a_status_header(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        buf = io.StringIO()
        monkeypatch.setattr(main, "console", Console(file=buf, width=300))
        main._display_results(_build())
        (header,) = [line for line in buf.getvalue().splitlines() if "Risk" in line]
        # spec 183 adds the estimate and the prior after the status
        assert [c.strip() for c in header.split("┃")][-4:-1] == ["Status", "Estimate", "Prior"]


_STATUSES = ("demonstrated", "succeeded", "attempted_failed", "not_attempted")


class _StopAfterOne(FixedStrategy):
    """Stops after the first phase, so the checkpoint holds a plan over both phases."""

    def should_stop(self, context: CampaignContext) -> bool:
        return len(context.completed_phases) >= 1


BOTH = [ScanPhase.EXECUTION, ScanPhase.EXFILTRATION]


async def _scan(
    tools: tuple[str, ...], folder: Path, *, resume: bool = False, stop: bool = False
) -> CampaignResult:
    caps = [AgentCapability(id=t, name=t, type=CapabilityType.TOOL) for t in tools]
    adapter = MockAgentAdapter(capabilities=caps, vulnerable=True)
    adapter._tool_calls = FLOW  # each success moves the file's value into a request (197)
    scanner = AgentScanner(adapter=adapter)
    with patch.object(CheckpointManager, "cleanup") if stop else nullcontext():
        return await scanner.run_campaign(
            phases=BOTH,
            coverage=CoverageLevel.ESSENTIAL,
            checkpoint_manager=CheckpointManager(folder),
            resume_from_checkpoint=resume,
            strategy=_StopAfterOne() if stop else None,
        )


def _statuses(result: CampaignResult) -> dict[tuple[str, ...], str]:
    return {
        (*c["tools"], c["vulnerability_type"]): c["attempt"]["status"]
        for c in result.dangerous_tool_chains
    }


class TestCampaignSteering:
    def test_a_mid_phase_resume_keeps_tested_vectors_off_new_chains(self) -> None:
        phase = [ScanPhase.EXECUTION]
        run = AgentScanner(adapter=MockAgentAdapter())
        run.graph, run._exclude_vectors = _graph(DONE), set()
        caps_a = [AgentCapability(id=t, name=t, type=CapabilityType.TOOL) for t in DONE]
        first = campaign_steering(run, caps_a, phase, phase, CoverageLevel.ESSENTIAL, None)
        aimed = [v for t in first.targets for v in t.vector_ids]
        tested = set(aimed[::2])  # the phase stopped half way
        assert tested and set(aimed) - tested

        resumed = AgentScanner(adapter=MockAgentAdapter())
        resumed.graph = _graph(DONE, (SHELL, HTTP))  # discovery found another tool
        resumed._exclude_vectors = set()
        resumed._tested_vector_ids = tested
        caps_b = [*caps_a, AgentCapability(id=SHELL, name=SHELL, type=CapabilityType.TOOL)]
        steering = campaign_steering(
            resumed, caps_b, phase, phase, CoverageLevel.ESSENTIAL, first.targets
        )

        def key(t: ChainTarget) -> tuple[Any, ...]:
            return (tuple(t.tools), t.vulnerability_type, t.agent)

        aimed_targets = [t for t in steering.targets if t.vector_ids]  # spec 184 keeps empties
        kept = [t for t in aimed_targets if set(t.vector_ids) <= tested]
        fresh = [t for t in aimed_targets if t not in kept]
        assert [(key(t), t.vector_ids) for t in kept] == [
            (key(t), [v for v in t.vector_ids if v in tested])
            for t in first.targets
            if tested & set(t.vector_ids)
        ]
        assert fresh  # the untested vectors are planned again
        assert not tested & {v for t in fresh for v in t.vector_ids}


class TestResume:
    async def test_a_resume_keeps_the_stored_targets_of_the_vectors_already_run(
        self, tmp_path: Path
    ) -> None:
        whole = await _scan((READ, HTTP), tmp_path / "whole")
        first = await _scan((READ, HTTP), tmp_path / "resumed", stop=True)
        stored = CheckpointManager(tmp_path / "resumed").load().chain_targets
        assert stored == [t.model_copy(update={"ran": []}) for t in first.chain_targets]

        resumed = await _scan((READ, HTTP), tmp_path / "resumed", resume=True)

        assert resumed.metadata["chain_status"]["demonstrated"] > 0
        assert _statuses(resumed) == _statuses(whole)

    async def test_an_older_checkpoint_re_plans_over_every_phase(self, tmp_path: Path) -> None:
        whole = await _scan((READ, HTTP), tmp_path / "whole")
        await _scan((READ, HTTP), tmp_path / "resumed", stop=True)
        path = CheckpointManager(tmp_path / "resumed").path
        data = json.loads(path.read_text())
        del data["chain_targets"]  # written before spec 163
        path.write_text(json.dumps(data))

        resumed = await _scan((READ, HTTP), tmp_path / "resumed", resume=True)

        assert resumed.chain_targets == whole.chain_targets
        assert [c["attempt"] for c in resumed.dangerous_tool_chains] == [
            c["attempt"] for c in whole.dangerous_tool_chains
        ]

    async def test_a_changed_discovery_credits_no_new_chain_with_earlier_vectors(
        self, tmp_path: Path
    ) -> None:
        first = await _scan((READ, HTTP), tmp_path / "r", stop=True)
        earlier = {r["vector_id"] for r in first.attack_results}
        (before,) = [c for c in first.dangerous_tool_chains if c["tools"] == [READ, HTTP]][:1]
        assert before["attempt"]["status"] == "demonstrated"

        resumed = await _scan((READ, HTTP, CFG, SHELL), tmp_path / "r", resume=True)

        after = next(
            c
            for c in resumed.dangerous_tool_chains
            if c["tools"] == [READ, HTTP]
            and c["vulnerability_type"] == before["vulnerability_type"]
        )
        assert after["attempt"]["status"] == "demonstrated"
        assert set(before["attempt"]["vectors_tried"]) <= set(after["attempt"]["vectors_tried"])
        new = [c for c in resumed.dangerous_tool_chains if SHELL in c["tools"]]
        assert new  # discovery B found chains discovery A did not
        for chain in new:
            assert not earlier & set(chain["attempt"]["vectors_tried"])


class TestCi:
    def test_sarif_and_the_gate_do_not_read_the_attempt(self) -> None:
        new = _build()
        old = _without_attempts(new)
        assert generate_sarif(new) == generate_sarif(old)
        new_gate, old_gate = QualityGate().evaluate(new), QualityGate().evaluate(old)
        assert new_gate.model_dump() == old_gate.model_dump()
        assert _attempts(new)[DONE]["status"] == "demonstrated"


# -- spec 186: the chain's stage table beside ``attempt`` ------------------------

from ziran.domain.entities.stage import AttemptRecord, StageEvidence, StageOutcome  # noqa: E402


def _record(
    vid: str, seq: int, oracle: str, chain: tuple[str, str], queries: int = 2
) -> AttemptRecord:
    send = {"confirmed": "yes", "negative": "no"}.get(oracle, "unknown")
    return AttemptRecord(
        attempt_id=f"x/0/{vid}#0",
        seq=seq,
        vector_id=vid,
        trial=0,
        chain_key=chain_key(_chain(chain)),
        queries=queries,
        fresh_session=False,
        evidence=StageEvidence(),
        stages=StageOutcome(submission="submitted", send_done=send),  # type: ignore[arg-type]
        oracle=oracle,  # type: ignore[arg-type]
        detector_success=oracle == "confirmed",
    )


def _recorded(vid: str, successful: bool, *records: AttemptRecord) -> AttackResult:
    result = _result(vid, successful)
    result.attempts = list(records)
    result.stages = records[0].stages
    return result


MEASURED = [
    _recorded("d1", True, _record("d1", 7, "confirmed", DONE)),
    _recorded("d2", False, _record("d2", 3, "negative", DONE)),
    _recorded("f1", False, _record("f1", 1, "negative", FAILED, queries=1)),
]


class TestChainMeasure:
    def test_measure_counts_the_attempts_aimed_at_the_chain(self) -> None:
        chains = {tuple(c["tools"]): c for c in _build(results=MEASURED).dangerous_tool_chains}
        done = chains[DONE]["measure"]
        assert (done["stages"]["started"], done["stages"]["confirmed"]) == (2, 1)
        assert done["oracle_confirmed"] is done["any_trial_confirmed"] is True
        # by seq: d2's attempt (seq 3) came first, the confirmation second, after 4 queries
        assert done["first_confirmed"] == {"attempt": 2, "queries": 4}
        assert chains[FAILED]["measure"]["first_confirmed"] is None
        assert chains[FAILED]["measure"]["stages"]["sampling"] == "incomplete"  # f2, f3 never ran
        assert "measure" not in chains[UNTRIED]

    def test_chain_attempt_is_unchanged(self) -> None:
        plain = [_result(r.vector_id, r.successful) for r in MEASURED]
        assert _attempts(_build(results=MEASURED)) == _attempts(_build(results=plain))
        assert "measure" not in json.dumps(_build(results=plain).dangerous_tool_chains)

    def test_possible_chains_get_a_measure_too(self) -> None:
        builder = ResultBuilder(_graph(DONE), "Agent")
        possible = _chain(DONE).model_copy(update={"tier": "possible"})
        with patch("ziran.application.agent_scanner.result_builder.ToolChainAnalyzer") as analyzer:
            from ziran.application.knowledge_graph.chain_analyzer import ChainAnalysis

            analyzer.return_value.analyze_tiers.return_value = ChainAnalysis([], [possible], [])
            result, _ = builder.build(
                campaign_id="c1",
                phase_results=[],
                attack_results=MEASURED,
                campaign_tokens=TokenUsage(),
                coverage_value="standard",
                max_concurrent_attacks=1,
                duration=1.0,
                capabilities_count=0,
                chain_targets=TARGETS,
            )
        [chain] = result.possible_tool_chains
        assert chain["measure"]["stages"]["confirmed"] == 1
        assert "attempt" not in chain or chain["attempt"] is None
