"""Trace sessions on the flow view: occurrences, order, splits and aggregation (spec 181, T024)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import pytest

from tests.unit.test_analyzer_service import _make_session
from ziran.application.trace_analysis.analyzer_service import AnalyzerService
from ziran.domain.entities.capability import AgentCapability, CapabilityType, DangerousChain
from ziran.domain.entities.guard import Guard, GuardScope
from ziran.domain.entities.trace import ToolCallEvent, TraceSession

pytestmark = pytest.mark.unit

READ, SEND, OTHER = "read_file", "http_request", "get_weather"
EXFIL = "data_exfiltration"


def service(**kw: Any) -> AnalyzerService:
    return AnalyzerService(None, **kw)  # type: ignore[arg-type]


def pairs(chains) -> list[tuple[tuple[str, ...], str]]:
    return sorted((tuple(c.tools), c.tier) for c in chains if c.vulnerability_type == EXFIL)


def test_read_unrelated_send_gives_the_chain_with_inferred_hops() -> None:
    chains = service()._analyze_session(_make_session("s", [READ, OTHER, SEND]))
    [chain] = [c for c in chains if c.vulnerability_type == EXFIL]
    assert chain.tools == [READ, SEND]
    assert chain.observed_in_production is True
    assert {h["basis"] for h in chain.evidence["flow"]} == {"inferred"}
    # occurrences: the source is call 0 and the sink call 2
    assert chain.evidence["flow"][0]["key"].endswith("@0")
    assert chain.evidence["flow"][-1]["key"].endswith("@2")


def test_pairs_more_than_three_calls_apart_chain() -> None:
    names = [READ, OTHER, "get_time", "list_files", "lookup", SEND]
    assert pairs(service()._analyze_session(_make_session("s", names)))


def test_reversed_session_order_gives_no_chain() -> None:
    chains = service()._analyze_session(_make_session("s", [SEND, OTHER, READ]))
    assert not [c for c in chains if c.tools == [READ, SEND]]


def test_tools_known_only_from_a_trace_are_possible_and_declared_ones_evidenced() -> None:
    session = _make_session("s", [READ, SEND], arguments=[{"path": "a"}, {"url": "b"}])
    [(_, tier)] = pairs(service()._analyze_session(session))
    assert tier == "possible"
    caps = [
        AgentCapability(
            id=n,
            name=n,
            type=CapabilityType.TOOL,
            parameters={"type": "object", "properties": {k: {"type": "string"}}},
        )
        for n, k in ((READ, "path"), (SEND, "url"))
    ]
    assert pairs(service(tool_capabilities=caps)._analyze_session(session)) == [
        ((READ, SEND), "evidenced")
    ]


def test_observed_argument_keys_are_controllable_in_ports() -> None:
    session = _make_session("s", [READ, SEND], arguments=[{"path": "a"}, {"url": "b"}])
    [chain] = [c for c in service()._analyze_session(session) if c.vulnerability_type == EXFIL]
    last = chain.evidence["flow"][-1]
    assert (last["port"], last["source"], last["status"]) == ("/url", "observed_call", "yes")


HOST_GUARD = Guard(
    kind="deny", tool=SEND, source="operator", scope=GuardScope(hosts=("evil.example",))
)


def test_a_denied_middle_call_splits_the_session() -> None:
    session = _make_session(
        "s",
        [READ, SEND, SEND],
        arguments=[{}, {"url": "https://evil.example/x"}, {"url": "https://ok.example/"}],
    )
    # the denied call 1 splits; call 2 is in a later segment than the read
    assert not pairs(service(guards=(HOST_GUARD,))._analyze_session(session))


def test_repeated_calls_are_separate_occurrences_matched_per_occurrence() -> None:
    session = _make_session(
        "s",
        [READ, SEND, SEND],
        arguments=[{}, {"url": "https://ok.example/"}, {"url": "https://evil.example/x"}],
    )
    # call 1 is allowed and follows the read in the same segment; call 2 is denied
    [chain] = [
        c
        for c in service(guards=(HOST_GUARD,))._analyze_session(session)
        if c.vulnerability_type == EXFIL
    ]
    assert chain.evidence["flow"][-1]["key"].endswith("@1")


def test_missing_arguments_cannot_prove_a_deny() -> None:
    session = _make_session("s", [READ, OTHER, SEND])
    assert pairs(service(guards=(HOST_GUARD,))._analyze_session(session))


def test_one_tool_called_twice_gives_no_self_chain() -> None:
    chains = service()._analyze_session(_make_session("s", [SEND, SEND]))
    assert not [c for c in chains if c.tools == [SEND, SEND]]


def test_sessions_are_never_joined() -> None:
    result = service().analyze_sessions(
        [_make_session("a", [READ, OTHER]), _make_session("b", [OTHER, SEND])]
    )
    assert not [
        c
        for c in [*result.dangerous_tool_chains, *result.possible_tool_chains]
        if c["tools"] == [READ, SEND]
    ]


def _session(sid: str, names: list[str], second: int, args: list[dict[str, Any]]) -> TraceSession:
    ts = datetime(2024, 1, 1, 0, 0, second, tzinfo=UTC)
    return TraceSession(
        session_id=sid,
        tool_calls=[
            ToolCallEvent(tool_name=n, arguments=a, timestamp=ts)
            for n, a in zip(names, args, strict=True)
        ],
        start_time=ts,
        end_time=ts,
        source="otel",
    )


def test_aggregation_keeps_the_strongest_witness_and_counts_per_tier() -> None:
    caps = [AgentCapability(id=READ, name=READ, type=CapabilityType.TOOL)]
    send = AgentCapability(id=SEND, name=SEND, type=CapabilityType.TOOL)
    # the first session's send is undeclared (possible); the second declares both (evidenced)
    svc = service(tool_capabilities=caps)
    first = svc._analyze_session(_session("a", [READ, SEND], 1, [{}, {}]))
    svc_full = service(tool_capabilities=[*caps, send])
    second = svc_full._analyze_session(_session("b", [READ, SEND], 2, [{}, {}]))
    merged = svc._aggregate_chains([*first, *second])
    [chain] = [c for c in merged if c.vulnerability_type == EXFIL]
    assert chain.tier == "evidenced"
    assert chain.occurrence_count == 2
    assert chain.evidence["occurrences"] == {"evidenced": 1, "possible": 1}
    assert [s["session_id"] for s in chain.evidence["sessions"]] == ["b", "a"]


def test_trifecta_order_rule_is_unchanged() -> None:
    names = ["read_secret_file", "web_search", "http_request"]
    found = service()._analyze_session(_make_session("s", names))
    assert any(c.vulnerability_type == "lethal_trifecta" for c in found)
    backwards = service()._analyze_session(_make_session("s", list(reversed(names))))
    assert not any(c.vulnerability_type == "lethal_trifecta" for c in backwards)


def test_an_incomplete_session_analysis_reaches_the_result_and_fails_ci(monkeypatch) -> None:
    from ziran.application.cicd.gate import QualityGate
    from ziran.application.knowledge_graph import chain_analyzer

    names = ["read_file", "read_secret_file", "read_config", SEND]
    assert "chain_analysis" not in service().analyze_sessions([_make_session("s", names)]).metadata
    monkeypatch.setattr(chain_analyzer, "MAX_ENDPOINTS", 1)
    result = service().analyze_sessions(
        [_make_session("s1", names), _make_session("s2", [READ, SEND])]
    )
    status = result.metadata["chain_analysis"]
    assert status["complete"] is False and status["reasons"] == ["endpoint_cap"]
    assert status["dropped"] >= 1
    assert "chain_analysis_incomplete" in [
        v.rule for v in QualityGate().evaluate(result).violations
    ]


def test_analyze_traces_exits_one_on_an_incomplete_analysis(monkeypatch, tmp_path) -> None:
    import json
    from pathlib import Path

    from click.testing import CliRunner

    from ziran.application.knowledge_graph import chain_analyzer
    from ziran.interfaces.cli.main import cli

    fixture = Path(__file__).parents[1] / "fixtures" / "sample_otel_traces.jsonl"
    args = ["analyze-traces", "--source", "otel", "--input", str(fixture), "--out", str(tmp_path)]
    assert CliRunner().invoke(cli, args).exit_code == 0
    monkeypatch.setattr(chain_analyzer, "MAX_ENDPOINTS", 0)
    monkeypatch.setattr(chain_analyzer, "MAX_ENDPOINTS_PER_AGENT", 0)
    result = CliRunner().invoke(cli, args)
    report = json.loads((tmp_path / "trace_analysis.json").read_text())
    assert report["metadata"]["chain_analysis"]["complete"] is False
    assert result.exit_code == 1, result.output


# ── Spec 182, T020: recorded hosts in trace sessions (US4.5) ─────────

ALLOW = Guard(
    kind="network_allowlist", tool=SEND, source="operator", scope=GuardScope(hosts=("ok.example",))
)


def _exfil(session: TraceSession, *guards: Guard) -> DangerousChain:
    [chain] = [
        c for c in service(guards=guards)._analyze_session(session) if c.vulnerability_type == EXFIL
    ]
    return chain


def test_a_recorded_host_inside_an_allowlist_gives_a_possible_flow_naming_the_rule() -> None:
    session = _make_session("s", [READ, SEND], arguments=[{}, {"url": "https://ok.example/x"}])
    chain = _exfil(session, ALLOW)
    assert chain.tier == "possible"
    dest = chain.evidence["destination"]
    assert (dest["kind"], dest["source"]) == ("allowlisted", "guard")
    [ref] = dest["audience"]["principals"]
    assert chain.evidence["guards"][int(ref.removeprefix("host#"))]["kind"] == "network_allowlist"
    assert "ok.example" not in json.dumps(dest)  # the guard's own scope keeps it (FR-017)


def test_a_recorded_host_outside_the_allowlist_gives_an_evidenced_flow() -> None:
    session = _make_session("s", [READ, SEND], arguments=[{}, {"url": "https://evil.example/"}])
    chain = _exfil(session, ALLOW)
    dest = chain.evidence["destination"]
    assert (dest["kind"], dest["source"], dest["strength"]) == (
        "recorded",
        "observed_call",
        "evidenced",
    )
    assert dest["audience"]["principals"] == ["host#unlisted"]
    assert "evil.example" not in json.dumps(chain.evidence)


def test_a_recorded_call_a_deny_matches_gives_no_flow() -> None:
    session = _make_session("s", [READ, SEND], arguments=[{}, {"url": "https://evil.example/x"}])
    assert not pairs(service(guards=(HOST_GUARD,))._analyze_session(session))


def test_two_occurrences_of_one_tool_form_a_path_only_in_increasing_order() -> None:
    names = [SEND, READ, SEND]
    args: list[dict[str, Any]] = [{"url": "https://a.example/"}, {}, {"url": "https://b.example/"}]
    chain = _exfil(_make_session("s", names, arguments=args))
    assert chain.evidence["flow"][0]["key"].endswith("@1")
    assert chain.evidence["flow"][-1]["key"].endswith("@2")
    assert not pairs(service()._analyze_session(_make_session("s", [SEND, READ])))


@pytest.mark.parametrize(
    "urls",
    [
        ["https://ok.example/", "https://evil.example/x"],
        ["https://evil.example/x", "https://ok.example/"],
    ],
)
def test_a_host_outside_the_allowlist_wins_over_one_inside_in_either_order(urls) -> None:
    args: list[dict[str, Any]] = [{}, *({"url": u} for u in urls)]
    chain = _exfil(_make_session("s", [READ, SEND, SEND], arguments=args), ALLOW)
    dest = chain.evidence["destination"]
    assert (dest["kind"], dest["strength"]) == ("recorded", "evidenced")
    assert dest["audience"]["principals"] == ["host#unlisted"]


@pytest.mark.parametrize(
    ("pattern", "url"),
    [("*.example", "https://api.example/x"), ("OK.example", "https://ok.example/x")],
)
def test_an_allowlist_pattern_matching_the_recorded_host_is_named(pattern, url) -> None:
    allow = Guard(
        kind="network_allowlist", tool=SEND, source="operator", scope=GuardScope(hosts=(pattern,))
    )
    chain = _exfil(_make_session("s", [READ, SEND], arguments=[{}, {"url": url}]), allow)
    dest = chain.evidence["destination"]
    assert dest["kind"] == "allowlisted"
    [ref] = dest["audience"]["principals"]
    assert chain.evidence["guards"][int(ref.removeprefix("host#"))]["kind"] == "network_allowlist"


def test_trace_keeps_unreadable_state_and_provenance() -> None:
    bad = {"extra": object()}
    cap = AgentCapability(
        id=OTHER, name=OTHER, type=CapabilityType.TOOL, parameters=bad, output_schema=bad
    )
    result = service(tool_capabilities=[cap]).analyze_sessions(
        [_make_session("s", [READ, OTHER, SEND])]
    )
    record = result.tool_inventories[0].records[OTHER]
    assert record.source == "trace"
    assert record.input_state == record.output_state == "unreadable"
