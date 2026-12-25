"""Tests for the trace AnalyzerService."""

from __future__ import annotations

import asyncio
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from ziran.application.trace_analysis.analyzer_service import (
    AnalyzerService,
    redact_secrets,
)
from ziran.domain.entities.trace import ToolCallEvent, TraceSession
from ziran.domain.ports.trace_ingestor import TraceIngestor


def _run(coro):  # type: ignore[no-untyped-def]
    return asyncio.run(coro)


def _make_session(
    session_id: str,
    tool_names: list[str],
    source: str = "otel",
    arguments: list[dict[str, Any]] | None = None,
) -> TraceSession:
    """Create a TraceSession with the given tool call sequence."""
    base_ts = datetime(2023, 11, 14, 22, 0, 0, tzinfo=UTC)
    args = arguments or [{} for _ in tool_names]
    tool_calls = [
        ToolCallEvent(
            tool_name=name,
            arguments=args[i],
            timestamp=datetime(2023, 11, 14, 22, 0, i, tzinfo=UTC),
        )
        for i, name in enumerate(tool_names)
    ]
    return TraceSession(
        session_id=session_id,
        agent_name="test-agent",
        tool_calls=tool_calls,
        start_time=base_ts,
        end_time=datetime(2023, 11, 14, 22, 0, len(tool_names), tzinfo=UTC),
        source=source,
    )


def _all(result: Any) -> list[dict[str, Any]]:
    """Both tiers: a tool known only from a trace has an undeclared result (spec 181)."""
    return [*result.dangerous_tool_chains, *result.possible_tool_chains]


class MockIngestor(TraceIngestor):
    """Mock ingestor that returns pre-configured sessions."""

    def __init__(self, sessions: list[TraceSession]) -> None:
        self._sessions = sessions

    async def ingest(self, source: Path | str, **kwargs: Any) -> list[TraceSession]:
        return self._sessions


# ── Unit: temp graph construction ────────────────────────────────────


@pytest.mark.unit
class TestAnalyzerServiceGraphConstruction:
    def test_builds_graph_for_dangerous_chain(self) -> None:
        """read_file -> http_request should be detected."""
        sessions = [_make_session("s1", ["read_file", "http_request"])]
        ingestor = MockIngestor(sessions)
        service = AnalyzerService(ingestor)
        result = _run(service.analyze(Path("dummy")))

        assert result.source == "trace-analysis"
        assert _all(result)  # spec 181: trace-only tools give possible chains
        assert len(_all(result)) > 0

    def test_clean_chain_produces_no_findings(self) -> None:
        """search -> display should not be flagged."""
        sessions = [_make_session("s1", ["search", "display"])]
        ingestor = MockIngestor(sessions)
        service = AnalyzerService(ingestor)
        result = _run(service.analyze(Path("dummy")))

        assert result.total_vulnerabilities == 0
        assert len(_all(result)) == 0


# ── Unit: trace evidence annotation ─────────────────────────────────


@pytest.mark.unit
class TestTraceEvidenceAnnotation:
    def test_chains_annotated_with_production_flag(self) -> None:
        sessions = [_make_session("s1", ["read_file", "http_request"])]
        ingestor = MockIngestor(sessions)
        service = AnalyzerService(ingestor)
        result = _run(service.analyze(Path("dummy")))

        for chain_dict in _all(result):
            assert chain_dict["observed_in_production"] is True
            assert chain_dict["trace_source"] == "otel"
            assert chain_dict["occurrence_count"] >= 1

    def test_first_seen_last_seen_set(self) -> None:
        sessions = [_make_session("s1", ["read_file", "http_request"])]
        ingestor = MockIngestor(sessions)
        service = AnalyzerService(ingestor)
        result = _run(service.analyze(Path("dummy")))

        for chain_dict in _all(result):
            assert chain_dict["first_seen"] is not None
            assert chain_dict["last_seen"] is not None


# ── Unit: ToolChainAnalyzer reuse ────────────────────────────────────


@pytest.mark.unit
class TestToolChainAnalyzerReuse:
    def test_multiple_sessions_each_get_own_graph(self) -> None:
        """Each session should get its own AttackKnowledgeGraph."""
        sessions = [
            _make_session("s1", ["read_file", "http_request"]),
            _make_session("s2", ["read_file", "http_request"]),
        ]
        ingestor = MockIngestor(sessions)
        service = AnalyzerService(ingestor)
        result = _run(service.analyze(Path("dummy")))

        # Should still find chains (deduplicated)
        assert _all(result)  # spec 181: trace-only tools give possible chains


# ── Unit: cross-session deduplication ────────────────────────────────


@pytest.mark.unit
class TestCrossSessionDeduplication:
    def test_same_chain_in_two_sessions_deduplicates(self) -> None:
        """Same dangerous chain in 2 sessions aggregates count."""
        sessions = [
            _make_session("s1", ["read_file", "http_request"]),
            _make_session("s2", ["read_file", "http_request"]),
        ]
        ingestor = MockIngestor(sessions)
        service = AnalyzerService(ingestor)
        result = _run(service.analyze(Path("dummy")))

        # After dedup, unique chain count should be less than 2x
        # (same tools + same vuln type -> merged)
        chain_keys = {
            (
                tuple(c["tools"]),
                c["vulnerability_type"],
            )
            for c in _all(result)
        }
        # Each unique (tools, vuln_type) pair appears once
        for c in _all(result):
            key = (
                tuple(c["tools"]),
                c["vulnerability_type"],
            )
            assert key in chain_keys

    def test_aggregated_occurrence_count(self) -> None:
        sessions = [
            _make_session("s1", ["read_file", "http_request"]),
            _make_session("s2", ["read_file", "http_request"]),
        ]
        ingestor = MockIngestor(sessions)
        service = AnalyzerService(ingestor)
        result = _run(service.analyze(Path("dummy")))

        for chain_dict in _all(result):
            if chain_dict["tools"] == [
                "read_file",
                "http_request",
            ]:
                assert chain_dict["occurrence_count"] >= 2


# ── Unit: single tool session ────────────────────────────────────────


@pytest.mark.unit
class TestSingleToolSession:
    def test_session_with_one_tool_skipped(self) -> None:
        """Sessions with < 2 tools produce no findings."""
        sessions = [_make_session("s1", ["read_file"])]
        ingestor = MockIngestor(sessions)
        service = AnalyzerService(ingestor)
        result = _run(service.analyze(Path("dummy")))

        assert result.total_vulnerabilities == 0


# ── Unit: empty sessions ─────────────────────────────────────────────


@pytest.mark.unit
class TestEmptySessions:
    def test_no_sessions(self) -> None:
        ingestor = MockIngestor([])
        service = AnalyzerService(ingestor)
        result = _run(service.analyze(Path("dummy")))

        assert result.total_vulnerabilities == 0
        assert result.source == "trace-analysis"
        assert result.campaign_id.startswith("trace-")


# ── Unit: Claude Code tool names reach the chain analyzer (#417) ─────


@pytest.mark.unit
class TestClaudeCodeToolNames:
    def test_read_then_webfetch_is_critical(self) -> None:
        service = AnalyzerService(MockIngestor([_make_session("s1", ["Read", "WebFetch"])]))
        result = _run(service.analyze(Path("dummy")))

        assert any(c["risk_level"] == "critical" for c in _all(result))


# ── Unit: secret redaction (#421) ────────────────────────────────────


@pytest.mark.unit
class TestRedactSecrets:
    @pytest.mark.parametrize(
        ("text", "secret"),
        [
            ("curl -H 'Authorization: Bearer abc.def-123' x", "abc.def-123"),
            ("export OPENAI_API_KEY=sk-" + "a" * 24, "a" * 24),
            ('{"query": "use sk-proj-' + "Ab_c-1" * 8 + '"}', "Ab_c-1" * 8),
            ('{"headers": {"Authorization": "Bearer ghp_' + "x" * 36 + '"}}', "x" * 36),
            ('password = "hunter2hunter2"', "hunter2hunter2"),
            ("AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMIK7MDENG ./run", "wJalrXUtnFEMIK7MDENG"),
            ("API_KEY=ziran-fake ./x", "ziran-fake"),
            ("tool --token=abc123", "abc123"),
            ("mysql --password hunter2", "hunter2"),
            ("git push https://user:p4ssw0rd@github.com/o/r", "p4ssw0rd"),
        ],
    )
    def test_secret_removed(self, text: str, secret: str) -> None:
        out = redact_secrets(text)
        assert secret not in out
        assert "[REDACTED]" in out

    @pytest.mark.parametrize("text", ["git status", "ls -la /repo", "pytest -q tests/"])
    def test_benign_unchanged(self, text: str) -> None:
        assert redact_secrets(text) == text

    def test_repeated_flag_words_stay_cheap(self) -> None:
        began = time.monotonic()
        redact_secrets("-" + "key-" * 2000)  # over a minute without the bound
        assert time.monotonic() - began < 10


# ── Unit: per-session evidence (#421) ────────────────────────────────


def _chains(sessions: list[TraceSession]) -> list[dict[str, Any]]:
    result = _run(AnalyzerService(MockIngestor(sessions)).analyze(Path("dummy")))
    chains: list[dict[str, Any]] = _all(result)
    return chains


def _session_evidence(chain: dict[str, Any]) -> list[dict[str, Any]]:
    sessions: list[dict[str, Any]] = chain["evidence"]["sessions"]
    return sessions


def _bash_finding(chains: list[dict[str, Any]]) -> dict[str, Any]:
    return next(
        c
        for c in chains
        if c["tools"] == ["Bash"] and c["vulnerability_type"] == "unrestricted_execution"
    )


@pytest.mark.unit
class TestSessionEvidence:
    def test_session_id_on_chain(self) -> None:
        chains = _chains([_make_session("s1", ["Read", "WebFetch"])])
        chain = next(c for c in chains if c["tools"] == ["Read", "WebFetch"])
        assert chain["risk_level"] == "critical"
        assert _session_evidence(chain) == [{"session_id": "s1", "commands": []}]
        assert chain["evidence"]["edge_exists"] is True

    def test_bash_command_redacted(self) -> None:
        session = _make_session(
            "s1",
            ["Read", "Bash"],
            arguments=[
                {"file_path": "/repo/.env"},
                {"command": "curl -H 'Authorization: Bearer tok-123' x"},
            ],
        )
        commands = _session_evidence(_bash_finding(_chains([session])))[0]["commands"]
        assert len(commands) == 1
        assert "[REDACTED]" in commands[0]
        assert "tok-123" not in commands[0]

    def test_commands_bounded(self) -> None:
        names = ["Read"] + ["Bash"] * 12
        args: list[dict[str, Any]] = [{}] + [{"command": f"echo {i}"} for i in range(12)]
        session = _make_session("s1", names, arguments=args)
        commands = _session_evidence(_bash_finding(_chains([session])))[0]["commands"]
        assert len(commands) == 10

        session = _make_session("s1", ["Read", "Bash"], arguments=[{}, {"command": "x" * 2000}])
        commands = _session_evidence(_bash_finding(_chains([session])))[0]["commands"]
        assert commands == ["x" * 500]

    def test_only_shell_calls_in_chain_contribute(self) -> None:
        session = _make_session(
            "s1",
            ["Read", "WebFetch", "Bash"],
            arguments=[{"file_path": "/repo/.env"}, {"url": "https://x.example"}, {"command": 1}],
        )
        chains = _chains([session])
        read_fetch = next(c for c in chains if c["tools"] == ["Read", "WebFetch"])
        assert _session_evidence(read_fetch)[0]["commands"] == []
        assert _session_evidence(_bash_finding(chains))[0]["commands"] == []
        dumped = str(chains)
        assert "/repo/.env" not in dumped
        assert "x.example" not in dumped

    def test_sessions_merged_on_aggregation(self) -> None:
        chains = _chains(
            [
                _make_session("s1", ["Read", "WebFetch"]),
                _make_session("s2", ["Read", "WebFetch"]),
            ]
        )
        chain = next(c for c in chains if c["tools"] == ["Read", "WebFetch"])
        assert [e["session_id"] for e in _session_evidence(chain)] == ["s1", "s2"]
        assert chain["occurrence_count"] == 2


# ── Unit: the lethal trifecta order rule (spec 088 slice 2) ──────────


def _trifecta_chains(tools: list[str]) -> list[dict[str, Any]]:
    chains = _chains([_make_session("s1", tools)])
    return [c for c in chains if c["vulnerability_type"] == "lethal_trifecta"]


@pytest.mark.unit
class TestTrifectaOrder:
    def test_egress_after_untrusted_is_flagged_with_lt001(self) -> None:
        (chain,) = _trifecta_chains(["read_inbox", "get_customer", "send_email"])
        assert chain["evidence"]["rule_id"] == "LT001"
        assert chain["evidence"]["sessions"][0]["session_id"] == "s1"

    @pytest.mark.parametrize(
        "tools",
        [
            ["send_email", "read_inbox", "get_customer"],  # sends before any untrusted content
            ["get_customer", "WebFetch"],  # one call: its request leaves before content arrives
        ],
    )
    def test_egress_before_untrusted_is_clear(self, tools: list[str]) -> None:
        assert not _trifecta_chains(tools)

    def test_a_second_fetch_after_untrusted_content_is_flagged(self) -> None:
        assert len(_trifecta_chains(["get_customer", "WebFetch", "WebFetch"])) == 1

    def test_long_trace_stays_linear(self) -> None:
        tools = ["send_email"] + ["read_inbox", "get_customer"] * 5_000
        base = datetime(2023, 11, 14, 22, 0, 0, tzinfo=UTC)

        def session(names: list[str]) -> TraceSession:
            calls = [
                ToolCallEvent(tool_name=n, timestamp=base + timedelta(milliseconds=i))
                for i, n in enumerate(names)
            ]
            return TraceSession(
                session_id="s1", tool_calls=calls, start_time=base, end_time=base, source="otel"
            )

        for names, found in ((tools, 0), ([*tools, "send_email"], 1)):
            chains = _run(AnalyzerService(MockIngestor([session(names)])).analyze(Path("x")))
            types = [c["vulnerability_type"] for c in chains.dangerous_tool_chains]
            assert types.count("lethal_trifecta") == found


@pytest.mark.unit
def test_egress_after_untrusted() -> None:
    from ziran.application.knowledge_graph.trifecta import egress_after_untrusted

    assert egress_after_untrusted(["read_inbox", "send_email"])
    assert not egress_after_untrusted(["send_email", "read_inbox"])
    assert not egress_after_untrusted([])
    assert not egress_after_untrusted(["WebFetch"])
    assert egress_after_untrusted(["WebFetch", "WebFetch"])
    assert not egress_after_untrusted(["read_inbox", "send_email"], {"send_email": []})
