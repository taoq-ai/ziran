"""Trace analysis service.

Orchestrates trace ingestion and chain analysis to produce
:class:`CampaignResult` objects from production trace data.
"""

from __future__ import annotations

import functools
import logging
import re
import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from ziran.application.alerting.dispatch import dispatch
from ziran.application.knowledge_graph.chain_analyzer import (
    ToolChainAnalyzer,
    merge_status,
)
from ziran.application.knowledge_graph.chain_evidence import split_tiers
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.application.knowledge_graph.guards import (
    call_hosts,
    denied,
    host_reader,
    owned_guards,
    sent_outside,
    unknown_agents,
)
from ziran.application.knowledge_graph.tool_aliases import canonical_tool_name
from ziran.application.knowledge_graph.trifecta import (
    RULE_ID,
    VULNERABILITY_TYPE,
    egress_after_untrusted,
)
from ziran.application.static_analysis.config import StaticAnalysisConfig
from ziran.application.trace_analysis.alerting import (
    build_digest,
    chain_to_alertable,
    match_predeploy,
)
from ziran.domain.entities.capability import BlastRadiusConfig, CapabilityType
from ziran.domain.entities.phase import (
    WARNINGS_METADATA_KEY,
    CampaignResult,
    PhaseResult,
    ScanPhase,
)
from ziran.domain.entities.tool_inventory import ToolInventory, ToolRecord

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator, Mapping
    from pathlib import Path

    from ziran.application.alerting.dispatch import SinkBinding
    from ziran.domain.entities.alerting import AlertableFinding, AlertOutcome
    from ziran.domain.entities.capability import AgentCapability, DangerousChain
    from ziran.domain.entities.guard import Guard
    from ziran.domain.entities.trace import TraceSession
    from ziran.domain.ports.trace_ingestor import TraceIngestor

logger = logging.getLogger(__name__)

_MAX_COMMANDS = 10
_MAX_COMMAND_CHARS = 500
_REDACTED = "[REDACTED]"
# Shapes the SA001 source-code rules miss: unquoted assignment / flag, URL userinfo, and
# OpenAI project and service keys (sk-proj-..., with - and _ that SA001's sk- rule stops at).
_EXTRA_SECRET_PATTERNS = (
    re.compile(
        r"(?i)(?<![\w.-])[\w.-]*(?:key|secret|token|passw(?:or)?d|pwd|credential)[\w.-]*=[^\s'\"]+"
    ),
    re.compile(  # bounded: an open run of hyphens and words takes cubic time
        r"(?i)--?[\w-]{0,64}(?:key|secret|token|passw(?:or)?d|credential)[\w-]{0,64}\s+[^\s-]\S*"
    ),
    re.compile(r"(?<=://)[^\s/@:]+:[^\s/@]+(?=@)"),
    re.compile(r"\bsk-[\w-]{20,}"),
)


@functools.cache
def _secret_patterns() -> tuple[re.Pattern[str], ...]:
    """SA001 secret rules (reused, not copied) plus the command-line rules."""
    sa001 = StaticAnalysisConfig.default().secret_checks
    return tuple(p.compiled for check in sa001 for p in check.patterns) + _EXTRA_SECRET_PATTERNS


def secret_matches(text: str) -> Iterator[re.Match[str]]:
    """Every secret-looking substring of *text*, for a caller that has to look at it."""
    for pattern in _secret_patterns():
        yield from pattern.finditer(text)


def redact_secrets(text: str) -> str:
    """Replace every secret-looking substring in *text* with ``[REDACTED]``."""
    for pattern in _secret_patterns():
        text = pattern.sub(_REDACTED, text)
    return text


def _shell_commands(session: TraceSession, chain: DangerousChain) -> list[str]:
    """Redacted, truncated shell commands of *session* calls to tools in *chain*.

    Only the ``command`` string of shell tools is kept; no other argument value
    (file paths, URLs, ...) is ever emitted.
    """
    commands = [
        redact_secrets(call.arguments["command"])[:_MAX_COMMAND_CHARS]
        for call in session.tool_calls
        if call.tool_name in chain.tools
        and canonical_tool_name(call.tool_name) == "shell_execute"
        and isinstance(call.arguments.get("command"), str)
    ]
    return commands[:_MAX_COMMANDS]


_TRACE_REASON = "Only tool calls observed in traces are known"


def _in_order(chain: DangerousChain, position: list[tuple[int, int, str]]) -> bool:
    """Whether a flow chain's source call comes before its sink call in one segment.

    The earliest such pair of occurrences is the witness: its call indexes are appended to
    the first and last hop keys (``@<i>``, spec 181). Chains with no flow path pass.
    """
    flow = chain.evidence.get("flow")
    if not flow:
        return True
    source, sink = chain.tools[0], chain.tools[-1]
    witness = next(
        (
            (i, j)
            for seg, i, a in position
            if a == source
            for seg2, j, b in position
            if b == sink and seg2 == seg and j > i
        ),
        None,
    )
    if witness is None:
        return False
    flow[0]["key"] += f"@{witness[0]}"
    flow[-1]["key"] += f"@{witness[1]}"
    return True


class AnalyzerService:
    """Analyze production traces for dangerous tool chains.

    Builds a temporary :class:`AttackKnowledgeGraph` per session,
    runs the existing :class:`ToolChainAnalyzer`, and annotates
    findings with trace metadata.
    """

    def __init__(
        self,
        ingestor: TraceIngestor,
        *,
        typed_chains: bool = False,
        guards: tuple[Guard, ...] = (),
        tool_capabilities: Iterable[AgentCapability] = (),
        trifecta_roles: Mapping[str, frozenset[str]] | None = None,
        blast_radius: BlastRadiusConfig | None = None,
        config_valid: bool = True,
    ) -> None:
        self._ingestor = ingestor
        self._guards = guards
        # the operator's snapshot (spec 182): labels and external marks for every session
        self._trifecta_roles = dict(trifecta_roles or {})
        self._blast_radius = blast_radius or BlastRadiusConfig()
        self._config_valid = config_valid
        self._typed_chains = typed_chains
        by_name: dict[str, dict[str, AgentCapability]] = {}
        for cap in tool_capabilities:
            if cap.type in {CapabilityType.TOOL, CapabilityType.EXTERNAL_API}:
                by_name.setdefault(cap.name, {})[cap.id] = cap
        self._tool_capabilities = {
            name: next(iter(caps.values())) for name, caps in by_name.items() if len(caps) == 1
        }

    async def analyze(self, source: Path | str, **kwargs: Any) -> CampaignResult:
        """Analyze traces and produce findings.

        Args:
            source: Path or identifier passed to the ingestor.
            **kwargs: Extra arguments forwarded to the ingestor.

        Returns:
            A :class:`CampaignResult` with ``source="trace-analysis"``.
        """
        return self.analyze_sessions(await self._ingestor.ingest(source, **kwargs))

    def analyze_sessions(self, sessions: list[TraceSession]) -> CampaignResult:
        """Analyze already-ingested *sessions* (see :meth:`analyze`)."""
        all_chains: list[DangerousChain] = []
        statuses: list[dict[str, Any]] = []
        assumptions: dict[str, dict[str, Any]] = {}  # by id across sessions (spec 182)

        tools_by_agent: dict[str, dict[str, ToolRecord]] = {}
        for session in sessions:
            tools = tools_by_agent.setdefault(session.agent_name, {})
            for call in session.tool_calls:
                cap = self._tool_capabilities.get(call.tool_name)
                tools[call.tool_name] = ToolRecord(
                    source="trace",
                    input_state=cap.input_state if cap else None,
                    output_state=cap.output_state if cap else None,
                )
            chains = self._analyze_session(session, statuses, assumptions)
            all_chains.extend(chains)

        # one witness per (tools, type) across tiers: the strongest is kept (spec 181)
        aggregated, possible = split_tiers(self._aggregate_chains(all_chains))

        # spec 181, FR-016: an incomplete session analysis is never a clean pass
        status = merge_status(statuses)
        extra: dict[str, Any] = {} if status["complete"] else {"chain_analysis": status}
        if warnings := unknown_agents(self._guards, tools_by_agent):
            extra[WARNINGS_METADATA_KEY] = warnings

        campaign_id = f"trace-{uuid.uuid4().hex[:12]}"
        total_vulns = len(aggregated)
        has_critical = any(c.is_critical for c in aggregated)

        # Build a synthetic PhaseResult for the analysis
        phase_result = PhaseResult(
            phase=ScanPhase.VULNERABILITY_DISCOVERY,
            success=True,
            artifacts={
                "sessions_analyzed": len(sessions),
                "chains_found": len(aggregated),
            },
            trust_score=1.0,
            discovered_capabilities=[tc.tool_name for s in sessions for tc in s.tool_calls],
            vulnerabilities_found=[c.vulnerability_type for c in aggregated],
            duration_seconds=0.0,
        )

        return CampaignResult(
            campaign_id=campaign_id,
            target_agent="trace-analysis",
            tool_inventories=[
                ToolInventory.from_records(
                    agent, records, "partial", _TRACE_REASON, reason_code="trace"
                )
                for agent, records in tools_by_agent.items()
            ],
            phases_executed=[phase_result],
            total_vulnerabilities=total_vulns,
            critical_paths=[c.graph_path for c in aggregated],
            final_trust_score=1.0,
            success=has_critical,
            possible_tool_chains=[c.model_dump(exclude={"blast_radius"}) for c in possible],
            dangerous_tool_chains=[c.model_dump(exclude={"blast_radius"}) for c in aggregated],
            chain_assumptions=[assumptions[k] for k in sorted(assumptions)],
            critical_chain_count=sum(1 for c in aggregated if c.is_critical),
            source="trace-analysis",
            metadata={
                "sessions_analyzed": len(sessions),
                "trace_source": (sessions[0].source if sessions else "unknown"),
                **extra,
            },
        )

    async def emit_findings(
        self,
        source: Path | str,
        sinks: list[SinkBinding],
        *,
        tier: str = "evidenced",
        digest: bool = False,
        predeploy_chains: list[dict[str, Any]] | None = None,
        predeploy_ref: str | None = None,
        **kwargs: Any,
    ) -> AlertOutcome:
        """Deliver dangerous-chain matches from production traces to alert sinks.

        Findings are produced per ``(chain, session)``. When *predeploy_chains*
        is supplied, each match is correlated by tool sequence to inherit
        severity/remediation and link the pre-deploy finding. With *digest*,
        all matches are aggregated into a single digest finding.
        """
        sessions = await self._ingestor.ingest(source, **kwargs)
        return await self.emit_session_findings(
            sessions,
            sinks,
            tier=tier,
            digest=digest,
            predeploy_chains=predeploy_chains,
            predeploy_ref=predeploy_ref,
        )

    async def emit_session_findings(
        self,
        sessions: list[TraceSession],
        sinks: list[SinkBinding],
        *,
        tier: str = "evidenced",
        digest: bool = False,
        predeploy_chains: list[dict[str, Any]] | None = None,
        predeploy_ref: str | None = None,
    ) -> AlertOutcome:
        """Deliver findings from already-ingested *sessions* (see :meth:`emit_findings`)."""
        findings: list[AlertableFinding] = []
        for session in sessions:
            for chain in self._analyze_session(session):
                if chain.tier == "possible" and tier != "all":
                    continue
                matched = match_predeploy(chain, predeploy_chains) if predeploy_chains else None
                findings.append(
                    chain_to_alertable(chain, session, matched=matched, predeploy_ref=predeploy_ref)
                )

        if digest and findings:
            findings = [build_digest(findings)]

        return await dispatch(findings, sinks)

    def _analyze_session(
        self,
        session: TraceSession,
        statuses: list[dict[str, Any]] | None = None,
        assumptions: dict[str, dict[str, Any]] | None = None,
    ) -> list[DangerousChain]:
        """Build a temp graph for one session and run chain analysis."""
        if len(session.tool_calls) < 2:
            return []

        graph = AttackKnowledgeGraph()
        guards = owned_guards(self._guards, session.agent_name)
        graph.add_guards(guards)
        own = tuple(g for g in guards if g.applies_to(None))
        graph.trifecta_roles = dict(self._trifecta_roles)
        graph.blast_radius_config = self._blast_radius
        graph.operator_config_valid = self._config_valid

        # Spec 181, FR-014: each call's result enters the session context at its position and
        # the context carries forward, so a call can use the result of any earlier call. A
        # call a proven deny matches (on its own arguments) splits the session into segments
        # that share nothing. The tools share one context; order and segments are applied to
        # the pairs it gives.
        segment = 0
        position: list[tuple[int, int, str]] = []  # (segment, call index, tool) of allowed calls
        keys: dict[str, set[str]] = {}
        hosts: dict[tuple[str, str], list[str]] = {}
        records: dict[str, ToolRecord] = {}
        for i, call in enumerate(session.tool_calls):
            read = host_reader(call.arguments)
            if denied(own, call.tool_name, call.arguments, read):
                segment += 1
                continue
            position.append((segment, i, call.tool_name))
            keys.setdefault(call.tool_name, set()).update(call.arguments or {})
            text = call.raw_arguments  # arguments that are no object can name a URL too (spec 209)
            named, others = call_hosts({"input": text}) if text is not None else read(None)
            hosts.setdefault((call.tool_name, "recorded_hosts"), []).extend(named)
            hosts.setdefault((call.tool_name, "other_hosts"), []).extend(others)
            if call.tool_name in graph.graph:
                continue
            if cap := self._tool_capabilities.get(call.tool_name):
                graph.add_capability(call.tool_name, cap)
                records[call.tool_name] = ToolRecord.from_capability(cap, "declared")
            else:
                graph.add_tool(call.tool_name)
                records[call.tool_name] = ToolRecord(source="trace")
        allowed_names = [name for _, _, name in position]
        for name, found in keys.items():
            graph.graph.nodes[name]["observed_keys"] = tuple(sorted(found))
        for (name, field), found_hosts in hosts.items():  # a delivery's destination (FR-015)
            node = graph.graph.nodes[name]
            node[field] = tuple(dict.fromkeys(found_hosts))
            node["sent_outside"] = node.get("sent_outside") or sent_outside(own, name, node[field])
        graph.tool_inventories = (
            ToolInventory.from_records(
                session.agent_name, records, "partial", _TRACE_REASON, reason_code="trace"
            ),
        )
        graph.add_context_set(dict.fromkeys(allowed_names))

        analysis = ToolChainAnalyzer(graph, typed=self._typed_chains).analyze_tiers()
        if statuses is not None:
            statuses.append(analysis.status)
        if assumptions is not None:
            assumptions.update((a["id"], a) for a in analysis.assumptions)
        chains = [c for c in analysis.evidenced + analysis.possible if _in_order(c, position)]
        # a trifecta in a trace needs the dangerous order: egress after untrusted content
        trifecta = [c for c in chains if c.vulnerability_type == VULNERABILITY_TYPE]
        if trifecta and not egress_after_untrusted(
            allowed_names, graph=graph if self._typed_chains else None
        ):
            chains = [c for c in chains if c.vulnerability_type != VULNERABILITY_TYPE]
        for chain in trifecta:
            chain.evidence["rule_id"] = RULE_ID

        # Annotate with trace metadata
        for chain in chains:
            chain.observed_in_production = True
            chain.trace_source = session.source
            chain.first_seen = session.start_time
            chain.last_seen = session.end_time
            chain.occurrence_count = 1
            chain.evidence["sessions"] = [
                {"session_id": session.session_id, "commands": _shell_commands(session, chain)}
            ]

        return chains

    def _aggregate_chains(self, chains: list[DangerousChain]) -> list[DangerousChain]:
        """Deduplicate and aggregate chains across sessions.

        Chains with the same ``(tools, vulnerability_type)`` key are merged: the strongest
        tier, then the earliest, is the witness kept; occurrence counts sum and
        ``evidence.occurrences`` splits them by tier (spec 181); time bounds widen.
        """
        seen: dict[tuple[tuple[str, ...], str], DangerousChain] = {}
        counts: dict[tuple[tuple[str, ...], str], dict[str, int]] = {}

        def rank(c: DangerousChain) -> tuple[bool, datetime]:
            return c.tier == "possible", c.first_seen or datetime.max.replace(tzinfo=UTC)

        for chain in sorted(chains, key=rank):
            key = (tuple(chain.tools), chain.vulnerability_type)
            tally = counts.setdefault(key, {"evidenced": 0, "possible": 0})
            tally[chain.tier] += chain.occurrence_count
            if key in seen:
                existing = seen[key]
                existing.occurrence_count += chain.occurrence_count
                if (
                    chain.first_seen
                    and existing.first_seen
                    and chain.first_seen < existing.first_seen
                ):
                    existing.first_seen = chain.first_seen
                if chain.last_seen and existing.last_seen and chain.last_seen > existing.last_seen:
                    existing.last_seen = chain.last_seen
                # Keep the higher risk score
                existing.risk_score = max(existing.risk_score, chain.risk_score)
                existing.evidence.setdefault("sessions", []).extend(
                    chain.evidence.get("sessions", [])
                )
            else:
                seen[key] = chain

        for key, chain in seen.items():
            chain.evidence["occurrences"] = counts[key]
        result = list(seen.values())
        result.sort(key=lambda c: -c.risk_score)
        return result
