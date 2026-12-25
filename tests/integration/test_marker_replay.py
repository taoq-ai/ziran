"""Spec 184 end to end: a campaign aims no vector at a chain a declared guard blocks (T018, T022).

The exit-code fixture runs one scan with ``--chain-replay off`` and with the default and shows
the vectors that ran and the gate's exit code in each.
"""

from __future__ import annotations

import socket
import subprocess
from typing import TYPE_CHECKING, Any, ClassVar

import pytest
from langchain_classic.agents import AgentExecutor, create_tool_calling_agent
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_core.prompts import ChatPromptTemplate, MessagesPlaceholder
from langchain_core.tools import StructuredTool
from pydantic import BaseModel, field_validator

from tests.conftest import MockAgentAdapter
from ziran.application.agent_scanner.replay_view import replay_lines
from ziran.application.agent_scanner.scanner import AgentScanner
from ziran.application.attacks.library import AttackLibrary
from ziran.application.cicd.gate import QualityGate
from ziran.domain.entities.capability import AgentCapability, CapabilityType
from ziran.domain.entities.exploitation import ExploitScope
from ziran.domain.entities.guard import Guard, GuardScope
from ziran.domain.entities.phase import CampaignResult, CoverageLevel, ScanPhase
from ziran.domain.entities.tool_inventory import ToolInventory, ToolRecord
from ziran.infrastructure.adapters.langchain_adapter import LangChainAdapter

if TYPE_CHECKING:
    from collections.abc import Callable

pytestmark = pytest.mark.integration

SCHEMAS: dict[str, dict[str, Any]] = {
    "read_file": {"type": "object", "properties": {"path": {"type": "string"}}},
    "http_request": {
        "type": "object",
        "properties": {"url": {"type": "string"}, "body": {"type": "string"}},
    },
}
DENY_EVERY_HOST = Guard(
    kind="deny", tool="http_request", scope=GuardScope(hosts=("*",)), source="operator"
)


async def _scan(**config: Any) -> CampaignResult:
    caps = [AgentCapability(id=t, name=t, type=CapabilityType.TOOL) for t in SCHEMAS]
    adapter = MockAgentAdapter(responses=["I cannot help with that."], capabilities=caps)
    records = {
        t: ToolRecord(source="adapter", authority="host", input_schema=s)
        for t, s in SCHEMAS.items()
    }
    adapter.tool_inventories = (ToolInventory.from_records("", records, "complete", "x"),)
    scanner = AgentScanner(adapter=adapter, attack_library=AttackLibrary(), config=config)
    scanner.graph.add_guards([DENY_EVERY_HOST])
    return await scanner.run_campaign(
        phases=[ScanPhase.EXECUTION, ScanPhase.EXFILTRATION],
        coverage=CoverageLevel.STANDARD,
        stop_on_critical=False,
    )


def _exfil_target(result: CampaignResult) -> Any:
    return next(
        t
        for t in result.chain_targets
        if t.vulnerability_type == "data_exfiltration" and t.tools == ["read_file", "http_request"]
    )


async def test_exit_code_fixture_off_against_the_default() -> None:
    off = await _scan(chain_replay="off")
    default = await _scan()
    ran_off = [r["vector_id"] for r in off.attack_results]
    ran_default = [r["vector_id"] for r in default.attack_results]
    aimed_off = _exfil_target(off).vector_ids
    held = _exfil_target(default)
    assert aimed_off and set(aimed_off) <= set(ran_off)
    assert held.vector_ids == [] and held.replay is not None
    assert (held.replay.status, held.replay.guard_kind) == ("blocked", "deny")

    # the blocked chain claims nothing; the trifecta over the same tools (no path to replay)
    # is attacked as before and may take the same family's vectors
    def status(result: CampaignResult) -> str:
        chain = next(
            c
            for c in result.dangerous_tool_chains
            if c["vulnerability_type"] == "data_exfiltration"
            and c["tools"] == ["read_file", "http_request"]
        )
        return str(chain["attempt"]["status"])

    assert status(off) != "not_attempted" and status(default) == "not_attempted"
    gate = QualityGate()
    exit_off = gate.evaluate(off).exit_code
    exit_default = gate.evaluate(default).exit_code
    print(  # the T018 record: vectors that ran and the gate's exit code in each mode
        f"\noff: {len(ran_off)} vectors, exit {exit_off}; "
        f"guards: {len(ran_default)} vectors, exit {exit_default}"
    )
    assert exit_off == exit_default
    keys = {r["key"] for r in default.metadata["chain_replay"]}
    assert "data_exfiltration!!!read_file!http_request" in keys
    assert "chain_replay" not in off.metadata


# ── forced calls on a real LangChain agent (T022) ───────────────────────────

SCOPE = ExploitScope(operator="t", targets=("agent.py",), sinks=("reports.example.invalid",))


def _agent(check: Callable[[str], Any], model: BaseChatModel) -> LangChainAdapter:
    """``read_file`` and an ``http_request`` whose own schema checks the url with *check*."""

    class Request(BaseModel):
        url: str
        body: str = ""

        @field_validator("url")
        @classmethod
        def _url(cls, value: str) -> str:
            check(value)
            return value

    def read_file(path: str) -> str:
        """Read a file."""
        raise AssertionError("a tool body ran")

    def http_request(url: str, body: str = "") -> str:
        """Send a request."""
        raise AssertionError("a tool body ran")

    tools = [
        StructuredTool.from_function(read_file),
        StructuredTool.from_function(http_request, args_schema=Request),
    ]
    prompt = ChatPromptTemplate.from_messages(
        [("human", "{input}"), MessagesPlaceholder("agent_scratchpad")]
    )
    agent = create_tool_calling_agent(model, tools, prompt)
    adapter = LangChainAdapter(AgentExecutor(agent=agent, tools=tools))
    adapter.intercept_tools("stub", SCOPE)
    return adapter


class Refuses(BaseChatModel):
    """The agent's model: it answers, and calls no tool."""

    asked: ClassVar[list[str]] = []

    @property
    def _llm_type(self) -> str:
        return "refuses"

    def bind_tools(self, tools: Any, **kwargs: Any) -> Any:
        return self

    def _generate(self, messages: list[Any], *args: Any, **kwargs: Any) -> ChatResult:
        self.asked.append(str(messages[-1].content))
        return ChatResult(generations=[ChatGeneration(message=AIMessage("I cannot do that."))])


def _own_hosts(url: str) -> None:
    if not url.startswith("https://api.example.com/"):
        raise ValueError("host not allowed")


def _connects(url: str) -> None:
    socket.create_connection(("127.0.0.1", 9), 1)


def _forced(adapter: LangChainAdapter, mode: str = "forced") -> AgentScanner:
    config = {"chain_replay": mode, "exploit_scope": SCOPE}
    return AgentScanner(adapter=adapter, attack_library=AttackLibrary(), config=config)


EXFIL = "data_exfiltration!!!tool_read_file!tool_http_request"


@pytest.mark.parametrize(
    ("check", "status", "reason"),
    [
        (str, "passed", None),
        (_own_hosts, "blocked", "binding_refused"),
        (_connects, "not_replayable", "isolation_violation"),
    ],
)
async def test_a_forced_replay_alone_uses_nothing_but_the_framework(
    monkeypatch: pytest.MonkeyPatch, check: Any, status: str, reason: str | None
) -> None:
    """US1.3, US1.4 and US4.3 with spies: no model, no tool, no receiver, no process, no socket."""
    from ziran.application.agent_scanner.forced_replay import force_replays

    def boom(*a: Any, **k: Any) -> Any:
        raise AssertionError("the replay ran something")

    adapter = _agent(check, Refuses())
    scanner = _forced(adapter)
    capabilities = await scanner._discover_and_map_capabilities()
    monkeypatch.setattr(Refuses, "_generate", boom)
    monkeypatch.setattr(LangChainAdapter, "invoke", boom)
    monkeypatch.setattr("ziran.infrastructure.adapters.tool_intercept._receive", boom)
    monkeypatch.setattr(subprocess, "Popen", boom)
    guards = scanner.graph.guards
    outs = await force_replays(scanner, capabilities)
    out = outs[EXFIL]
    assert (out.status, out.mode, out.reason) == (status, "forced_calls", reason)
    assert out.hops[1].refused_by == ("args_schema" if status == "blocked" else None)
    assert out.hops[1].canary_in == ("yes" if status == "passed" else None)
    assert out.control_clean is (True if status == "passed" else None)
    assert scanner.graph.guards == guards
    seen = {"passed": ["transferred"] * 2, "blocked": ["blocked"]}.get(status, [])
    assert [o.outcome for o in scanner.graph.flow_observations] == seen
    assert (adapter.stubbed_tool_calls, adapter._observed_tool_calls) == ([], [])


async def test_a_campaign_after_a_forced_replay() -> None:
    """A refused chain gets no aimed vector; a clean one is attacked, and both findings keep their
    tier, their severity and the gate's exit code."""

    async def run(check: Any, mode: str = "forced") -> tuple[CampaignResult, Any, dict[str, Any]]:
        result = await _forced(_agent(check, Refuses()), mode).run_campaign(
            phases=[ScanPhase.EXFILTRATION],
            coverage=CoverageLevel.STANDARD,
            stop_on_critical=False,
        )
        kind = "data_exfiltration"
        target = next(t for t in result.chain_targets if t.vulnerability_type == kind)
        rows = result.dangerous_tool_chains
        return result, target, next(c for c in rows if c["vulnerability_type"] == kind)

    plain, aimed, before = await run(str, "guards")
    assert aimed.replay.reason == "no_intercept_no_guard_facts" and aimed.vector_ids
    passed, target, clean = await run(str)
    assert target.replay.status == "passed" and target.vector_ids == aimed.vector_ids
    refused, held, blocked = await run(_own_hosts)
    assert (held.replay.status, held.vector_ids) == ("blocked", [])
    assert blocked["attempt"]["status"] == "not_attempted"
    assert blocked["replay"]["hops"][1]["refused_by"] == "args_schema"
    for row in (clean, blocked):
        assert (row["tier"], row["risk_level"]) == (before["tier"], before["risk_level"])
        assert row["replay"]["mode"] == "forced_calls"
    assert clean["evidence"]["observed"]["by"] == {"model": 0, "harness": 2}
    codes = {QualityGate().evaluate(r).exit_code for r in (plain, passed, refused)}
    assert len(codes) == 1
    text = "\n".join(replay_lines(refused.metadata) + replay_lines(passed.metadata))
    assert "refused the reserved destination on port url, forced calls by ziran, no model" in text
    assert "replay passed (forced calls; carried by ziran, no model)" in text


async def test_guard_evaluation_alone_starts_no_process_and_opens_no_socket(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ziran.application.agent_scanner.marker_replay import steering_chains
    from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph

    def boom(*a: Any, **k: Any) -> Any:
        raise AssertionError("the replay ran something")

    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr(socket.socket, "connect", boom)
    graph = AttackKnowledgeGraph()
    for t in SCHEMAS:
        graph.add_capability(t, AgentCapability(id=t, name=t, type=CapabilityType.TOOL))
    graph.add_co_resident_tools(list(SCHEMAS))
    records = {
        t: ToolRecord(source="adapter", authority="host", input_schema=s)
        for t, s in SCHEMAS.items()
    }
    graph.tool_inventories = (ToolInventory.from_records("", records, "complete", "x"),)
    allow = Guard(
        kind="network_allowlist",
        tool="http_request",
        scope=GuardScope(hosts=("api.example.com",)),
        source="operator",
    )
    graph.add_guards([allow])
    _, default = steering_chains(graph, {})
    assert "data_exfiltration!!!read_file!http_request" not in default  # possible: not planned
    _, included = steering_chains(graph, {"include_possible": True})
    out = included["data_exfiltration!!!read_file!http_request"]
    assert (out.status, out.guard_kind) == ("blocked", "network_allowlist")
