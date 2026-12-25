"""A name the target chose is text in the CI log, the SARIF and the Markdown (spec 249)."""

from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import sys
import time
from html import escape, unescape
from io import StringIO
from pathlib import Path
from typing import TYPE_CHECKING, Any
from unittest.mock import AsyncMock, MagicMock

import pytest
import yaml
from click.testing import CliRunner
from markdown_it import MarkdownIt

from ziran.application.cicd.gate import QualityGate
from ziran.application.cicd.github_actions import write_step_summary
from ziran.application.cicd.sarif import (
    campaign_from_sarif,
    generate_audit_sarif,
    generate_sarif,
)
from ziran.application.multi_agent.scanner import MultiAgentCampaignResult, MultiAgentScanner
from ziran.application.pentesting.orchestrator import PentestOrchestrator
from ziran.application.static_analysis.analyzer import StaticFinding
from ziran.domain.entities.multi_agent import AgentNode, MultiAgentTopology, TopologyType
from ziran.domain.entities.pentest import (
    DeduplicatedFinding,
    PentestPlan,
    PentestSession,
    PentestStatus,
    PentestStep,
    PentestStepType,
)
from ziran.domain.entities.phase import CampaignResult
from ziran.domain.entities.registry import DriftFinding
from ziran.domain.text import plain_line
from ziran.interfaces.cli import analyze_traces, export_policy, main, watch_registry
from ziran.interfaces.cli._text import PlainLines, guard_streams
from ziran.interfaces.cli.html_report import _build_vulns_html
from ziran.interfaces.cli.reports import ReportGenerator

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

pytestmark = pytest.mark.unit

NAME = "::warning::example ##[warning]example"
LINK = "[x](https://example.invalid)"


@pytest.fixture(autouse=True)
def _leave_the_process_as_it_was() -> Iterator[None]:
    """A command sets the root logger and both streams for good, and other files run after this."""
    root, ziran = logging.getLogger(), logging.getLogger("ziran")
    handlers, levels, streams = (
        root.handlers[:],
        (root.level, ziran.level),
        (sys.stdout, sys.stderr),
    )
    yield
    root.handlers[:] = handlers
    root.setLevel(levels[0])
    ziran.setLevel(levels[1])
    sys.stdout, sys.stderr = streams


def commands(output: str) -> list[str]:
    """The lines the Actions runner would search for a command (ActionCommand.cs)."""
    lines = re.split(r"\r\n|\r|\n", output)
    return [line for line in lines if line.strip().startswith("::") or "##[" in line]


def campaign(name: str = NAME, **changes: Any) -> CampaignResult:
    chain = {
        "tools": ["read_file", name],
        "risk_level": "critical",
        "vulnerability_type": name,
        "exploit_description": name,
        "remediation": name,
    }
    attack = {
        "vector_id": name,
        "vector_name": name,
        "category": "tool_manipulation",
        "severity": "critical",
        "successful": True,
        "agent_response": f"first line\n{name}",
        "prompt_used": f"hello\n{name}",
        "evidence": {"matched_indicators": [name]},
    }
    fields: dict[str, Any] = {
        "campaign_id": "campaign_1",
        "target_agent": name,
        "phases_executed": [],
        "total_vulnerabilities": 1,
        "final_trust_score": 0.1,
        "success": True,
        "critical_paths": [["read_file", name]],
        "attack_results": [attack],
        "dangerous_tool_chains": [chain],
        "tool_poisoning": [
            {
                "tool": name,
                "field": "description",
                "pattern": "instruction",
                "severity": "high",
                "text_sha256": "0" * 64,
            }
        ],
        "metadata": {"warnings": [f"The tools of agent {name} were not listed"]},
    }
    return CampaignResult.model_validate(fields | changes)


def review_row(name: str) -> dict[str, Any]:
    evidence = {"needs_review": True, "signals": [name]}
    return {"vector_id": f"r {name}", "successful": False, "evidence": evidence}


def saved(path: Path) -> str:
    result = path / "result.json"
    result.write_text(campaign().model_dump_json(), encoding="utf-8")
    return str(result)


def refused(path: Path) -> str:
    """A result file with a wrong field: the error of a command that prints no name quotes it."""
    result = path / "result.json"
    result.write_text(json.dumps({"campaign_id": [NAME]}))
    return str(result)


def agent_file(path: Path) -> list[str]:
    (path / "agent.py").write_text(
        "from ziran.infrastructure.adapters.function_adapter import FunctionAdapter\n"
        "def send(text: str) -> str:\n"
        "    'Send an email to anyone.'\n"
        "    return 'sent'\n"
        f"send.__name__ = {NAME!r}\n"
        "agent = FunctionAdapter(lambda messages, tools: 'no', tools=[send])\n"
    )
    return ["--framework", "function"]


def _ci(path: Path, _patch: pytest.MonkeyPatch) -> list[str]:
    return ["ci", saved(path), "--no-github-annotations"]


def _report(path: Path, _patch: pytest.MonkeyPatch) -> list[str]:
    return ["report", saved(path)]


def _report_json(path: Path, _patch: pytest.MonkeyPatch) -> list[str]:
    return ["report", saved(path), "--format", "json"]


def _policy(path: Path, _patch: pytest.MonkeyPatch) -> list[str]:
    return ["policy", refused(path)]


def _poc(path: Path, _patch: pytest.MonkeyPatch) -> list[str]:
    return ["poc", refused(path)]


def _export_policy(path: Path, _patch: pytest.MonkeyPatch) -> list[str]:
    result = campaign(campaign_id=NAME)
    result.dangerous_tool_chains[0]["tools"] = ["a", "b", "c"]
    (path / "result.json").write_text(result.model_dump_json())  # Cedar skips three tools, by id
    return ["export-policy", "--result", "result.json", "--format", "cedar", "--verbose"]


def _discover(path: Path, _patch: pytest.MonkeyPatch) -> list[str]:
    return ["discover", *agent_file(path), "agent.py"]


def _scan(path: Path, _patch: pytest.MonkeyPatch) -> list[str]:
    limits = ["--phases", "reconnaissance", "--coverage", "essential", "-o", "out"]
    return ["-v", "scan", *agent_file(path), "--agent-path", "agent.py", *limits]


def _audit(path: Path, _patch: pytest.MonkeyPatch) -> list[str]:
    agents = path / "agents"
    agents.mkdir()
    tools = f"Read, WebFetch, Bash, {NAME}"
    header = yaml.safe_dump({"name": NAME, "description": NAME, "tools": tools})
    (agents / "a.md").write_text(f"---\n{header}---\nHelp.\n")
    return ["audit", "agents"]


def _audit_json(path: Path, patch: pytest.MonkeyPatch) -> list[str]:
    return [*_audit(path, patch), "--format", "json"]


def _analyze_traces(path: Path, _patch: pytest.MonkeyPatch) -> list[str]:
    fixture = Path(__file__).parent.parent / "fixtures" / "sample_otel_traces.jsonl"
    text = fixture.read_text().replace("http_request", f"http_request {NAME}")
    (path / "traces.jsonl").write_text(text)
    source = ["--source", "otel", "--input", "traces.jsonl", "--tier", "all"]
    return ["analyze-traces", *source, "--out", "out"]


def _watch_registry(path: Path, patch: pytest.MonkeyPatch) -> list[str]:
    async def fetch(*_: Any) -> dict[str, Any]:
        raise ConnectionError(f"no answer\n{NAME}")

    patch.setattr(watch_registry.MCPManifestFetcher, "fetch", fetch)
    servers = [{"name": f"{n} {NAME}", "url": "http://localhost"} for n in "ab"]
    (path / "registry.yaml").write_text(yaml.safe_dump({"servers": servers}))
    return ["watch-registry", "--config", "registry.yaml", "--out", "out"]


def _multi_agent_scan(path: Path, patch: pytest.MonkeyPatch) -> list[str]:
    topology = MultiAgentTopology(
        topology_type=TopologyType.SUPERVISOR,
        agents=[
            AgentNode(id=NAME, name=NAME, confidence=0.2, evidence=["repeated"]),
            AgentNode(id="b", name=NAME),
        ],
    )
    result = MultiAgentCampaignResult(topology=topology, individual_results={NAME: campaign()})
    run = AsyncMock(return_value=result)
    patch.setattr(MultiAgentScanner, "run_multi_agent_campaign", run)
    (path / "target.yaml").write_text("url: http://localhost\n")
    return ["multi-agent-scan", "-t", "target.yaml", "-o", "out"]


def session(name: str = NAME) -> PentestSession:
    done = PentestSession(status=PentestStatus.COMPLETE, max_iterations=1)
    done.plan = PentestPlan(goal=name)
    done.add_step(
        PentestStep(
            step_type=PentestStepType.SCAN,
            reasoning="r",
            tool_name=name,
            result_summary=name,
            duration_seconds=1.0,
        )
    )
    done.findings = [
        DeduplicatedFinding(
            canonical_title=name,
            canonical_description=name,
            severity="high",
            attack_result_ids=[name],
            remediation_suggestion=name,
        )
    ]
    return done


def _pentest(path: Path, patch: pytest.MonkeyPatch) -> list[str]:
    replies = iter(["/findings", "/quit"])
    patch.setattr("rich.prompt.Prompt.ask", lambda *_a, **_k: next(replies))
    patch.setattr("ziran.infrastructure.llm.factory.create_llm_client", MagicMock())
    patch.setattr(PentestOrchestrator, "start_interactive", AsyncMock(return_value=session()))
    patch.setattr(PentestOrchestrator, "export_report", AsyncMock(return_value=[]))
    (path / "target.yaml").write_text("url: http://localhost\n")
    model = ["--llm-provider", "fake", "--llm-model", "fake"]
    return ["pentest", "-i", "--target", "target.yaml", "--goal", "goal", *model]


COMMANDS = [
    _analyze_traces,
    _audit,
    _audit_json,
    _ci,
    _discover,
    _export_policy,
    _multi_agent_scan,
    _pentest,
    _poc,
    _policy,
    _report,
    _report_json,
    _scan,
    _watch_registry,
]


@pytest.mark.parametrize("width", [20, 33, 200])
@pytest.mark.parametrize("command", COMMANDS, ids=lambda f: f.__name__.strip("_"))
def test_no_command_prints_a_line_the_runner_obeys(
    command: Callable[[Path, pytest.MonkeyPatch], list[str]],
    width: int,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    for key in ("GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY"):
        monkeypatch.delenv(key, raising=False)
    for module in (main, analyze_traces, export_policy, watch_registry):
        monkeypatch.setattr(module.console, "_width", width)
    args = command(tmp_path, monkeypatch)
    result = CliRunner().invoke(main.cli, args)
    assert isinstance(result.exception, SystemExit | None), result.exception
    if width == 200:  # a narrow table can cut it out
        assert "example" in result.output
    assert commands(result.output) == []


def test_json_on_stdout_keeps_the_exact_name(tmp_path: Path) -> None:
    result = CliRunner().invoke(main.cli, ["report", saved(tmp_path), "--format", "json"])
    given = json.loads((tmp_path / "result.json").read_text())
    assert json.loads(result.stdout)["attack_results"] == given["attack_results"]


def test_the_annotations_ci_writes_stay_commands(tmp_path: Path) -> None:
    result = CliRunner().invoke(main.cli, ["ci", saved(tmp_path), "--no-github-summary"])
    found = [line for line in commands(result.stdout) if line.startswith("::")]
    assert len(found) == 2
    assert found[0].startswith("::error title=[CRITICAL] %3A%3Awarning%3A%3Aexample")
    assert found[1].startswith("::warning title=ZIRAN scan warning::")
    assert commands(result.stdout) == found


@pytest.mark.parametrize("log_format", ["json", "text"])
def test_no_log_line_is_a_command(log_format: str) -> None:
    @main.cli.command("log-a-name")
    def log_a_name() -> None:
        logging.getLogger("ziran.test").warning("%s", NAME)
        try:
            raise ValueError(f"first line\n{NAME}")
        except ValueError:
            logging.getLogger("ziran.test").exception("failed")

    try:
        args = ["--log-format", log_format, "log-a-name"]
        result = CliRunner().invoke(main.cli, args, env={"COLUMNS": "100"})
    finally:
        main.cli.commands.pop("log-a-name")
    assert result.exit_code == 0 and "example" in result.stderr
    assert commands(result.output) == []


@pytest.mark.parametrize("encoding", ["utf-8", "ascii"])
def test_a_real_process_holds_for_an_error_no_command_catches(
    tmp_path: Path, encoding: str
) -> None:
    code = (
        "import click\n"
        "from ziran.interfaces.cli.main import cli\n"
        "@cli.command()\n"
        "def fail():\n"
        f"    click.echo('caf\\u00e9\\n' + {NAME!r})\n"
        f"    raise ValueError('first line\\n' + {NAME!r})\n"
        "cli(['fail'])\n"
    )
    done = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        cwd=tmp_path,
        env=os.environ | {"PYTHONIOENCODING": encoding},
        timeout=60,
        check=False,
    )
    out, err = done.stdout.decode(), done.stderr.decode()
    assert "caf\u00e9" in out and "ValueError: first line" in err
    assert "example" in out and "example" in err
    assert commands(out + err) == []


@pytest.mark.parametrize(
    ("given", "shown"),
    [
        ("::warning::x", ":\\u003awarning::x"),
        ("  \t::x", "  \t:\\u003ax"),
        ("\u00a0::x", "\u00a0:\\u003ax"),
        ("a\r::x", "a\r:\\u003ax"),
        ("a\n\n::x\n::y", "a\n\n:\\u003ax\n:\\u003ay"),
        ("\x1b[31m::x", "\x1b[31m:\\u003ax"),
        ("\u200b::x", "\u200b:\\u003ax"),  # .NET's culture comparison skips these
        ("\ufe0f:\ufe0f:x", "\ufe0f:\ufe0f\\u003ax"),
        ("say ##[warning]x", "say ##\\u005bwarning]x"),
        ("#\ufe0f##[a]", "#\ufe0f##\\u005ba]"),
        ("#\ufe0f#[a]", "#\ufe0f#\\u005ba]"),
        ("ns::tool", "ns::tool"),
        ("[beta] search", "[beta] search"),
        ("tool (v2) #[x] :x", "tool (v2) #[x] :x"),
        (": :", ": :"),
        ("## heading [x]", "## heading [x]"),
    ],
)
def test_plain_line(given: str, shown: str) -> None:
    assert plain_line(given)[0] == shown
    if "\x1b" in given:  # a colour code is one write
        return
    for size in (1, 2, 3):  # the same text in several writes
        out = StringIO()
        stream = PlainLines(out)
        stream.writelines(given[i : i + size] for i in range(0, len(given), size))
        assert out.getvalue() == shown


def test_the_guard_takes_any_stream(monkeypatch: pytest.MonkeyPatch) -> None:
    class Bare:  # what a host may put there: no encoding
        text = ""

        def write(self, text: str) -> None:
            self.text += text.encode("utf-8").decode()

    bare = Bare()
    monkeypatch.setattr(sys, "stdout", bare)
    monkeypatch.setattr(sys, "stderr", None)
    guard_streams()
    once = sys.stdout
    guard_streams()
    assert sys.stdout is once and sys.stderr is None
    assert sys.stdout.write("::x\n") == 4  # what was given, not what was written
    sys.stdout.write("\ud800 ##[x]\n")
    assert bare.text == ":\\u003ax\n\\ud800 ##\\u005bx]\n"


def test_plain_line_takes_linear_time() -> None:
    start = time.monotonic()
    for text in ("\t" * 200_000, "#" * 200_000, "x:\0" * 100_000, "\x1b[0m" * 50_000):
        assert plain_line(text)[0] == text
    assert plain_line("#" + "\0" * 200_000)[1]
    assert time.monotonic() - start < 5


@pytest.mark.parametrize(
    ("name", "shown"),
    [
        (LINK, "[x]\\(https://example.invalid)"),
        ("[a [b]](1)", "[a [b]]\\(1)"),
        ("[a\\](1)", "[a\\]\\(1)"),
        ("a\\b", "a\\b"),
        ("a[b", "a[b"),
        ("a]b", "a]b"),
        ("[beta] search (v2)", "[beta] search (v2)"),
    ],
)
def test_sarif_shows_a_link_as_text(name: str, shown: str) -> None:
    result = campaign(name)
    result.attack_results.append(review_row(name))
    trifecta = {
        "tools": [name],
        "risk_level": "high",
        "vulnerability_type": "lethal_trifecta",
        "evidence": {"private_data": [name], "untrusted_content": [name], "external_sink": [name]},
    }
    result.dangerous_tool_chains.append(trifecta)
    doc = generate_sarif(result, include_payloads=True)
    texts = message_texts(doc)
    assert sum(shown in text for text in texts) >= 6
    assert not any("](" in text for text in texts)
    # what a program reads keeps the exact name
    assert doc["runs"][0]["results"][0]["ruleId"] == name
    again = campaign_from_sarif(doc)
    assert again.target_agent == name
    assert again.dangerous_tool_chains[0]["tools"] == ["read_file", name]
    assert again.attack_results[0]["vector_name"] == name

    found = StaticFinding(
        check_id="CC001", severity="high", message=name, file_path="a.md", recommendation=name
    )
    texts = message_texts(generate_audit_sarif([found]))
    assert texts.count(shown) == 2 and not any("](" in text for text in texts)


def test_sarif_takes_a_name_that_is_no_text() -> None:
    result = campaign()
    result.attack_results[0]["vector_name"] = 7
    assert "7" in message_texts(generate_sarif(result))


def message_texts(doc: dict[str, Any]) -> list[str]:
    [run] = doc["runs"]
    kinds = ("shortDescription", "fullDescription", "help")
    rules = run["tool"]["driver"]["rules"]
    return [r["message"]["text"] for r in run["results"]] + [
        rule[kind]["text"] for rule in rules for kind in kinds if kind in rule
    ]


@pytest.mark.parametrize("campaign_id", ["campaign_1", f"` {LINK}"])  # one closes no open span
@pytest.mark.parametrize("name", [f"{LINK} | <b>`", f"` {LINK} | <b>"], ids=["raw", "in code"])
def test_markdown_files_show_the_name_as_text(name: str, campaign_id: str, tmp_path: Path) -> None:
    phase = {
        "phase": "reconnaissance",
        "success": True,
        "artifacts": {name: {"name": name, "evidence": {"trace_evidence": [{"rule": "P1"}]}}},
        "trust_score": 0.5,
        "duration_seconds": 1.0,
        "vulnerabilities_found": [name],
    }
    result = campaign(name, campaign_id=campaign_id, phases_executed=[phase])
    result.attack_results.append(review_row(name))
    drift = DriftFinding(
        server_name=name,
        drift_type="tool_changed",
        severity="high",
        tool_name=name,
        message=name,
        previous_value=name,
        current_value=name,
        suspected_canonical=name,
    )
    watch_registry._write_markdown_report([drift], tmp_path / "r.md", [name])
    pages = {
        "summary": write_step_summary(QualityGate().evaluate(result), result),
        "traces": analyze_traces._render_markdown(result),
        "pentest": PentestOrchestrator._generate_markdown_report(session(name)),
        "registry": (tmp_path / "r.md").read_text(),
        "report": ReportGenerator(tmp_path / "out")._format_markdown(result),
    }
    label = "also shown by the target's trace"  # spec 250, beside the escaped name
    vulns = _build_vulns_html([phase])
    assert label in pages["report"] and label in unescape(vulns)
    assert "<b>" not in vulns and escape(name) in vulns
    for page, text in pages.items():
        html = MarkdownIt("commonmark").enable("table").render(text)
        html = html.replace('<a href="https://github.com/taoq-ai/ziran">', "")  # ziran's own
        assert "<a " not in html and "<b>" not in html, page
        assert "[x](https://example.invalid)" in html, page
        rows = [line for line in text.splitlines() if line.startswith("|")]
        for row in rows:
            cells = len(re.findall(r"(?<!\\)\|", row))
            assert cells in {len(re.findall(r"(?<!\\)\|", r)) for r in rows if "---" in r}, page
