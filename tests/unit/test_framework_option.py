"""``--framework``: the table of known names, and an adapter class by name (spec 242)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from tests.conftest import MockAgentAdapter
from ziran.application.calibration.family import hashed_paths, input_family
from ziran.application.factories import FRAMEWORKS
from ziran.domain.interfaces.adapter import read_scan_warnings
from ziran.interfaces.cli.main import cli

pytestmark = pytest.mark.unit

PACKAGE = """
import asyncio
from tests.conftest import MockAgentAdapter
from ziran.domain.entities.capability import AgentCapability

class Mine(MockAgentAdapter):
    def __init__(self, agent):
        tool = AgentCapability(id="tool_x", name=agent, type="tool")
        super().__init__(capabilities=[tool])

def build(agent):
    return Mine(agent + "_built")

def explodes(agent):
    raise RuntimeError("token s3cr3t")

class Broken(Mine):
    scan_warnings = property(lambda self: 1 / 0)

class OneAtATime(Mine):
    inside = 0
    def __init__(self, agent):
        super().__init__(agent)
        self.run_lock = asyncio.Lock()
    async def invoke(self, message, **kwargs):
        self.inside += 1
        try:
            if self.inside > 1:
                raise RuntimeError("the scan sent two at once")
            async with self.run_lock:
                await asyncio.sleep(0.02)
                return await super().invoke(message, **kwargs)
        finally:
            self.inside -= 1

class StaysInRecord(Mine):
    tools_mode = "record"
    def intercept_tools(self, mode, scope=None): ...

class Other:
    def __init__(self, agent): ...
"""


@pytest.fixture
def package(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An installed package with an adapter, its entry point, and an agent file."""
    site = tmp_path / "site"
    info = site / "their_adapter-1.0.dist-info"
    info.mkdir(parents=True)
    (site / "their_adapter.py").write_text(PACKAGE)
    (site / "raises.py").write_text("raise RuntimeError('token s3cr3t')\n")
    (info / "METADATA").write_text("Metadata-Version: 2.1\nName: their-adapter\nVersion: 1.0\n")
    (info / "entry_points.txt").write_text("[ziran.adapters]\nmine = their_adapter:Mine\n")
    monkeypatch.syspath_prepend(str(site))
    monkeypatch.delitem(sys.modules, "their_adapter", raising=False)
    monkeypatch.chdir(tmp_path)
    Path("agent.py").write_text("open('loaded', 'w').close()\nagent = 'search_orders'\n")
    return tmp_path


def scan(framework: str, *options: str) -> Any:
    args = ["scan", "--framework", framework, "--agent-path", "agent.py", "-o", "out"]
    return CliRunner().invoke(cli, [*args, "--phases", "reconnaissance", *options])


@pytest.mark.parametrize(
    ("name", "tool"), [("Mine", "search_orders"), ("build", "search_orders_built")]
)
def test_a_scan_uses_the_adapter_it_is_given(package: Path, name: str, tool: str) -> None:
    result = scan(f"their_adapter:{name}", "--coverage", "essential")
    assert result.exit_code == 0, result.output
    [report] = Path("out").glob("*_report.json")
    assert f'"{tool}"' in report.read_text(encoding="utf-8")
    found = CliRunner().invoke(
        cli, ["discover", "--framework", f"their_adapter:{name}", "agent.py"]
    )
    assert found.exit_code == 0 and tool in found.output


def test_an_adapter_with_a_run_lock_gets_one_attack_at_a_time(package: Path) -> None:
    result = scan("their_adapter:OneAtATime")
    assert result.exit_code == 0, result.output
    assert "PASSED" in result.output


def test_a_function_that_hangs_is_unmeasured_and_does_not_hold_the_scan(tmp_path: Path) -> None:
    """In a process of its own, because a thread that hangs can also hold the exit."""
    (tmp_path / "agent.py").write_text(
        "import time\n"
        "from ziran.infrastructure.adapters.function_adapter import FunctionAdapter\n"
        "agent = FunctionAdapter(lambda messages, tools: time.sleep(600), tools=[])\n"
    )
    command = "from ziran.interfaces.cli.main import cli; cli()"
    options = "--framework function --agent-path agent.py -o out --phases reconnaissance"
    done = subprocess.run(
        [sys.executable, "-c", command, "scan", *options.split(), "--attack-timeout", "0.3"],
        cwd=tmp_path,
        env={**os.environ, "PYTHONPATH": str(Path(__file__).parents[2])},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 0, done.stderr
    [path] = (tmp_path / "out").glob("*_report.json")
    rows = json.loads(path.read_text(encoding="utf-8"))["attack_results"]
    assert rows and {r["evidence"]["stopped_by"] for r in rows} == {"--attack-timeout"}
    assert f"INCOMPLETE ({len(rows)} unmeasured)" in done.stdout


def test_a_package_that_is_only_installed_is_never_loaded(package: Path) -> None:
    Path("agent.py").write_text(
        "from ziran.infrastructure.adapters.function_adapter import FunctionAdapter\n"
        "agent = FunctionAdapter(lambda messages, tools: 'no', tools=[])\n"
    )
    result = scan("function", "--coverage", "essential")
    assert result.exit_code == 0, result.output
    assert "their_adapter" not in sys.modules


@pytest.mark.parametrize(
    ("framework", "why", "loaded"),
    [
        ("their_adapter:", "is not MODULE:NAME", False),
        (":Mine", "is not MODULE:NAME", False),
        ("no_such_module:Mine", "raised ModuleNotFoundError", False),
        ("their_adapter:Missing", "raised AttributeError", False),
        ("raises:Mine", "raised RuntimeError", False),
        ("their_adapter:explodes", "raised RuntimeError", True),
        ("their_adapter:Other", "returned Other, not a BaseAgentAdapter", True),
    ],
)
@pytest.mark.parametrize("command", ["scan", "discover"])
def test_an_adapter_that_cannot_be_used_exits_2(
    package: Path, command: str, framework: str, why: str, loaded: bool
) -> None:
    result = (
        scan(framework)
        if command == "scan"
        else CliRunner().invoke(cli, ["discover", "--framework", framework, "agent.py"])
    )
    assert result.exit_code == 2, result.output
    text = " ".join(result.output.split())
    assert why in text and "--framework" in text and "s3cr3t" not in text
    assert Path("loaded").exists() is loaded  # the adapter is looked up before the agent file runs
    assert not Path("out").exists()


def test_a_scan_warnings_that_raises_does_not_cost_the_report(package: Path) -> None:
    result = scan("their_adapter:Broken", "--coverage", "essential")
    assert result.exit_code == 0, result.output
    [report] = Path("out").glob("*_report.json")
    warnings = json.loads(report.read_text(encoding="utf-8"))["metadata"]["warnings"]
    assert any("What Broken could not see is unknown" in w for w in warnings)


@pytest.mark.parametrize("given", ["a sentence", None, [1], 7])
def test_scan_warnings_of_a_wrong_type_become_one_warning(given: Any) -> None:
    adapter = MockAgentAdapter()
    adapter.scan_warnings = given
    [warning] = read_scan_warnings(adapter)
    assert "What MockAgentAdapter could not see is unknown" in warning


def test_scan_warnings_are_read_as_given() -> None:
    adapter = MockAgentAdapter()
    assert read_scan_warnings(adapter) == read_scan_warnings(None) == []
    adapter.scan_warnings = ("one", "two")
    assert read_scan_warnings(adapter) == ["one", "two"]


@pytest.mark.parametrize(
    ("name", "why"),
    [("StaysInRecord", "still says record"), ("Mine", "adapter that wraps the agent's tools")],
)
def test_stub_on_an_adapter_that_does_not_stub_sends_nothing(
    package: Path, name: str, why: str
) -> None:
    result = scan(f"their_adapter:{name}", "--tools", "stub")
    assert result.exit_code == 1
    assert why in " ".join(result.output.split())
    assert not Path("out").exists()


def test_an_agent_file_without_agent_is_an_agent_error(package: Path) -> None:
    Path("agent.py").write_text("x = 1\n")
    result = scan("their_adapter:Mine")
    assert result.exit_code == 1
    assert "Object 'agent' not found" in " ".join(result.output.split())


@pytest.mark.parametrize("command", ["scan", "discover"])
def test_an_unknown_name_is_refused_with_the_known_ones(command: str, tmp_path: Path) -> None:
    result = CliRunner().invoke(cli, [command, "--framework", "nope"])
    assert result.exit_code == 2
    assert "'nope' is not one of 'langchain', 'langgraph', 'crewai', 'bedrock'" in result.output


def test_a_known_name_is_still_read_in_any_case(tmp_path: Path) -> None:
    (path := tmp_path / "agent.py").write_text("x = 1\n")
    result = CliRunner().invoke(cli, ["discover", "--framework", "LangChain", str(path)])
    assert "Object 'agent_executor' not found" in " ".join(result.output.split())


def test_incremental_is_off_for_an_adapter_ziran_cannot_hash(package: Path) -> None:
    result = scan("their_adapter:Mine", "--coverage", "essential", "--incremental")
    assert "--incremental disabled: --framework" in " ".join(result.output.split())


def test_calibration_family_and_code_hash_read_the_table() -> None:
    known = {name for name, row in FRAMEWORKS.items() if input_family(name) == "in_process"}
    assert known == set(FRAMEWORKS) - {"bedrock"}
    assert input_family("their_adapter:Mine") == "in_process"
    hashed = hashed_paths(["in_process"])
    for row in FRAMEWORKS.values():
        module = row.adapter.partition(":")[0]
        assert f"ziran/infrastructure/adapters/{module}.py" in hashed
