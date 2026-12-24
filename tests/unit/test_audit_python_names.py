"""SA003 on Python: names the code uses count, text does not (spec 229)."""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

import pytest
from click.testing import CliRunner

from ziran.application.static_analysis import python_names
from ziran.application.static_analysis.analyzer import StaticAnalyzer, StaticFinding
from ziran.application.static_analysis.config import DangerousToolCheck, StaticAnalysisConfig
from ziran.interfaces.cli.main import cli

pytestmark = pytest.mark.unit
FIXTURES = Path(__file__).parents[1] / "fixtures" / "audit_noise"


def _sa003(tmp_path: Path, source: str, name: str = "agent.py") -> list[StaticFinding]:
    path = tmp_path / name
    path.write_text(source, encoding="utf-8")
    return [f for f in StaticAnalyzer().analyze_file(path) if f.check_id == "SA003"]


def _lines(tmp_path: Path, source: str) -> list[int | None]:
    return [f.line_number for f in _sa003(tmp_path, source)]


def test_fixtures_report_the_marked_lines_only() -> None:
    """Each line of the fixtures that must stay a finding ends in ``# SA003``."""
    report = StaticAnalyzer().analyze_directory(FIXTURES)
    found = {
        (Path(f.file_path).name, f.line_number): f.severity
        for f in report.findings
        if f.check_id == "SA003"
    }
    marked = {
        (path.name, number): "low" if path.name == "run_checks.py" else "high"
        for path in FIXTURES.rglob("*.py")
        for number, line in enumerate(path.read_text().splitlines(), 1)
        if line.endswith("# SA003")
    }
    assert found == marked
    assert Counter(name for name, _ in found) == {
        "langgraph_agent.py": 4,
        "crewai_agent.py": 3,
        "openai_agents_agent.py": 3,
        "run_checks.py": 1,
    }


@pytest.mark.parametrize(
    "source",
    [
        'GATE = "Terminal"',
        'show("Terminal", ["Terminal"], name="Terminal", kind={"name": "Terminal"})',
        'Runner.run(agent, "Terminal")',
        'cursor.execute("SELECT terminal FROM gates")',
        'tooltip = "Terminal"',
        'text = """\nopen a terminal\nand run eval(x)\n"""',
        "x = 1  # then use bash",
        "import subprocess\nfrom os import system",
        "import subprocess\ndef f(p: subprocess.Popen) -> subprocess.Popen: ...",
        "import subprocess\ntry:\n    g()\nexcept subprocess.CalledProcessError:\n    pass",
        "import subprocess\nout = subprocess.PIPE",
        "from subprocess import PIPE\nout = PIPE",
        "self.terminal = 1",
        'class T(BaseTool):\n    label = "Terminal"',
        'class G(Gate):\n    name = "Terminal"',
        "def f(terminal):\n    return terminal.width + len(terminal)",
        '@tool("Airport Terminal Lookup")\ndef find(): ...',
        'Tool(name="find", description="Terminal")',
    ],
)
def test_text_types_and_bare_imports_do_not_fire(tmp_path: Path, source: str) -> None:
    assert _lines(tmp_path, source) == []


@pytest.mark.parametrize(
    ("source", "line"),
    [
        ("from subprocess import run\nrun(cmd)", 2),
        ("from subprocess import run as r\nr(cmd)", 2),
        ("import subprocess as sp\nsp.run(cmd)", 2),
        ("import urllib.request\nurllib.request.urlopen(u)", 2),
        ("from urllib import request\nrequest.urlopen(u)", 2),
        ("from helpers import go as run_command\nrun_command(cmd)", 2),
        ("from subprocess import *", 1),
        ("def f(run_command):\n    run_command(x)", 2),
        ('print(f"{eval(x)}")', 1),
        ("(\n    Path(p)\n    .unlink()\n)", 3),
        ("async def run_command(): ...", 1),
        ("class BashTool: ...", 1),
        ("t = Tool(func=exec)", 1),
        ("import subprocess\ndo = {'run': subprocess.run}", 2),
        ("import subprocess\nrunner = subprocess.run\nrunner(x)", 2),
        ("Agent(tools=[kit.run_command])", 1),
        ("Agent(tools=[get_kit().run_command])", 1),
        ("from kit import run_command\ndef f(x: Annotated[str, Depends(run_command)]): ...", 2),
        ("run_command = Tool(func=go)", 1),
        ("run_command: BaseTool = Tool(func=go)", 1),
        ("run_command = lambda c: go(c)", 1),
        ('Tool(name="run_command", func=go)', 1),
        ('tool("run_command")(go)', 1),
        ('load_tools(["terminal"])', 1),
        ('client.create(tools=[{"type": "bash_20250124", "name": "bash"}])', 1),
        ('TOOLS = [\n    {"function": {"name": "run_command"}},\n]', 2),
        ('SPEC = {\n    "name": "run_command",\n    "input_schema": {},\n}', 2),
        ('Options(allowed_tools=["Bash"])', 1),
        ('options = {"allowed_tools": ["Bash"]}', 1),
        ('class T(BaseTool):\n    name = "run_command"', 2),
        ('os.execv("/bin/bash", args)', 1),
        ('box.exec_run(["bash", "-c", cmd])', 1),
        ('pty.spawn(f"bash -c {cmd}")', 1),
        ('ssh.exec_command("bash -c " + cmd)', 1),
        ('importlib.import_module("subprocess").run(cmd)', 1),
    ],
)
def test_names_the_code_uses_fire(tmp_path: Path, source: str, line: int) -> None:
    assert _lines(tmp_path, source) == [line]


@pytest.mark.parametrize(
    "source",
    [
        'print "x"\nos.system(cmd)\n',  # Python 2
        "def f(:\n    pass\nos.system(cmd)\n",
        "x = 1\0\nos.system(cmd)\n",
        "x = " + "(" * 5000 + ")" * 5000 + "\nos.system(cmd)\n",
        "x = " + "-" * 200_000 + "1\nos.system(cmd)\n",
        "x = a" + ".b" * 50_000 + "\nos.system(cmd)\n",
        "#" * python_names.MAX_SOURCE + "\nos.system(cmd)\n",
    ],
    ids=["python2", "syntax", "null", "parentheses", "unary", "chain", "large"],
)
def test_a_file_that_is_not_parsed_is_read_as_text(tmp_path: Path, source: str) -> None:
    rows = _sa003(tmp_path, source)
    assert [(f.severity, "found in the text" in f.message) for f in rows] == [("high", True)]


def test_an_alias_cannot_fill_the_memory(tmp_path: Path) -> None:
    source = f"import {'a' * 300_000} as x, subprocess\n" + "x()\n" * 1000
    assert _lines(tmp_path, source) == [1]  # read as text, so the import counts


def test_long_chains_are_parsed_without_recursion(tmp_path: Path) -> None:
    assert _lines(tmp_path, "x = a" + ".b" * 500 + "\neval(x)") == [2]


def test_lines_are_numbered_as_python_does(tmp_path: Path) -> None:
    rows = _sa003(tmp_path, "\ufeffx = 1\n\f\neval(x)\n")
    assert [(f.line_number, f.context) for f in rows] == [(3, "eval(x)")]
    assert "found in the text" not in rows[0].message


@pytest.mark.filterwarnings("error")
def test_a_warning_about_the_source_does_not_stop_the_parser(tmp_path: Path) -> None:
    (row,) = _sa003(tmp_path, "x = '\\d'\neval(x)\n")
    assert "found in the text" not in row.message


def test_a_file_that_is_not_python_is_read_as_text(tmp_path: Path) -> None:
    (row,) = _sa003(tmp_path, "Terminal", name="notes.txt")
    assert "found in the text" not in row.message


def test_an_own_pattern_still_searches_each_line(tmp_path: Path) -> None:
    own = StaticAnalysisConfig(
        dangerous_tool_checks=[
            DangerousToolCheck(pattern=r"shell\s*=\s*True", description="Shell"),
            DangerousToolCheck(pattern="Terminal", description="Name", match="name"),
        ]
    )
    path = tmp_path / "test_agent.py"
    path.write_text('go(cmd, shell=True)\nx = "shell=True"\ny = "Terminal"\nTerminal()\n')
    for analyzer in (
        StaticAnalyzer(own),
        StaticAnalyzer(StaticAnalysisConfig.default().merge(own)),
    ):
        rows = analyzer.analyze_directory(tmp_path).findings
        assert [(f.line_number, f.severity) for f in rows] == [
            (1, "high"),
            (2, "high"),
            (4, "low"),
        ]


@pytest.mark.parametrize(
    ("name", "severity"),
    [
        ("tests/helper.py", "low"),
        ("pkg/test/helper.py", "low"),
        ("test_x.py", "low"),
        ("x_test.py", "low"),
        ("conftest.py", "low"),
        ("agent.py", "high"),
        ("testing/latest.py", "high"),
    ],
)
def test_test_code_is_low_and_never_silent(tmp_path: Path, name: str, severity: str) -> None:
    root = tmp_path / "tests" / "project"  # a folder above the scanned one does not count
    path = root / name
    path.parent.mkdir(parents=True)
    path.write_text("eval(x)\n")
    (row,) = StaticAnalyzer().analyze_directory(root).findings
    assert (row.severity, "in test code" in row.message) == (severity, severity == "low")


def _audit(*args: str) -> tuple[int, list[dict[str, object]]]:
    result = CliRunner().invoke(cli, ["audit", *args, "--format", "json"])
    return result.exit_code, json.loads(result.stdout)["findings"]


def test_audit_of_a_terminal_in_text_is_clean(tmp_path: Path) -> None:
    path = tmp_path / "demo_data.py"
    path.write_text('FLIGHT = {"gate": "A3", "terminal": "Terminal"}\n')
    assert _audit(str(path), "--severity", "low") == (0, [])
    path.write_text("import os\nos.system(cmd)\n")
    code, rows = _audit(str(path), "--severity", "high")
    assert (code, [r["rule"] for r in rows]) == (1, ["SA003"])


def test_a_file_the_user_names_and_a_skills_scripts_stay_high(tmp_path: Path) -> None:
    script = tmp_path / "skills" / "s" / "tests" / "test_run.py"
    script.parent.mkdir(parents=True)
    script.write_text("eval(x)\n")
    (tmp_path / "skills" / "s" / "SKILL.md").write_text("---\nname: s\ndescription: d\n---\n")
    for target in (script, tmp_path):
        rows = _audit(str(target))[1]
        assert [r["severity"] for r in rows if r["rule"] == "SA003"] == ["high"]


def test_a_baseline_gives_no_new_rows_for_python(tmp_path: Path) -> None:
    """A baseline holds no Python finding, so it neither accepts nor adds one."""
    (tmp_path / "agents").mkdir()
    (tmp_path / "agents" / "a.md").write_text("---\nname: a\ndescription: d\ntools: Bash\n---\n")
    (tmp_path / "agent.py").write_text('import os\nos.system(cmd)\nx = "Terminal"\n')
    baseline = tmp_path / "baseline.json"
    baseline.write_text(
        '{"version": 1, "agents": {"a": {"tools": ["Bash"], "chains": [{"tools": ["Bash"],'
        ' "vulnerability_type": "unrestricted_execution", "severity": "high"}]}}}'
    )
    rows = _audit(str(tmp_path), "--baseline", str(baseline))[1]
    assert [(r["rule"], r["line"]) for r in rows if str(r["file"]).endswith(".py")] == [
        ("SA003", 2)
    ]
    assert not [r for r in rows if re.match("BL", str(r["rule"]))]
