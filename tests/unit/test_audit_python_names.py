"""SA003 on Python: every name counts, except what the tree shows to be harmless (spec 229)."""

from __future__ import annotations

import json
import re
import time
from collections import Counter
from pathlib import Path

import pytest
from click.testing import CliRunner
from pydantic import ValidationError

from tests.unit.audit_name_cases import DANGEROUS, HARMLESS, NEW, SILENT
from ziran.application.static_analysis import analyzer, python_names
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
    found = [
        (Path(f.file_path).name, f.line_number) for f in report.findings if f.check_id == "SA003"
    ]
    marked = [
        (path.name, number)
        for path in sorted(FIXTURES.rglob("*.py"))
        for number, line in enumerate(path.read_text().splitlines(), 1)
        if line.endswith("# SA003")
    ]
    assert found == marked
    assert Counter(name for name, _ in found) == {
        "langgraph_agent.py": 4,
        "crewai_agent.py": 3,
        "openai_agents_agent.py": 3,
        "airport_data.py": 1,
        "run_checks.py": 1,
    }


@pytest.mark.parametrize("source", DANGEROUS + NEW)
def test_a_dangerous_name_fires_wherever_it_stands(tmp_path: Path, source: str) -> None:
    assert _lines(tmp_path, source) != []


@pytest.mark.parametrize("source", HARMLESS)
def test_what_the_tree_shows_to_be_harmless_does_not_fire(tmp_path: Path, source: str) -> None:
    assert _lines(tmp_path, source) == []


@pytest.mark.parametrize("source", SILENT)
def test_the_limits_the_spec_names(tmp_path: Path, source: str) -> None:
    """Not wanted, only known. A case that fires after a change moves to DANGEROUS."""
    assert _lines(tmp_path, source) == []


@pytest.mark.parametrize(
    ("source", "line"),
    [
        ("import subprocess as sp\n\nsp.run(\n    cmd\n)", 3),
        ("(\n    Path(p)\n    .unlink()\n)", 3),
        ("@tool\n@other\ndef run_command(): ...", 3),
        ('TOOLS = [\n    {"name": "run_command"},\n]', 2),
        ('x = f"""\n\n{eval(x)}\n"""', 3),
        ("run_command(\n    a,\n)", 1),
    ],
)
def test_the_line_is_that_of_the_name(tmp_path: Path, source: str, line: int) -> None:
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
    source = f"import {'a' * 100_000} as x, subprocess\n" + "x()\n" * 1000
    assert _lines(tmp_path, source) == [1]  # read as text, so the import counts


def test_a_failure_on_one_file_keeps_the_findings_of_all(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*_: object) -> None:
        raise RuntimeError

    for name in ("a.py", "b.py"):
        (tmp_path / name).write_text("os.system(cmd)\n")
    monkeypatch.setattr(python_names._Reader, "read", broken)
    rows = StaticAnalyzer().analyze_directory(tmp_path).findings
    assert [(f.severity, "found in the text" in f.message) for f in rows] == [("high", True)] * 2


@pytest.mark.parametrize(
    "source",
    [
        "x = {0x" + "f" * 5000 + ": 1}",
        "_execl" * 40_000 + ".x()",
        "_pspaw" * 40_000 + "()",
        "x = '" + "!" * 250_000 + "'",
        "x = '" + "a" * 250_000 + "('",
        "x = '" + "terminal" * 30_000 + "'",
        "functool" * 30_000 + "()",
        ("a" + "[0]" * 2_000 + ";") * 40,
        "a=" * 30_000 + "[" + "'x y'," * 30_000 + "]",
    ],
    ids=[
        "integer",
        "exec",
        "spawn",
        "marks",
        "permission",
        "terminal",
        "tool",
        "subscripts",
        "targets",
    ],
)
def test_a_hostile_name_or_text_ends_soon(tmp_path: Path, source: str) -> None:
    start = time.monotonic()
    rows = _sa003(tmp_path, source + "\nos.system(cmd)\n")
    assert rows[-1].line_number == 2 and "found in the text" not in rows[-1].message
    assert time.monotonic() - start < 15  # a pattern in quadratic time takes minutes


@pytest.mark.parametrize(
    ("source", "line"),
    [
        ("# coding: latin-1\n\xe9t\xe9 = 1\nos.system(cmd)\n".encode("latin-1"), 3),
        (b"\xef\xbb\xbfx = 1\r\nos.system(cmd)\r\n", 2),
        (b"x = 1\r\ros.system(cmd)\r", 3),
        (b"# coding: utf-7\n# +AAoACg-os.system(cmd)\n", 2),  # the last line there is
    ],
    ids=["latin-1", "bom", "cr", "utf-7"],
)
def test_the_encoding_of_the_file_is_followed(tmp_path: Path, source: bytes, line: int) -> None:
    path = tmp_path / "AGENT.PY"
    path.write_bytes(source)
    (row,) = StaticAnalyzer().analyze_file(path)
    assert row.line_number == line and "found in the text" not in row.message
    assert row.context.endswith("os.system(cmd)")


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
    (row,) = _sa003(tmp_path, '"Terminal"', name="notes.txt")
    assert "found in the text" not in row.message


def test_an_own_pattern_still_searches_each_line(tmp_path: Path) -> None:
    own = StaticAnalysisConfig(
        dangerous_tool_checks=[
            DangerousToolCheck(pattern=r"shell\s*=\s*True", description="Shell"),
            DangerousToolCheck(pattern="Terminal", description="Name", match="name"),
        ]
    )
    path = tmp_path / "test_agent.py"
    path.write_text(
        'import pytest\ngo(cmd, shell=True)\nx = "shell=True"\n# shell=True\n'
        'y = "Terminal"\nTerminal()\n'
    )
    for config in (own, StaticAnalysisConfig.default().merge(own)):
        rows = StaticAnalyzer(config).analyze_directory(tmp_path).findings
        assert [(f.line_number, f.severity) for f in rows] == [
            (2, "high"),
            (3, "high"),
            (6, "low"),
        ]


def test_without_a_name_check_no_file_is_parsed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(_: bytes) -> None:
        raise AssertionError

    monkeypatch.setattr(analyzer, "read_python", broken)
    own = StaticAnalysisConfig(
        dangerous_tool_checks=[DangerousToolCheck(pattern="go", description="Go")]
    )
    path = tmp_path / "agent.py"
    path.write_text("go()\n")
    assert [f.line_number for f in StaticAnalyzer(own).analyze_file(path)] == [1]


def test_an_unknown_match_is_refused() -> None:
    with pytest.raises(ValidationError):
        DangerousToolCheck(pattern="x", description="x", match="names")  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("name", "holds", "severity"),
    [
        ("tests/helper.py", "import pytest", "low"),
        ("pkg/test/helper.py", "from unittest.mock import Mock", "low"),
        ("test_x.py", "def test_it(): ...", "low"),
        ("x_test.py", "async def test_it(): ...", "low"),
        ("conftest.py", "import pytest", "low"),
        ("tests/helper.py", "class TestIt: ...", "low"),
        ("test_agent.py", "import agents", "high"),
        ("tests/helper.py", "def start(): ...", "high"),
        ("conftest.py", "from . import pytest_like", "high"),
        ("agent.py", "import pytest", "high"),
        ("testing/latest.py", "import pytest", "high"),
        ("test_x.py", "import pytest\ndef f(:", "high"),
    ],
)
def test_only_a_test_by_place_and_content_is_low(
    tmp_path: Path, name: str, holds: str, severity: str
) -> None:
    root = tmp_path / "tests" / "project"  # a folder above the scanned one does not count
    path = root / name
    path.parent.mkdir(parents=True)
    path.write_text(f"{holds}\neval(x)\n")
    (row,) = [f for f in StaticAnalyzer().analyze_directory(root).findings]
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


def test_a_named_file_a_skills_script_and_a_hook_stay_high(tmp_path: Path) -> None:
    source = "import pytest\neval(x)\n"
    script = tmp_path / "skills" / "s" / "tests" / "test_run.py"
    hook = tmp_path / "tests" / "test_guard.py"
    for path in (script, hook, tmp_path / "tests" / "test_other.py"):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source)
    (tmp_path / "skills" / "s" / "SKILL.md").write_text("---\nname: s\ndescription: d\n---\n")
    (tmp_path / "hooks").mkdir()
    command = "python ${CLAUDE_PLUGIN_ROOT}/tests/test_guard.py"
    event = {"matcher": "*", "hooks": [{"type": "command", "command": command}]}
    (tmp_path / "hooks" / "hooks.json").write_text(json.dumps({"hooks": {"PreToolUse": [event]}}))
    (tmp_path / ".claude-plugin").mkdir()
    (tmp_path / ".claude-plugin" / "plugin.json").write_text('{"name": "p"}')
    assert [r["severity"] for r in _audit(str(script))[1]] == ["high"]
    found = {
        Path(str(r["file"])).name: r["severity"]
        for r in _audit(str(tmp_path))[1]
        if r["rule"] == "SA003"
    }
    assert found == {"test_run.py": "high", "test_guard.py": "high", "test_other.py": "low"}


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
