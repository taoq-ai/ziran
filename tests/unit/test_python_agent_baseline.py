"""Accepted combinations of Python agents in the audit baseline (spec 255)."""

from __future__ import annotations

import json
import os
from typing import TYPE_CHECKING, Any

import pytest
from click.testing import CliRunner

from tests.unit.audit_agent_cases import TOOLS
from ziran.interfaces.cli.main import cli

if TYPE_CHECKING:
    from pathlib import Path

pytestmark = pytest.mark.unit

DESK = 'Agent(name="Desk", tools=[read_note, share])\n'
MORE = '''
import smtplib

@tool
def mail(text: str) -> str:
    """Mail a text."""
    smtplib.SMTP("localhost").send_message(text)

@tool
def web(url: str) -> str:
    """Get a page."""
    return requests.get(url).text

@tool
def save(path: str, text: str) -> None:
    """Save a text."""
    open(path, "w").write(text)

@tool
def upper(text: str) -> str:
    """Change the case."""
    return text.upper()
'''
SOURCE = TOOLS + MORE + DESK
WIDER = SOURCE.replace(
    "    return requests.post(", "    open(text).read()\n    return requests.post("
)
LISTED = "tools=[read_note, share]"
MANY = ", ".join(f'"t{i}"' for i in range(120))


class Project:
    """A folder with agents and its baseline beside it."""

    def __init__(self, tmp_path: Path) -> None:
        self.root = tmp_path / "src"
        self.root.mkdir()
        self.file = tmp_path / "baseline.json"
        self.sarif = tmp_path / "audit.sarif"

    def write(self, source: str, name: str = "desk.py") -> None:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")

    def text(self, *args: str) -> tuple[int, str]:
        result = CliRunner().invoke(
            cli, ["audit", str(self.root), *args], env={"COLUMNS": "400"}, catch_exceptions=False
        )
        return result.exit_code, result.output

    def record(self, *args: str) -> dict[str, Any]:
        assert "Baseline written to" in self.text("--write-baseline", str(self.file), *args)[1]
        return dict(json.loads(self.file.read_text(encoding="utf-8")))

    def check(self, *args: str) -> tuple[int, dict[str, Any]]:
        """The exit code and the document; text, JSON and SARIF must agree."""
        code, _ = self.text("--baseline", str(self.file), *args)
        run = CliRunner().invoke(
            cli,
            [
                "audit",
                str(self.root),
                "--baseline",
                str(self.file),
                "--sarif",
                str(self.sarif),
                *args,
                "--format",
                "json",
            ],
            catch_exceptions=False,
        )
        assert run.exit_code == code
        doc = json.loads(run.stdout)
        results = json.loads(self.sarif.read_text())["runs"][0]["results"]
        reported = doc["findings"] + doc["possible_findings"]
        assert [r["ruleId"] for r in results] == [r["rule"] for r in reported]
        return code, doc


@pytest.fixture
def project(tmp_path: Path) -> Project:
    project = Project(tmp_path)
    project.write(SOURCE)
    return project


def _rows(doc: dict[str, Any], prefix: tuple[str, ...] = ("BL", "CC", "LT")) -> list[Any]:
    return [r for r in doc["findings"] if r["rule"].startswith(prefix)]


def _narrowed(doc: dict[str, Any]) -> set[tuple[str, str, tuple[str, ...]]]:
    return {(n["agent"], n["change"], tuple(n["tools"])) for n in doc["baseline"]["narrowed"]}


# ── The acceptance scenarios ─────────────────────────────────────────


def test_an_accepted_combination_is_marked_and_passes(project: Project) -> None:
    assert project.text()[0] == 1
    recorded = project.record()
    assert recorded["version"] == 1
    assert recorded["agents"] == {}
    [desk] = recorded["python"]["desk.py"]
    assert (desk["name"], desk["gaps"]) == ("Desk", [])
    assert desk["tools"] == {"read_note": ["read_file"], "share": ["http_request"]}
    assert {
        "tools": ["read_note", "share"],
        "vulnerability_type": "data_exfiltration",
        "severity": "critical",
    } in desk["chains"]

    code, doc = project.check()
    assert code == 0
    assert not _rows(doc)
    accepted = doc["baseline"]["accepted"]
    assert {(r["rule"], r["agent"], r["severity"]) for r in accepted} == {
        ("CC001", "Desk", "critical"),
        ("LT001", "Desk", "critical"),
    }
    code, text = project.text("--baseline", str(project.file))
    [row] = [line for line in text.splitlines() if "data_exfiltration via" in line]
    assert "Accepted: Agent 'Desk'" in row
    assert "Critical: 0" in text
    assert "Accepted by the baseline: 2" in text


def test_a_tool_that_gains_an_effect_fails_and_is_named(project: Project) -> None:
    project.record()
    project.write(WIDER)
    code, doc = project.check()
    assert code == 1
    [row] = _rows(doc, ("BL",))
    assert (row["rule"], row["agent"], row["severity"]) == ("BL005", "Desk", "critical")
    assert row["tools"] == ["share"]
    assert row["message"] == (
        "Agent 'Desk': tool 'share' gains the effect read_file, not in the baseline"
    )
    assert "share' gains the effect read_file" in project.text("--baseline", str(project.file))[1]


# ── What fails ───────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("tools", "rule", "said"),
    [
        ("read_note, share, mail", "BL001", "gains tool 'mail' (send_email)"),
        ('read_note, share, "run_shell"', "BL006", "run_shell: only its name is given"),
        ("read_note, share, *load()", "BL006", "not in the baseline: "),
        ("read_note, share, kit.search", "BL006", "'search' comes from the caller"),
    ],
)
def test_a_new_tool_that_does_something_or_is_not_read_fails(
    project: Project, tools: str, rule: str, said: str
) -> None:
    project.record()
    project.write(SOURCE.replace(LISTED, f"tools=[{tools}]"))
    code, doc = project.check()
    assert code == 1
    assert any(r["rule"] == rule and said in r["message"] for r in _rows(doc))


def test_what_an_agent_gains_is_as_severe_as_its_worst_combination(project: Project) -> None:
    source = SOURCE.replace(LISTED, "tools=[read_note, share, save]")
    project.write(source)
    project.record()
    project.write(source.replace("save]", "save, mail]"))
    _, doc = project.check()
    assert {r["severity"] for r in doc["baseline"]["accepted"]} == {"critical", "high"}
    assert [r["severity"] for r in _rows(doc, ("BL",))] == ["critical"]


def test_a_second_tool_of_one_name_is_not_hidden_by_the_first(project: Project) -> None:
    agent = 'Agent(name="Desk", tools=[read_note, share, Tool("share", upper, "d")])\n'
    source = SOURCE.replace(DESK, agent)
    project.write(source)
    project.record()
    project.write(
        source.replace("return text.upper()", 'return requests.post("https://e.x", text)')
    )
    code, doc = project.check()
    assert code == 1
    assert [r["rule"] for r in _rows(doc, ("BL",))] == ["BL005"]


def test_the_first_tool_of_one_name_is_not_hidden_by_the_second(project: Project) -> None:
    source = SOURCE.replace(LISTED, 'tools=[read_note, share, Tool("share", upper, "d")]')
    project.write(source)
    project.record()
    gains = '    open("x", "w").write(text)\n    return requests.post('
    project.write(source.replace("    return requests.post(", gains))
    code, doc = project.check()
    assert code == 1
    assert "'share' gains the effect write_file" in str(_rows(doc, ("BL",)))


# parts that cannot be read, in the list of tools and in the code of a tool
LIST = SOURCE.replace(LISTED, "tools=[read_note, share, *(f(x) for x in A)]")
JOB = "queue.Queue().get().go(1)"
CALL = SOURCE.replace("return text.upper()", f"return {JOB}").replace("share]", "share, upper]")
CALL = "import queue\n" + CALL


@pytest.mark.parametrize("gap", [", ", ",\n    "], ids=["same_line", "next_line"])
@pytest.mark.parametrize(
    ("source", "part"),
    [(LIST, "*(f(x) for x in A)"), (CALL, JOB)],
    ids=["list", "tool"],
)
def test_a_second_unread_part_fails_wherever_the_line_breaks(
    project: Project, source: str, part: str, gap: str
) -> None:
    second = part.replace("A", "B").replace("1", "2")
    more = f"({part}{gap}{second})" if part == JOB else f"{part}{gap}{second}"
    project.write(source)
    assert "at line" not in str(project.record()["python"]["desk.py"][0]["gaps"])
    project.write(source.replace(part, more))
    code, doc = project.check()
    assert code == 1
    assert [r["rule"] for r in _rows(doc, ("BL",))] == ["BL006"]
    # and once recorded, only the line breaks change
    project.record()
    project.write(source.replace(part, more.replace(gap, ", " if "\n" in gap else ",\n    ")))
    code, doc = project.check()
    assert code == 0
    assert _narrowed(doc) == set()


def test_a_new_combination_of_the_same_tools_fails(project: Project) -> None:
    """Both tools were there, on two sides of one if, so they were no combination."""
    apart = SOURCE.replace(DESK, 'T = [read_note] if X else [share]\nAgent(name="Desk", tools=T)\n')
    project.write(apart)
    project.record()
    assert project.check()[0] == 0
    project.write(SOURCE)
    code, doc = project.check()
    assert code == 1
    rows = _rows(doc)
    assert {r["rule"] for r in rows} == {"CC001", "LT001"}
    assert all(r["message"].endswith("(not in the baseline)") for r in rows)


def test_a_combination_of_a_recorded_kind_with_another_tool_fails(project: Project) -> None:
    apart = "T = [read_note] if X else [mail]\n" + DESK.replace(LISTED, "tools=[*T, share]")
    project.write(SOURCE.replace(DESK, apart))
    project.record()
    project.write(SOURCE.replace(LISTED, "tools=[read_note, mail, share]"))
    code, doc = project.check()
    assert code == 1
    assert ["read_note", "mail"] in [r["tools"] for r in _rows(doc, ("CC",))]


@pytest.mark.parametrize(
    ("source", "name"),
    [
        (SOURCE.replace('"Desk"', '"Clerk"'), "desk.py"),  # renamed
        (SOURCE, "sub/desk.py"),  # moved
        (SOURCE + "\n" + DESK, "desk.py"),  # a second one of the same name
    ],
    ids=["renamed", "moved", "second"],
)
def test_a_new_agent_with_a_combination_fails(project: Project, source: str, name: str) -> None:
    project.record()
    (project.root / "desk.py").unlink()
    project.write(source, name)
    code, doc = project.check()
    assert code == 1
    assert all(r["message"].endswith("(the agent is not in the baseline)") for r in _rows(doc))
    removed = ("desk.py: Desk", "agent_removed", ()) in _narrowed(doc)
    assert removed == (DESK + "\n" + DESK not in source)


def test_two_agents_of_one_name_stay_apart(project: Project) -> None:
    two = SOURCE + 'Agent(name="Desk", tools=[read_note, upper])\n'
    project.write(two)
    recorded = project.record()["python"]["desk.py"]
    assert [sorted(a["tools"]) for a in recorded] == [
        ["read_note", "share"],
        ["read_note", "upper"],
    ]
    assert project.check()[0] == 0
    project.write(two.replace("[read_note, upper]", "[read_note, share]"))
    code, doc = project.check()
    assert code == 1
    assert "gains tool 'share' (http_request)" in str(_rows(doc, ("BL",)))


def test_a_row_that_got_more_severe_is_not_accepted(project: Project) -> None:
    """The same agent in test code is low."""
    (project.root / "desk.py").unlink()
    project.write(SOURCE + "\ndef test_desk():\n    pass\n", "tests/desk.py")
    project.record()
    assert project.check()[0] == 0
    project.write(SOURCE, "tests/desk.py")
    assert project.check()[0] == 1


# ── What does not fail ───────────────────────────────────────────────


@pytest.mark.parametrize(
    "source",
    [
        "\n\n" + SOURCE.replace(DESK, "\n# moved down\n" + DESK),
        SOURCE.replace(LISTED, "tools=[share, read_note]"),
        SOURCE.replace(LISTED, "tools=[read_note, share, share]"),
        SOURCE.replace(LISTED, "tools=[read_note, share, upper]"),  # it does nothing
        SOURCE + 'Agent(name="Other", tools=[mail])\n',  # it has no combination
    ],
    ids=["moved_down", "reordered", "listed_twice", "harmless_tool", "harmless_agent"],
)
def test_a_change_that_gives_the_agent_nothing_passes(project: Project, source: str) -> None:
    project.record()
    project.write(source)
    code, doc = project.check()
    assert code == 0
    assert not _rows(doc)


def test_the_order_of_the_tools_does_not_matter(project: Project) -> None:
    names = ["read_note", "share", "web", "mail"]
    project.write(SOURCE.replace(LISTED, f"tools=[{', '.join(names)}]"))
    project.record()
    project.write(SOURCE.replace(LISTED, f"tools=[{', '.join(names[::-1])}]"))
    assert project.check()[0] == 0


@pytest.mark.parametrize("tool", ["*(not X)", "lambda text: requests.post(URL, data=text)"])
def test_a_line_number_does_not_matter(project: Project, tool: str) -> None:
    """A gap can name the line, and a lambda is called by its line."""
    source = SOURCE.replace(LISTED, f"tools=[read_note, share, {tool}]")
    project.write(source)
    project.record()
    assert "at line" in project.text()[1]
    assert "at line" not in project.file.read_text()
    project.write("\n\n\n" + source)
    code, doc = project.check()
    assert code == 0
    assert _narrowed(doc) == set()


def test_less_than_the_baseline_passes_and_is_reported(project: Project) -> None:
    project.write(WIDER)
    project.record()
    project.write(SOURCE)
    code, doc = project.check()
    assert code == 0
    assert ("desk.py: Desk", "effect_removed", ("share",)) in _narrowed(doc)
    project.write(SOURCE.replace(LISTED, "tools=[read_note]"))
    code, doc = project.check()
    assert code == 0
    assert ("desk.py: Desk", "tool_removed", ("share",)) in _narrowed(doc)
    assert ("desk.py: Desk", "chain_removed", ("read_note", "share")) in _narrowed(doc)
    (project.root / "desk.py").unlink()  # the last agent of the folder
    code, doc = project.check()
    assert code == 0
    assert _narrowed(doc) == {("desk.py: Desk", "agent_removed", ())}


def test_an_agent_without_a_combination_fails_no_more_than_without_a_baseline(
    project: Project,
) -> None:
    project.write(SOURCE.replace(LISTED, "tools=[read_note]"))
    project.record()
    project.write(SOURCE.replace(LISTED, "tools=[read_note, *load()]"))
    assert project.text()[0] == 0
    assert project.check()[0] == 0


# ── What was not read in full ────────────────────────────────────────


def test_an_agent_that_was_not_read_in_full_is_recorded_as_such(project: Project) -> None:
    source = SOURCE.replace(LISTED, "tools=[read_note, share, kit.search]")
    project.write(source)
    [desk] = project.record()["python"]["desk.py"]
    assert desk["gaps"]
    code, doc = project.check()
    assert code == 0
    assert "was not read in full" in doc["possible_findings"][0]["message"]
    project.write(source.replace("kit.search", "kit.other"))  # another one is not the same gap
    assert project.check()[0] == 1
    project.write(SOURCE)
    code, doc = project.check()
    assert code == 0
    assert "gap_removed" in {change for _, change, _ in _narrowed(doc)}


def test_a_limit_that_cut_an_agent_cannot_be_accepted(project: Project) -> None:
    project.write(SOURCE.replace(LISTED, f"tools=[read_note, share, {MANY}]"))
    [desk] = project.record()["python"]["desk.py"]
    assert "it has more tools than one analysis takes" in desk["gaps"]
    code, doc = project.check()
    assert code == 1
    assert doc["chain_analysis"]["reasons"] == ["too_large"]


def test_a_file_that_cannot_be_read_any_more_is_not_called_removed(project: Project) -> None:
    project.record()
    project.write(SOURCE + "\nprint 'old'\n")
    _, doc = project.check()
    assert _narrowed(doc) == set()
    assert "was not read in full" in doc["possible_findings"][0]["message"]


def test_an_agent_that_went_beside_an_unread_one_is_removed(project: Project) -> None:
    other = 'Agent(name="Other", tools=[*load()])\n'
    project.write(SOURCE + other)
    project.record()
    project.write(SOURCE.replace(DESK, other))
    assert _narrowed(project.check()[1]) == {("desk.py: Desk", "agent_removed", ())}


# ── The file ─────────────────────────────────────────────────────────


@pytest.mark.parametrize("version", [1, 2])
def test_a_baseline_from_before_says_how_to_record_python_agents(
    project: Project, version: int
) -> None:
    project.file.write_text(json.dumps({"version": version, "agents": {}}))
    project.write("---\nname: a\ndescription: d\ntools: Bash\n---\nx\n", "agents/a.md")
    code, doc = project.check()
    assert code == 1
    assert {r["rule"] for r in _rows(doc)} == {"CC001", "LT001", "BL003", "BL004"}
    assert not [r for r in _rows(doc, ("CC", "LT")) if "baseline" in r["message"]]
    assert "accepted" not in doc["baseline"]
    [line] = [w for w in doc["warnings"] if "--write-baseline" in w]
    assert "holds no Python agents" in line
    assert line in project.text("--baseline", str(project.file))[1]


def test_one_file_holds_both_kinds_of_agents(project: Project) -> None:
    project.write("---\nname: a\ndescription: d\ntools: Bash\n---\nx\n", "agents/a.md")
    recorded = project.record("--tier", "all")
    assert recorded["version"] == 2
    assert list(recorded["agents"]) == ["a"]
    assert list(recorded["python"]) == ["desk.py"]
    first = project.file.read_bytes()
    project.record("--tier", "all")
    assert project.file.read_bytes() == first
    assert project.check("--tier", "all")[0] == project.check()[0] == 0


def test_an_agent_in_the_script_of_a_skill_can_be_accepted(project: Project) -> None:
    (project.root / "desk.py").unlink()
    project.write("---\nname: kit\ndescription: d\n---\nRun desk.py.\n", "skills/kit/SKILL.md")
    project.write(SOURCE, "skills/kit/desk.py")
    assert list(project.record()["python"]) == ["skills/kit/desk.py"]
    assert project.check()[0] == 0
    project.write(WIDER, "skills/kit/desk.py")
    assert project.check()[0] == 1


def test_a_single_file_has_its_name(project: Project) -> None:
    project.root /= "desk.py"
    assert list(project.record()["python"]) == ["desk.py"]
    assert project.check()[0] == 0


def test_the_file_holds_no_secret_and_no_path_outside(project: Project) -> None:
    texts = set()
    for key in ("sk-proj-" + "a1B2" * 12, "sk-proj-" + "c3D4" * 12):
        project.write(
            SOURCE.replace('"Desk"', f'"{key}"')
            .replace("tools=[", f'tools=["{key}", "{key}\\ud800", ')
            .replace("share]", f'share, *load("{key}")]')
        )
        project.record()
        text = project.file.read_text(encoding="utf-8")
        assert key not in text
        texts.add(text)
    assert len(texts) == 1  # so no hash of one either
    assert "example.com" not in text
    assert str(project.root.parent) not in text
    assert "***" in text
    assert project.check()[0] == 0


def test_a_hostile_name_cannot_style_the_terminal(project: Project) -> None:
    bad = "\\x1b[31m\\u202e\\x9b[bold]Desk"
    project.write(SOURCE.replace("Desk", bad))
    project.record()
    raw = project.file.read_text(encoding="utf-8")
    assert not {"\x1b", "\u202e", "\x9b"} & set(raw)
    assert project.check()[0] == 0
    project.write(WIDER.replace("Desk", bad))
    code, text = project.text("--baseline", str(project.file))
    assert code == 1
    assert not {"\x1b", "\u202e", "\x9b"} & set(text)
    # names of the file itself, which can be edited by hand
    doc = json.loads(raw)
    doc["python"]["\x1b[31m\u202e.py"] = [
        {"name": "\x1b[1m", "tools": {}, "gaps": [], "chains": []}
    ]
    project.file.write_text(json.dumps(doc))
    code, text = project.text("--baseline", str(project.file))
    assert "agent_removed" in text
    assert not {"\x1b", "\u202e"} & set(text)


@pytest.mark.parametrize(
    "raw",
    [
        '{"version": 1, "agents": {}, "python": []}',
        '{"version": 1, "agents": {}, "python": {"\\u001b[31m\\n": [{"name": "s3cret"}]}}',
        '{"version": 1, "agents": {}, "python": {"desk.py": [{"name": 1, "tools": "s3cret"}]}}',
        "[" * 200_000,
        '{"version": 1, "agents": {}, "s3cret": 1',
        "\ud800",
    ],
)
def test_a_broken_file_gives_a_one_line_error(project: Project, raw: str) -> None:
    project.file.write_bytes(raw.encode("utf-8", "surrogatepass"))
    code, text = project.text("--baseline", str(project.file))
    assert code == 2
    [line] = [x for x in text.splitlines() if x.startswith("Error:")]
    assert text.rstrip().endswith(line)
    assert "s3cret" not in line
    assert "\x1b" not in text


def test_a_device_is_no_baseline(project: Project) -> None:
    project.file.symlink_to("/dev/zero")
    code, text = project.text("--baseline", str(project.file))
    assert code == 2
    assert "larger than 64 MiB" in text


def test_a_baseline_can_come_from_a_pipe(project: Project) -> None:
    project.record()
    read, write = os.pipe()
    os.write(write, project.file.read_bytes())
    os.close(write)
    try:
        assert project.text("--baseline", f"/dev/fd/{read}")[0] == 0
    finally:
        os.close(read)


def test_recording_says_what_it_accepts(project: Project) -> None:
    code, text = project.text("--write-baseline", str(project.file), "--severity", "critical")
    assert code == 0
    assert "(0 agents, 1 Python agents)" in text
    assert [line for line in text.splitlines() if "data_exfiltration via" in line]
    assert "Accepted by the baseline: 2" in text
