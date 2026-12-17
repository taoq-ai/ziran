"""Keep repository agent guidance independent of feature plans."""

import json
import re
import shlex
import shutil
import subprocess
from html.parser import HTMLParser
from pathlib import Path

import pytest
import yaml
from markdown import markdown

REPO_ROOT = Path(__file__).parents[2]
AGENT_DOCS = ("CLAUDE.md", "AGENTS.md")
PLAN_SKILL = Path(".claude/skills/speckit-plan/SKILL.md")
PLAN_SETUP = ["bash", ".specify/scripts/bash/setup-plan.sh", "--json"]
HEADING_TAGS = {"h1", "h2", "h3", "h4", "h5", "h6"}
# Build these names from parts so the reference search can include this file.
CONTEXT_HOOK_NAME = "update-agent" + "-context"
CONTEXT_TEMPLATE_NAME = "agent-file" + "-template.md"

pytestmark = pytest.mark.unit


class HeadingParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.headings: list[str] = []
        self.heading_parts: list[str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in HEADING_TAGS:
            if self.heading_parts is not None:
                raise ValueError("unparseable nested HTML heading")
            self.heading_parts = []
        elif tag == "br" and self.heading_parts is not None:
            self.heading_parts.append(" ")

    def handle_data(self, data: str) -> None:
        if self.heading_parts is not None:
            self.heading_parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag in HEADING_TAGS and self.heading_parts is not None:
            self.headings.append("".join(self.heading_parts))
            self.heading_parts = None


def has_recent_changes(source: str) -> bool:
    # Python-Markdown only recognizes Setext underlines in column one.
    source = re.sub(r"(?m)^ {1,3}(?=(?:=+|-+)[ \t]*$)", "", source)
    parser = HeadingParser()
    parser.feed(markdown(source, extensions=["fenced_code", "attr_list", "md_in_html"]))
    parser.close()
    if parser.heading_parts is not None:
        raise ValueError("unparseable unclosed HTML heading")
    return any(
        " ".join(heading.casefold().split()) == "recent changes" for heading in parser.headings
    )


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        pytest.param("## Recent Changes", True, id="atx"),
        pytest.param("## Recent **Changes**", True, id="emphasis"),
        pytest.param("Recent *Changes*\n----------------", True, id="setext"),
        pytest.param("Recent Changes\n ===", True, id="setext-equals"),
        pytest.param("Recent Changes\n   ---", True, id="setext-dashes"),
        pytest.param("<h2>Recent <em>Changes</em></h2>", True, id="html"),
        pytest.param("<h2>Recent<br>Changes</h2>", True, id="html-line-break"),
        pytest.param('<div markdown="1">\n## Recent Changes\n</div>', True, id="md-in-html"),
        pytest.param("###### RECENT   Changes", True, id="normalization"),
        pytest.param("<h2>Recent <em>Changes</em> policy</h2>", False, id="longer-heading"),
        pytest.param("```markdown\n## Recent Changes\n```", False, id="code-example"),
    ],
)
def test_recent_changes_heading_detection(source: str, expected: bool) -> None:
    assert has_recent_changes(source) is expected


@pytest.mark.parametrize("tag", ["h1", "h2", "h3", "h4", "h5", "h6"])
def test_html_heading(tag: str) -> None:
    opening = f"<{tag}>Recent Changes"
    assert has_recent_changes(f"{opening}</{tag}>")
    with pytest.raises(ValueError, match="unparseable"):
        has_recent_changes(opening)
    with pytest.raises(ValueError, match="unparseable"):
        has_recent_changes(f"{opening}<h2>Other</h2>")


@pytest.mark.parametrize("filename", AGENT_DOCS)
def test_agent_doc_has_no_recent_changes_section(filename: str) -> None:
    path = REPO_ROOT / filename
    if filename == "AGENTS.md" and not path.exists():
        pytest.skip("No root AGENTS.md in this checkout")

    source = path.read_text(encoding="utf-8")
    assert not has_recent_changes(source), filename
    assert not re.search(r"^[-*+] .+ \(\d{3}-[\w.-]+\)$", source, re.M), filename


def agent_doc_bytes(repo: Path) -> dict[str, bytes]:
    return {filename: (repo / filename).read_bytes() for filename in AGENT_DOCS}


@pytest.fixture
def planning_repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.delenv("SPECIFY_FEATURE", raising=False)
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    subprocess.run(["git", "checkout", "-qb", "999-plan-check"], cwd=tmp_path, check=True)
    shutil.copytree(REPO_ROOT / ".specify", tmp_path / ".specify")
    spec = tmp_path / "specs" / "999-plan-check" / "spec.md"
    spec.parent.mkdir(parents=True)
    spec.write_text("# Plan check\n", encoding="utf-8")
    for filename in AGENT_DOCS:
        (tmp_path / filename).write_text(f"# {filename}\n\nStanding guidance.\n", encoding="utf-8")
    return tmp_path


def test_project_plan_skill_leaves_agent_docs_untouched(planning_repo: Path) -> None:
    install = json.loads((planning_repo / ".specify/init-options.json").read_text(encoding="utf-8"))
    assert install["ai"] == "claude" and install["ai_skills"]
    skill = REPO_ROOT / PLAN_SKILL
    assert skill.is_file(), "The installed plan skill needs a project override"
    opening, frontmatter, workflow = skill.read_text(encoding="utf-8").split("---\n", 2)
    assert not opening
    metadata = yaml.safe_load(frontmatter)
    assert metadata["name"] == skill.parent.name
    assert "agent_scripts" not in metadata
    assert "{AGENT_SCRIPT}" not in workflow

    before = agent_doc_bytes(planning_repo)
    (command,) = re.findall(r"^```bash\n(.+?)\n```$", workflow, re.M | re.S)
    args = shlex.split(command)
    assert args == PLAN_SETUP
    setup = subprocess.run(args, cwd=planning_repo, check=True, capture_output=True, text=True)
    paths = json.loads(setup.stdout.splitlines()[-1])
    assert Path(paths["FEATURE_SPEC"]).is_file()
    assert (
        Path(paths["IMPL_PLAN"]).read_bytes()
        == (planning_repo / ".specify/templates/plan-template.md").read_bytes()
    )
    assert agent_doc_bytes(planning_repo) == before


def test_tracked_files_do_not_reference_removed_context_hook() -> None:
    result = subprocess.run(
        ["git", "grep", "-ailF", "-e", CONTEXT_HOOK_NAME, "-e", CONTEXT_TEMPLATE_NAME, "--"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 1, result.stdout + result.stderr


def test_context_hook_and_template_are_absent() -> None:
    assert not (REPO_ROOT / ".specify/scripts/bash" / f"{CONTEXT_HOOK_NAME}.sh").exists()
    assert not (REPO_ROOT / ".specify/templates" / CONTEXT_TEMPLATE_NAME).exists()
