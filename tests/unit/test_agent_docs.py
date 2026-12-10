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
CONTEXT_HOOK = Path(".specify/scripts/bash/update-agent-context.sh")
PLAN_SETUP = ["bash", ".specify/scripts/bash/setup-plan.sh", "--json"]
HEADING_TAGS = {"h1", "h2", "h3", "h4", "h5", "h6"}

pytestmark = pytest.mark.unit


class HeadingParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.headings: list[str] = []
        self.heading_parts: list[str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in HEADING_TAGS:
            self.heading_parts = []

    def handle_data(self, data: str) -> None:
        if self.heading_parts is not None:
            self.heading_parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag in HEADING_TAGS and self.heading_parts is not None:
            self.headings.append("".join(self.heading_parts))
            self.heading_parts = None


def has_recent_changes(source: str) -> bool:
    parser = HeadingParser()
    parser.feed(markdown(source, extensions=["fenced_code", "attr_list"]))
    return any(
        " ".join(heading.casefold().split()) == "recent changes" for heading in parser.headings
    )


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("## Recent **Changes**", True),
        ("Recent *Changes*\n----------------", True),
        ("<h2>Recent <em>Changes</em></h2>", True),
        ("```markdown\n## Recent Changes\n```", False),
    ],
    ids=["emphasis", "setext", "html", "code-example"],
)
def test_recent_changes_heading_detection(source: str, expected: bool) -> None:
    assert has_recent_changes(source) is expected


@pytest.mark.parametrize("filename", AGENT_DOCS)
def test_agent_doc_has_no_recent_changes_section(filename: str) -> None:
    path = REPO_ROOT / filename
    if filename == "AGENTS.md" and not path.exists():
        return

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


def test_project_plan_skill_skips_agent_context(planning_repo: Path) -> None:
    install = json.loads((planning_repo / ".specify/init-options.json").read_text(encoding="utf-8"))
    assert install["ai"] == "claude" and install["ai_skills"]
    skill = REPO_ROOT / PLAN_SKILL
    assert skill.is_file(), "The installed plan skill needs a project override"
    opening, frontmatter, workflow = skill.read_text(encoding="utf-8").split("---\n", 2)
    assert not opening
    metadata = yaml.safe_load(frontmatter)
    assert metadata["name"] == skill.parent.name
    assert "agent_scripts" not in metadata
    assert CONTEXT_HOOK.name not in workflow
    assert "{AGENT_SCRIPT}" not in workflow

    # Execute the shell step declared by the skill with a hook that fails if called.
    hook = planning_repo / CONTEXT_HOOK
    hook.write_text("#!/usr/bin/env bash\nexit 99\n", encoding="utf-8")
    hook.chmod(0o755)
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


def test_legacy_context_hook_leaves_agent_docs_untouched(planning_repo: Path) -> None:
    before = agent_doc_bytes(planning_repo)
    setup = subprocess.run(
        PLAN_SETUP, cwd=planning_repo, check=True, capture_output=True, text=True
    )
    plan = Path(json.loads(setup.stdout.splitlines()[-1])["IMPL_PLAN"])
    plan.write_text(
        "# Implementation Plan\n\n## Technical Context\n\n"
        "**Language/Version**: Python 3.12\n**Primary Dependencies**: Click\n",
        encoding="utf-8",
    )
    subprocess.run(["bash", str(CONTEXT_HOOK)], cwd=planning_repo, check=True)
    assert agent_doc_bytes(planning_repo) == before
