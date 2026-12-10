"""Keep repository agent guidance independent of feature plans."""

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).parents[2]
AGENT_DOCS = ("CLAUDE.md", "AGENTS.md")
RECENT_CHANGES_HEADING = re.compile(
    r"^[ \t]{0,3}(?:#{1,6}[ \t]+Recent[ \t]+Changes(?:[ \t]+#+)?[ \t]*$"
    r"|Recent[ \t]+Changes[ \t]*\n[ \t]{0,3}(?:=+|-+)[ \t]*$)",
    re.IGNORECASE | re.MULTILINE,
)

pytestmark = pytest.mark.unit


@pytest.mark.parametrize("filename", AGENT_DOCS)
def test_agent_doc_has_no_recent_changes_section(filename: str) -> None:
    path = REPO_ROOT / filename
    if filename == "AGENTS.md" and not path.exists():
        return

    assert not RECENT_CHANGES_HEADING.search(path.read_text(encoding="utf-8")), filename


def test_plan_leaves_agent_docs_untouched(tmp_path: Path) -> None:
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    shutil.copytree(REPO_ROOT / ".specify", tmp_path / ".specify")
    scripts = tmp_path / ".specify" / "scripts" / "bash"
    for filename in AGENT_DOCS:
        (tmp_path / filename).write_text(f"# {filename}\n\nStanding guidance.\n", encoding="utf-8")
    before = {filename: (tmp_path / filename).read_bytes() for filename in AGENT_DOCS}
    env = {**os.environ, "SPECIFY_FEATURE": "999-plan-check"}

    setup = subprocess.run(
        ["bash", str(scripts / "setup-plan.sh"), "--json"],
        cwd=tmp_path,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    plan = Path(json.loads(setup.stdout.splitlines()[-1])["IMPL_PLAN"])
    assert plan.is_file()
    plan.write_text(
        "# Implementation Plan\n\n## Technical Context\n\n"
        "**Language/Version**: Python 3.12\n**Primary Dependencies**: Click\n",
        encoding="utf-8",
    )

    # Older installs can still invoke the hook after filling in the plan.
    subprocess.run(
        ["bash", str(scripts / "update-agent-context.sh")], cwd=tmp_path, env=env, check=True
    )

    assert {filename: (tmp_path / filename).read_bytes() for filename in AGENT_DOCS} == before
