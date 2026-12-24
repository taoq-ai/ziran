"""The guide for TypeScript agents and the CI job that follows it (spec 244)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

pytestmark = pytest.mark.unit

ROOT = Path(__file__).parents[2]


def test_ci_runs_every_command_of_the_guide() -> None:
    guide = (ROOT / "docs/guides/typescript-agents.md").read_text()
    workflow = yaml.safe_load((ROOT / ".github/workflows/examples.yml").read_text())
    ran = "\n".join(step.get("run", "") for step in workflow["jobs"]["typescript"]["steps"])
    lines = [
        line
        for block in re.findall(r"```bash\n(.*?)```", guide, re.S)
        for line in block.split("\n")
    ]
    # "node ai-sdk.ts   # or: node mastra.ts" names two
    commands = [c.strip() for line in lines for c in line.split("# or:") if c.strip()]
    assert len(commands) == 8
    assert [c for c in commands if not re.search(re.escape(c) + r"(?=[\s\"]|$)", ran)] == []
