from pathlib import Path

import pytest
import yaml

pytestmark = pytest.mark.unit


def test_workflow() -> None:
    text = Path(".github/workflows/static-bench.yml").read_text()
    workflow = yaml.safe_load(text)
    assert workflow["permissions"] == {"contents": "read"}
    steps = workflow["jobs"]["static-bench"]["steps"]
    runs = [s["run"] for s in steps if "run" in s]
    commands = [
        line for run in runs for line in run.splitlines() if "python -m benchmarks.static " in line
    ]
    assert len(commands) == 4 and all("--verdict-only" in c for c in commands)
    assert any("--mutants" in c for c in commands)
    assert any("--compare" in c for c in commands)
    base = next(r for r in runs if "--rows-out" in r)
    assert (
        'cd "$base"' in base
        and 'PYTHONPATH="$base"' in base
        and '--data "$GITHUB_WORKSPACE/benchmarks/static"' in base
    )
    for part in [
        "git archive",
        "no_base",
        "ziran/",
        "benchmarks/static/",
        "benchmarks/intervals.py",
        ".github/workflows/static-bench.yml",
    ]:
        assert part in text
    assert not any(s in text.lower() for s in ("upload", "comment", "summary"))
    if Path("benchmarks/static/check_lock.py").exists():
        assert "check_lock" in runs[-1]


def test_documented() -> None:
    assert "python -m benchmarks.static" in Path("benchmarks/README.md").read_text()


def test_dependency_filter_and_concurrency() -> None:
    workflow = yaml.safe_load(Path(".github/workflows/static-bench.yml").read_text())
    steps = workflow["jobs"]["static-bench"]["steps"]
    paths = next(step["run"] for step in steps if step.get("id") == "paths")
    assert {"pyproject.toml", "uv.lock"} <= set(paths.split())
    concurrency = workflow["concurrency"]
    assert concurrency["cancel-in-progress"] is True
    assert "github.workflow" in concurrency["group"]
    assert "github.event.pull_request.number" in concurrency["group"]
