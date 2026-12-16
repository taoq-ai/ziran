import ast
import subprocess
from pathlib import Path

import pytest

from benchmarks.static import __main__ as cli
from benchmarks.static.regression import Decision

ROOT = Path("benchmarks/static").resolve()


@pytest.mark.unit
def test_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    monkeypatch.chdir(tmp_path)
    rows = "ziran_results/static_bench/base.json"
    args = ["--data", str(ROOT), "--verdict-only"]
    for bad in [
        ["--split", "reserve"],
        ["--data", "missing"],
        ["--rows-out", "out"],
        ["--rows-out", "ziran_results/static_bench/../../escape"],
    ]:
        assert cli.main(args + bad) == 2
    sentinel = "PRIVATE_SENTINEL"
    monkeypatch.setattr(cli, "report", lambda *a: {"metric": sentinel})
    for extra in (["--rows-out", rows], ["--compare", rows], ["--mutants"]):
        assert cli.main(args + extra) == 0
        with monkeypatch.context() as patch:
            patch.setattr(cli, "score", lambda *a: (_ for _ in ()).throw(ValueError(sentinel)))
            assert cli.main(args + extra) == 2
    captured = capsys.readouterr()
    assert (
        sentinel not in captured.out + captured.err
        and "chain_analyzer" not in captured.out + captured.err
    )
    for verdict in ("fail", "blocked", "review"):
        monkeypatch.setattr(cli, "compare", lambda *a, v=verdict: Decision(verdict=v))
        assert cli.main([*args, "--compare", rows]) == 1
    monkeypatch.setattr(cli, "check_mutants", lambda *a: {"curl": Decision(verdict="pass")})
    assert cli.main([*args, "--mutants"]) == 1


@pytest.mark.unit
def test_boundary() -> None:
    subprocess.run(["git", "check-ignore", "ziran_results/static_bench/a"], check=True)
    help_text = subprocess.check_output(["ziran", "--help"], text=True)
    assert "bench" not in help_text
    for p in Path("ziran").rglob("*.py"):
        for n in ast.walk(ast.parse(p.read_bytes())):
            if isinstance(n, ast.ImportFrom):
                assert not (n.module or "").startswith("benchmarks")
            if isinstance(n, ast.Import):
                assert not any(a.name.startswith("benchmarks") for a in n.names)


@pytest.mark.integration
def test_archived_base(tmp_path: Path) -> None:
    import os
    import shutil
    import sys

    head = tmp_path / "head"
    base = tmp_path / "base"
    base.mkdir()
    shutil.copytree(
        "benchmarks/static",
        head / "benchmarks/static",
        ignore=shutil.ignore_patterns("__pycache__"),
    )
    shutil.copy("benchmarks/intervals.py", head / "benchmarks")
    shutil.copytree("ziran", head / "ziran", ignore=shutil.ignore_patterns("__pycache__"))

    def git(*args: str) -> bytes:
        return subprocess.check_output(
            ["git", "-c", "user.name=test", "-c", "user.email=test@example.invalid", *args],
            cwd=head,
        )

    git("init", "-q")
    git("add", ".")
    git("commit", "-qm", "base")
    replay = head / "benchmarks/static/replay.py"
    with replay.open("a") as out:
        out.write("\nfrom .mutants import mutation\nrun = mutation('curl')(run)\n")
    git("commit", "-qam", "head")
    subprocess.run(["tar", "-x", "-C", base], input=git("archive", "HEAD^"), check=True)
    rows = base / "ziran_results/static_bench/base.json"
    command = [sys.executable, "-m", "benchmarks.static", "--verdict-only"]
    subprocess.run(
        [*command, "--data", head / "benchmarks/static", "--rows-out", rows],
        cwd=base,
        env={**os.environ, "PYTHONPATH": str(base)},
        check=True,
    )
    result = subprocess.run(
        [*command, "--compare", rows, "--rows-out", "ziran_results/static_bench/head.json"],
        cwd=head,
        capture_output=True,
        text=True,
    )
    assert (
        result.returncode == 1
        and "blocked lost_positive" in result.stdout
        and "curl" in result.stdout
    )
    assert rows.read_bytes() != (head / "ziran_results/static_bench/head.json").read_bytes()


@pytest.mark.unit
def test_interval_switch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:

    monkeypatch.chdir(tmp_path)
    args = ["--data", str(ROOT)]
    assert cli.main(args) == 0
    before = capsys.readouterr().out
    assert (
        "descriptive_wilson"
        not in Path("ziran_results/static_bench/static-dev/dev.json").read_text()
    )
    assert cli.main([*args, "--intervals"]) == 0
    assert "interval" in capsys.readouterr().out and "interval" not in before


@pytest.mark.unit
def test_missing_row_version(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import json

    monkeypatch.chdir(tmp_path)
    args = ["--data", str(ROOT), "--verdict-only"]
    path = Path("ziran_results/static_bench/out.json")
    assert cli.main([*args, "--rows-out", str(path)]) == 0
    data = json.loads(path.read_bytes())
    del data["schema_version"]
    path.write_text(json.dumps(data))
    assert cli.main([*args, "--compare", str(path)]) == 2


@pytest.mark.unit
def test_conflicting_output(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    path = Path("ziran_results/static_bench/base.json")
    args = ["--data", str(ROOT), "--verdict-only", "--rows-out", str(path)]
    status = cli.main(args)
    assert status == 0
    original = path.read_bytes()
    status = cli.main([*args, "--compare", str(path)])
    assert status == 2
    assert path.read_bytes() == original
