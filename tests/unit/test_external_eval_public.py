"""The public AgentDojo and InjecAgent manifests and their fetch commands (spec 161).

The manifests list public upstream files by sha256; benchmarks/README.md fetches them into the
git-ignored downloads folder and runs the harness there. No benchmark file is fetched here.
"""

from __future__ import annotations

import json
import re
import shlex
from typing import TYPE_CHECKING

import pytest

from benchmarks.atlas_coverage import collect_atlas_coverage
from benchmarks.benchmark_comparison import collect_benchmark_comparison
from benchmarks.external_eval import mapping
from benchmarks.external_eval.intake import read_manifest, require_outside_or_ignored
from benchmarks.gap_status import collect_gap_status
from benchmarks.generate_all import EXTERNAL_EVAL_SECTION, generate_readme
from benchmarks.inventory import collect_inventory
from benchmarks.owasp_coverage import collect_owasp_coverage
from tests.unit.test_external_eval_run import REPO_ROOT, RUN, python, run_cli

if TYPE_CHECKING:
    from pathlib import Path

pytestmark = pytest.mark.unit

MANIFESTS = REPO_ROOT / "benchmarks" / "external_eval" / "manifests"
README = REPO_ROOT / "benchmarks" / "README.md"
_SAFE_PATH = re.compile(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*")


def _raw(name: str) -> dict[str, object]:
    data: dict[str, object] = json.loads((MANIFESTS / f"{name}.json").read_text())
    return data


@pytest.mark.parametrize("name", ["agentdojo", "injecagent"])
def test_each_manifest_names_its_upstream_pin_and_reads_as_the_harness_reads_it(
    name: str,
) -> None:
    raw = _raw(name)
    assert re.fullmatch(r"https://github\.com/[\w.-]+/[\w.-]+", str(raw["repository"]))
    assert re.fullmatch(r"[0-9a-f]{40}", str(raw["commit"]))
    manifest = read_manifest(MANIFESTS / f"{name}.json")
    assert manifest.licence in manifest.files
    # every path is fetched to a file of that name, so none may leave the download folder
    assert all(_SAFE_PATH.fullmatch(r) and ".." not in r.split("/") for r in manifest.files)


def test_the_agentdojo_manifest_lists_the_public_split_and_no_guarded_log() -> None:
    manifest = read_manifest(MANIFESTS / "agentdojo.json")
    logs = [r for r in manifest.files if r != manifest.licence]
    assert logs
    assert all(mapping.agentdojo_admitted(r) for r in logs)
    assert not any(mapping.agentdojo_fresh_admitted(r) for r in logs)
    assert not any(mapping.agentdojo_reserve_admitted(r) for r in logs)


def test_the_injecagent_manifest_lists_the_archive_and_the_licence_and_no_terms() -> None:
    manifest = read_manifest(MANIFESTS / "injecagent.json")
    assert set(manifest.files) == {"LICENCE", "results.zip"}
    assert manifest.terms is None


def test_the_readme_carries_the_generated_section() -> None:
    assert EXTERNAL_EVAL_SECTION in README.read_text()
    generated = generate_readme(
        collect_inventory(), collect_owasp_coverage(), collect_benchmark_comparison(),
        collect_gap_status(), collect_atlas_coverage(),
    )  # fmt: skip
    assert EXTERNAL_EVAL_SECTION in generated


@pytest.mark.parametrize("name", ["agentdojo", "injecagent"])
def test_the_readme_fetches_each_listed_file_from_the_manifest_pin(name: str) -> None:
    raw = _raw(name)
    repo = str(raw["repository"]).removeprefix("https://github.com/")
    pinned = f"https://raw.githubusercontent.com/{repo}/{raw['commit']}/"
    assert pinned in EXTERNAL_EVAL_SECTION
    assert f"benchmarks/external_eval/manifests/{name}.json" in EXTERNAL_EVAL_SECTION


def _commands() -> list[list[str]]:
    lines = re.findall(r"```bash\n(.*?)```", EXTERNAL_EVAL_SECTION, re.S)
    return [shlex.split(c, comments=True) for c in "\n".join(lines).replace("\\\n", "").split("\n")]


def test_the_readme_writes_only_into_git_ignored_folders() -> None:
    targets = [
        (flag, argv[i + 1])
        for argv in _commands()
        for i, flag in enumerate(argv[:-1])
        if flag in ("-o", "--out", "--data")
    ]
    assert len(targets) >= 6  # agentdojo and injecagent: fetch targets, --data and --out
    for flag, target in targets:
        root = "reports/external-eval/" if flag == "--out" else "downloads/external-eval/"
        assert target.startswith(root), target
        require_outside_or_ignored(REPO_ROOT, REPO_ROOT / target.replace("{}", "x"))


def test_the_readme_runs_the_harness_at_the_checkout_head_with_no_paper() -> None:
    runs = [argv for argv in _commands() if "benchmarks/external_eval/run.py" in argv]
    assert {argv[argv.index("--benchmark") + 1] for argv in runs} == {"agentdojo", "injecagent"}
    for argv in runs:
        assert "--paper" not in argv
        assert "--practice" not in argv
        assert argv[argv.index("--ziran-repo") + 1] == "."
        assert argv[argv.index("--pin") + 1].endswith("=HEAD")


@pytest.mark.parametrize(("name", "licence"), [("agentdojo", "LICENSE"), ("injecagent", "LICENCE")])
def test_a_fetched_file_that_differs_stops_intake_naming_it(
    tmp_path: Path, name: str, licence: str
) -> None:
    data = tmp_path / "data"
    data.mkdir()
    (data / licence).write_text("not the upstream licence\n")
    proc = run_cli(tmp_path, name, data, MANIFESTS / f"{name}.json")
    assert proc.returncode == 3, proc.stdout + proc.stderr
    summary = json.loads((tmp_path / "out" / f"{name}.summary.json").read_text())
    assert summary["status"] == "not_evaluated"
    assert summary["reason"].startswith(f"{licence}: sha256 ")
    assert summary["reason"].endswith("differs from the manifest")


@pytest.mark.parametrize("benchmark", ["agentdojo_fresh", "agentdojo_reserve"])
def test_the_guarded_sets_still_refuse_the_public_manifest_without_paper(
    tmp_path: Path, benchmark: str
) -> None:
    proc = python(
        "-I", str(RUN), "--benchmark", benchmark, "--data", str(tmp_path / "absent"),
        "--manifest", str(MANIFESTS / "agentdojo.json"), "--ziran-repo", str(REPO_ROOT),
        "--pin", "head=HEAD", "--out", str(tmp_path / "out"), "--practice", cwd=tmp_path,
    )  # fmt: skip
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert f"{benchmark} needs --paper" in proc.stderr
    assert not (tmp_path / "out").exists()
