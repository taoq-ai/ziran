"""Contract test for the composite GitHub Action (spec 040).

WUWEI and other consumers pin the action's input/output names and defaults.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).parents[2]
ACTION = yaml.safe_load((ROOT / "action.yml").read_text())
COMPOSITES = [ROOT / "action.yml", *sorted((ROOT / ".github/actions").glob("*/action.yml"))]
WORKFLOWS = sorted((ROOT / ".github/workflows").glob("*.y*ml"))

pytestmark = pytest.mark.unit


def _step(step_id: str) -> dict[str, Any]:
    [step] = [s for s in ACTION["runs"]["steps"] if s.get("id") == step_id]
    return step


def test_input_defaults() -> None:
    defaults = {k: v["default"] for k, v in ACTION["inputs"].items()}
    assert (
        defaults
        | {
            "command": "ci",
            "result-file": "",
            "source-path": ".",
            "path": "",
            "baseline": "",
            "sarif-output": "ziran-results.sarif",
            "upload-sarif": "true",
            "severity-threshold": "low",
            "python-version": "3.12",
            "ziran-version": "ziran",
        }
        == defaults
    )


def test_outputs() -> None:
    values = {k: v["value"] for k, v in ACTION["outputs"].items()}
    assert values == {
        "status": "${{ steps.run.outputs.status }}",
        "trust-score": "${{ steps.run.outputs.trust_score }}",
        "total-findings": "${{ steps.run.outputs.total_findings }}",
        "critical-findings": "${{ steps.run.outputs.critical_findings }}",
        "sarif-file": "${{ steps.run.outputs.sarif_file }}",
        "exit-code": "${{ steps.run.outputs.exit_code }}",
        "sarif-id": "${{ steps.upload.outputs.sarif-id }}",
    }


def _run(
    step: dict[str, Any],
    cwd: Path,
    *,
    scan_script: str = ': > "$2/campaign_1_report.json"',
    gate_script: str = "",
    gate_exit: int = 0,
    **given: str,
) -> tuple[int, list[list[str]], str]:
    """Run a step as the runner does. Returns the exit code, each stub call and the outputs."""
    inputs = {k: str(v["default"]) for k, v in ACTION["inputs"].items()}
    inputs |= {k.replace("_", "-"): v for k, v in given.items()}

    def fill(text: str) -> str:  # the runner pastes the text of an input in
        return re.sub(r"\$\{\{ inputs\.([\w-]+) \}\}", lambda m: inputs[m[1]], text)

    stubs, calls, outputs = cwd / "stubs", cwd / "calls", cwd / "outputs"
    stubs.mkdir(exist_ok=True)
    calls.write_text("")
    outputs.write_text("")
    for name in ("ziran", "pip"):
        (stubs / name).write_text(
            "#!/bin/sh\n"
            f"printf '%s\\0' {name} \"$@\" >> '{calls}'\n"
            f"echo >> '{calls}'\n"
            'if [ "$1" = scan ]; then\n'
            '  while [ "$#" -gt 0 ] && [ "$1" != -o ]; do shift; done\n'
            f"  {scan_script}\n"
            'elif [ "$1" = ci ]; then\n'
            f"  {gate_script}\n"
            f"  exit {gate_exit}\n"
            "fi\n"
        )
        (stubs / name).chmod(0o700)
    env = {k: fill(v) for k, v in step.get("env", {}).items()}
    env |= {"PATH": f"{stubs}:{os.environ['PATH']}", "GITHUB_OUTPUT": str(outputs)}
    (cwd / "runner temp").mkdir(exist_ok=True)
    env["RUNNER_TEMP"] = str(cwd / "runner temp")
    # the shell that the runner starts for `shell: bash`
    shell = ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", fill(step["run"])]
    done = subprocess.run(shell, cwd=cwd, env=env, timeout=30, check=False)
    lines = calls.read_text().splitlines() if calls.exists() else []
    return done.returncode, [line.split("\0")[:-1] for line in lines], outputs.read_text()


@pytest.mark.parametrize(
    ("scan_exit", "expected", "stale"), [(0, 1, False), (7, 7, False), (0, 1, True)]
)
def test_scan_without_report_fails(
    tmp_path: Path, capfd: pytest.CaptureFixture[str], scan_exit: int, expected: int, stale: bool
) -> None:
    (tmp_path / "ziran-results.sarif").write_text("old")
    if stale:
        old = tmp_path / "ziran_results" / "campaign_old_report.json"
        old.parent.mkdir()
        old.touch()
    code, calls, outputs = _run(
        _step("run"),
        tmp_path,
        command="scan",
        framework="f",
        agent_path="a",
        scan_script=f'echo trace > "$2/scan.log"; exit {scan_exit}',
    )
    assert (tmp_path / "ziran_results/scan.log").read_text() == "trace\n"
    assert not any((tmp_path / "runner temp").iterdir())
    assert code == expected
    assert [call[1] for call in calls] == ["scan"]
    assert "::error::Scan completed but no campaign result JSON was found" in capfd.readouterr().out
    assert outputs == f"exit_code={expected}\nstatus=failed\n"


SCAN_INPUTS = {"command": "scan", "framework": "f", "agent_path": "a"}


def test_overlapping_scan_cannot_supply_missing_report(
    tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    # Finish B inside A's stub, after A creates its directory and before A exits.
    (tmp_path / "run.sh").write_text(_step("run")["run"])
    code, calls, outputs = _run(
        _step("run"),
        tmp_path,
        scan_script="""
        if [ "$GITHUB_OUTPUT" = outputs_b ]; then
          : > "$2/campaign_b_report.json"
        else
          GITHUB_OUTPUT=outputs_b bash -eo pipefail run.sh
        fi""",
        **SCAN_INPUTS,
    )
    assert (tmp_path / "outputs_b").read_text() == "exit_code=0\nstatus=passed\n"
    assert code == 1
    assert [call[1] for call in calls] == ["scan", "scan", "ci"]
    assert "::error::Scan completed but no campaign result JSON was found" in capfd.readouterr().out
    assert outputs == "exit_code=1\nstatus=failed\n"


@pytest.mark.parametrize("create", ["mkdir", 'ln -s "$PWD/outputs"'])
def test_scan_ignores_non_file_report(tmp_path: Path, create: str) -> None:
    code, calls, outputs = _run(
        _step("run"), tmp_path, scan_script=f'{create} "$2/campaign_1_report.json"', **SCAN_INPUTS
    )
    assert code == 1
    assert [call[1] for call in calls] == ["scan"]
    assert outputs == "exit_code=1\nstatus=failed\n"


def _fail_command(tmp_path: Path, name: str) -> None:
    stubs = tmp_path / "stubs"
    stubs.mkdir()
    (stubs / name).write_text("#!/bin/sh\nexit 1\n")
    (stubs / name).chmod(0o700)


def test_scan_requires_temporary_directory(
    tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    _fail_command(tmp_path, "mktemp")
    code, calls, _ = _run(_step("run"), tmp_path, **SCAN_INPUTS)
    assert code == 1
    assert not calls
    assert "::error::Could not create a temporary scan directory" in capfd.readouterr().out


def test_scan_propagates_gate_failure(tmp_path: Path) -> None:
    code, (_, gate), outputs = _run(_step("run"), tmp_path, gate_exit=3, **SCAN_INPUTS)
    assert gate[1] == "ci"
    assert (tmp_path / "ziran_results/campaign_1_report.json").is_file()
    assert not any((tmp_path / "runner temp").iterdir())
    assert code == 3
    assert outputs == "exit_code=3\nstatus=failed\n"


def test_scan_writes_sarif_in_results(tmp_path: Path, capfd: pytest.CaptureFixture[str]) -> None:
    sarif = "ziran_results/scan.sarif"
    code, _, outputs = _run(
        _step("run"),
        tmp_path,
        sarif_output=sarif,
        gate_script="""
        for arg in "$@"; do
          case "$arg" in
            --sarif=*) echo sarif > "${arg#--sarif=}" || exit 1 ;;
          esac
        done""",
        **SCAN_INPUTS,
    )
    assert code == 0
    assert (tmp_path / sarif).read_text() == "sarif\n"
    assert "sarif_file<<" in outputs
    assert f"\n{sarif}\n" in outputs
    assert "Scan reports are in ziran_results/" in capfd.readouterr().out


def test_scan_gates_only_the_new_report(tmp_path: Path) -> None:
    first, (previous, _), _ = _run(_step("run"), tmp_path, **SCAN_INPUTS)
    assert first == 0
    code, (scan, gate), _ = _run(
        _step("run"), tmp_path, scan_script=': > "$2/campaign_2_report.json"', **SCAN_INPUTS
    )
    assert code == 0
    for call in (previous, scan):
        directory = Path(call[call.index("-o") + 1])
        assert directory.parent == tmp_path / "runner temp"
        assert not directory.exists()
    assert gate[1] == "ci"
    assert gate[-1] == f"{scan[scan.index('-o') + 1]}/campaign_2_report.json"
    assert sorted(p.name for p in (tmp_path / "ziran_results").iterdir()) == [
        "campaign_1_report.json",
        "campaign_2_report.json",
    ]


@pytest.mark.parametrize(("gate_exit", "expected"), [(0, 1), (3, 3)])
@pytest.mark.parametrize("command", ["mkdir", "cp"])
def test_scan_copy_failure(
    tmp_path: Path, capfd: pytest.CaptureFixture[str], gate_exit: int, expected: int, command: str
) -> None:
    _fail_command(tmp_path, command)
    code, (_, gate), outputs = _run(_step("run"), tmp_path, gate_exit=gate_exit, **SCAN_INPUTS)
    assert gate[1] == "ci"
    log = capfd.readouterr().out
    assert "::error::Could not copy scan results to ziran_results" in log
    assert "Scan reports are in ziran_results/" not in log
    assert code == expected
    assert outputs == f"exit_code={expected}\nstatus=failed\n"


VALUES = [
    "a b",
    '"; touch pwned; "',
    "$(touch pwned)",
    "`touch pwned`",
    "'$HOME' *",
    "-x",
    "--help",
]


@pytest.mark.parametrize("value", VALUES)
def test_each_input_reaches_ziran_as_one_argument(tmp_path: Path, value: str) -> None:
    def run(name: str, step: str = "run", **given: str) -> list[list[str]]:
        cwd = tmp_path / name
        cwd.mkdir()
        (cwd / value).touch()
        code, calls, outputs = _run(_step(step), cwd, **given)
        assert code == 0
        assert not (cwd / "pwned").exists()
        if step == "run":
            assert "status=passed\n" in outputs
            assert (f"\n{value}\n" in outputs) == ("sarif_output" in given)
        return calls

    gate = {"gate_config": value, "policy_file": value, "sarif_output": value}
    gate_args = [f"--gate-config={value}", f"--policy={value}", f"--sarif={value}"]
    assert run("ci", command="ci", result_file=value, **gate) == [
        ["ziran", "ci", *gate_args, "--", value]
    ]
    scan = {k: value for k in ("framework", "agent_path", "coverage", "concurrency")}
    calls = run("scan", command="scan", custom_attacks=value, **scan, **gate)
    directory = calls[0][calls[0].index("-o") + 1]
    assert calls == [
        [
            "ziran",
            "scan",
            f"--framework={value}",
            f"--agent-path={value}",
            f"--coverage={value}",
            f"--concurrency={value}",
            "-o",
            directory,
            f"--custom-attacks={value}",
        ],
        ["ziran", "ci", *gate_args, "--", f"{directory}/campaign_1_report.json"],
    ]
    audit = {"severity_threshold": value, "baseline": value, "sarif_output": value}
    assert run("audit", command="audit", path=value, **audit) == [
        [
            "ziran",
            "audit",
            f"--severity={value}",
            f"--baseline={value}",
            f"--sarif={value}",
            "--",
            value,
        ]
    ]
    assert run("policy", command="policy", result_file=value, policy_file=value) == [
        ["ziran", "policy", f"--policy={value}", "--", value]
    ]
    assert run("install", step="install", ziran_version=value) == [
        ["pip", "install", "--quiet", "--", value]
    ]


def test_the_defaults_leave_out_what_is_not_set(tmp_path: Path) -> None:
    def run(name: str, **given: str) -> list[list[str]]:
        (tmp_path / name).mkdir()
        _, calls, outputs = _run(_step("run"), tmp_path / name, **given)
        assert "sarif_file" not in outputs  # the stub wrote none
        return calls

    sarif = "--sarif=ziran-results.sarif"
    assert run("ci", result_file="r.json") == [["ziran", "ci", sarif, "--", "r.json"]]
    assert run("bare", result_file="r.json", sarif_output="") == [["ziran", "ci", "--", "r.json"]]
    assert run("audit", command="audit") == [["ziran", "audit", "--severity=low", sarif, "--", "."]]
    assert run("policy", command="policy", result_file="r.json") == [
        ["ziran", "policy", "--", "r.json"]
    ]
    scan = run("scan", command="scan", framework="f", agent_path="a", stop_on_critical="false")
    assert scan[0][-1] == "--no-stop-on-critical"


@pytest.mark.parametrize(
    "given",
    [
        {"command": "scan", "agent_path": "a"},
        {"command": "scan", "framework": "f"},
        {"command": "ci"},
        {"command": "$(touch pwned)"},
        {"command": "ci --help"},
        {"command": "x\n::error::y"},
    ],
    ids=str,
)
def test_a_missing_input_or_an_unknown_command_stops(
    tmp_path: Path, capfd: pytest.CaptureFixture[str], given: dict[str, str]
) -> None:
    code, calls, _ = _run(_step("run"), tmp_path, **given)
    assert (code, calls) == (1, [])
    assert not (tmp_path / "pwned").exists()
    out = capfd.readouterr().out
    assert out.startswith("::error::") and out.count("\n") == 1  # one annotation on one line


def test_a_sarif_path_cannot_set_another_output(tmp_path: Path) -> None:
    path = "x.sarif\nstatus=passed"
    marks = set()
    for cwd in (tmp_path / "one", tmp_path / "two"):
        cwd.mkdir()
        (cwd / path).touch()
        _, _, outputs = _run(_step("run"), cwd, result_file="r.json", sarif_output=path)
        head, _, rest = outputs.partition("sarif_file<<")
        mark, _, rest = rest.partition("\n")
        assert rest == f"{path}\n{mark}\n"
        assert head == "exit_code=0\nstatus=passed\n"
        marks.add(mark)
    assert len(marks) == 2  # a path could hold a delimiter that is always the same


def test_the_upload_can_be_switched_off() -> None:
    upload = _step("upload")
    assert upload["uses"].startswith("github/codeql-action/upload-sarif@")
    assert "inputs.upload-sarif != 'false'" in upload["if"]


@pytest.mark.parametrize("path", [*COMPOSITES, *WORKFLOWS], ids=lambda p: p.name)
def test_no_script_holds_text_from_outside(path: Path) -> None:
    """The runner pastes an expression into the script, ``env.NAME`` like any other."""
    outside = r"inputs|env|github\.event|github\.head_ref" + (
        "|steps" if path in COMPOSITES else ""
    )
    document = yaml.safe_load(path.read_text())
    for job in document.get("jobs", {"": document.get("runs")}).values():
        for script in [step["run"] for step in job["steps"] if "run" in step]:
            pasted = re.findall(rf"\$\{{\{{[^}}]*\b(?:{outside})\b.*", script)
            assert not pasted, "pass it through env: and use the shell variable"


@pytest.mark.parametrize("path", [*COMPOSITES, *WORKFLOWS], ids=lambda p: p.name)
def test_outside_actions_are_pinned_to_a_commit(path: Path) -> None:
    for ref in re.findall(r"^\s*(?:- )?uses:\s*(.+)$", path.read_text(), re.MULTILINE):
        if not ref.startswith(("./", "actions/", "github/")):
            assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+", ref), ref


def test_a_push_clears_the_sample_findings(tmp_path: Path) -> None:
    """Every job of the self-test that uploads on a pull request uploads no result on a push."""
    jobs = yaml.safe_load((ROOT / ".github/workflows/action-test.yml").read_text())["jobs"]
    cleared = []
    for name, job in jobs.items():
        runs = [step["with"] for step in job["steps"] if step.get("uses") == "./"]
        samples = [
            w for w in runs if w.get("sarif-output") != "" and w.get("upload-sarif") != "false"
        ]
        clear = [s for s in job["steps"] if "upload-sarif@" in s.get("uses", "")]
        for sample, upload in zip(samples, clear, strict=True):
            assert sample["upload-sarif"] == "${{ github.event_name != 'push' }}"
            assert upload["if"] == "github.event_name == 'push'"
            assert "category" not in upload["with"]
            cwd = tmp_path / name
            cwd.mkdir()
            tool = {"driver": {"name": "ZIRAN"}}
            report = {"runs": [{"tool": tool, "results": [{"ruleId": "BL001"}]}] * 2}
            written = sample.get("sarif-output", ACTION["inputs"]["sarif-output"]["default"])
            (cwd / written).write_text(json.dumps(report))
            for step in job["steps"][: job["steps"].index(upload)]:
                if step.get("if") == upload["if"]:
                    subprocess.run(["bash", "-ec", step["run"]], cwd=cwd, timeout=30, check=True)
            sent = json.loads((cwd / upload["with"]["sarif_file"]).read_text())
            assert sent == {"runs": [{"tool": tool, "results": []}] * 2}
            cleared.append(name)
    # GitHub makes the category from the workflow path and the job id: a renamed job clears nothing
    assert cleared == ["test-ci-command", "test-audit-command", "test-audit-claude-code-plugin"]
