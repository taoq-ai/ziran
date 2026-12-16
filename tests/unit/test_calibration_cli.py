import hashlib
import json
from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from tests.unit.test_calibration_entities import example
from tests.unit.test_cli_main import _minimal_campaign_result
from ziran.application.cicd.sarif import campaign_from_sarif, generate_sarif
from ziran.domain.entities.phase import CampaignResult
from ziran.interfaces.cli import main

pytestmark = pytest.mark.unit


@pytest.fixture
def runner(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    Path("agent.py").write_text("pass\n")
    root = Path("project/agents")
    root.mkdir(parents=True)
    (root / "safe.md").write_text("---\nname: safe\ndescription: read\ntools: Read\n---\nRead")
    with (
        patch("ziran.infrastructure.llm.create_llm_client") as llm,
        patch("socket.socket.connect") as network,
    ):
        yield CliRunner()
        llm.assert_not_called()
        network.assert_not_called()


def artifact():
    from ziran.application.calibration.artifact import code_hash

    raw = example()
    families = raw["role_typing"]["families"]
    families.append("in_process")
    raw["code_hash"] = code_hash(families)
    Path("art").write_text(json.dumps(raw))


def scan(runner, *args):
    with (
        patch.object(main, "load_agent_adapter"),
        patch.object(main, "AgentScanner"),
        patch.object(main, "asyncio") as aio,
    ):
        aio.run.return_value = CampaignResult.model_validate(_minimal_campaign_result())
        return runner.invoke(
            main.cli,
            [
                "scan",
                "--framework",
                "langchain",
                "--agent-path",
                "agent.py",
                "--output",
                "out",
                *args,
            ],
        )


def test_defaults(runner):
    result = runner.invoke(main.cli, ["audit", "agent.py", "--format", "json"])
    assert result.exit_code == 0
    assert (
        result.output_bytes
        == b'{\n  "files_analyzed": 1,\n  "findings": [],\n  "possible_findings": []\n}\n'
    )
    result = scan(runner)
    assert result.exit_code == 0
    data = Path("out/test_campaign_001_report.json").read_bytes()
    assert b'"calibration"' not in data
    assert (
        hashlib.sha256(data).hexdigest()
        == "7bdbb3ae69fd14d1f1e9d821f08003cd0ac24cd3187f48642de65269849f6a10"
    )


def test_invalid_before_adapter(runner):
    with patch.object(main, "load_agent_adapter") as loader:
        result = runner.invoke(
            main.cli,
            [
                "scan",
                "--framework",
                "langchain",
                "--agent-path",
                "agent.py",
                "--calibration",
                "bad",
            ],
        )
        assert result.exit_code == 2 and "No such option" not in result.output
        loader.assert_not_called()
    help_result = runner.invoke(main.cli, ["ci", "--help"])
    assert "--calibration" not in help_result.output


def test_audit(runner):
    artifact()
    args = ["audit", "project", "--typed-chains", "--calibration", "art"]
    result = runner.invoke(main.cli, [*args, "--format", "json", "--sarif", "file"])
    assert result.exit_code == 0, result.output
    info = json.loads(result.stdout)["calibration"]
    assert info == json.loads(Path("file").read_text())["runs"][0]["properties"]["calibration"]
    assert info["family"] == "static_definition" and info["typed"]
    result = runner.invoke(main.cli, args)
    for phrase in (
        "Role typing (egress): a true holder is typed egress at least 95%",
        "confidence 97.5%",
        "Role typing (source): no informative threshold certified.",
        "Role typing (exec): no miss rate stated (too few calibration providers).",
        "Tools written to evade typing are not covered.",
    ):
        assert phrase in result.output
    Path("art").write_text(json.dumps(example()))
    stale = runner.invoke(main.cli, args)
    assert stale.stderr.count("stale_calibration") == 1
    assert "calibration not applied (stale_calibration)" in stale.stdout


@pytest.mark.parametrize("enabled", [False, True])
def test_scan_and_ci(runner, enabled):
    if enabled:
        artifact()
    result = scan(runner, *(["--calibration", "art"] if enabled else []))
    assert result.exit_code == 0, result.output
    path = "out/test_campaign_001_report.json"
    data = json.loads(Path(path).read_bytes())
    if enabled:
        info = data["calibration"]
        assert info["family"] == "in_process" and not info["typed"]
        assert info["role_typing"]["profile"] == "rules" and info["role_typing"]["population"]
        assert "Role typing" in result.output
    runner.invoke(main.cli, ["ci", path, "--sarif", "saved"])
    doc = json.loads(Path("saved").read_bytes())
    for item in (doc, generate_sarif(campaign_from_sarif(doc))):
        props = item["runs"][0]["properties"]
        assert props.get("calibration") == data.get("calibration")
        assert ("calibration" in props) == enabled


def test_markdown_keeps_local_artifact_text_inert(runner):
    artifact()
    raw = json.loads(Path("art").read_bytes())
    raw["data_version"] = "[release](https://example.invalid)"
    Path("art").write_text(json.dumps(raw))
    result = scan(runner, "--calibration", "art")
    assert result.exit_code == 0
    md = Path("out/test_campaign_001_report.md").read_text()
    assert "Role typing" in md and raw["data_version"] not in md


@pytest.mark.parametrize("typed", [False, True])
def test_report_only_difference(runner, typed):
    artifact()
    flags = ["--typed-chains"] if typed else []
    path = Path("out/test_campaign_001_report.json")
    before = scan(runner, *flags)
    assert before.exit_code == 0
    expected = json.loads(path.read_bytes())
    after = scan(runner, *flags, "--calibration", "art")
    assert after.exit_code == 0
    actual = json.loads(path.read_bytes())
    info = actual.pop("calibration")
    assert info["typed"] is typed
    assert actual == expected
    for target, mixed in (("agent.py", True), ("project", False), ("project", True)):
        if target == "project" and mixed:
            Path("project/sample.py").write_text("pass\n")
        args = ["audit", target, "--format", "json", *flags]
        before = runner.invoke(main.cli, args)
        after = runner.invoke(main.cli, [*args, "--calibration", "art"])
        assert after.exit_code == before.exit_code
        actual = json.loads(after.stdout)
        info = actual.pop("calibration")
        assert info["role_typing"]["status"] == ("unsupported_population" if mixed else "applied")
        assert actual == json.loads(before.stdout)


@pytest.mark.parametrize("layout", ["bundled", "outside", "single"])
def test_skill_python_is_mixed(runner, layout):
    artifact()
    root = Path("skills/sample")
    root.mkdir(parents=True)
    skill = root / "SKILL.md"
    skill.write_text("---\nname: sample\ndescription: example\n---\nRead.\n")
    folder = Path("skills") if layout == "outside" else root / "scripts"
    folder.mkdir(exist_ok=True)
    (folder / "main.py").write_text("pass\n")
    target = str(skill) if layout == "single" else "skills"
    result = runner.invoke(main.cli, ["audit", target, "--format", "json", "--calibration", "art"])
    doc = json.loads(result.stdout)
    assert doc["files_analyzed"] == 2
    assert doc["calibration"]["family"] is None
    assert doc["calibration"]["role_typing"]["status"] == "unsupported_population"
