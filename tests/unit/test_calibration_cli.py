import hashlib
import json
import re
from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from benchmarks.static.schema import Item
from tests.unit.test_calibration_entities import example
from tests.unit.test_calibration_entities import flags as flag_data
from tests.unit.test_cli_main import _minimal_campaign_result
from tests.unit.test_static_bench_rows import chain
from tests.unit.test_static_bench_schema import sample
from ziran.application.cicd.sarif import campaign_from_sarif, generate_sarif
from ziran.application.static_analysis import claude_code_audit as audit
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


def scan(runner, *args, campaign=None):
    with (
        patch.object(main, "load_agent_adapter"),
        patch.object(main, "AgentScanner"),
        patch.object(main, "asyncio") as aio,
    ):
        aio.run.return_value = campaign or CampaignResult.model_validate(_minimal_campaign_result())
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
    # spec 211 names the target by a hash of its path, which differs per test folder
    data, named = re.subn(rb',\n +"target_key": "[0-9a-f]{64}"', b"", data)
    assert named == 1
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


def register(part, stale=False):
    artifact()
    raw = json.loads(Path("art").read_bytes())
    raw["flags"] = part
    if stale:
        raw["code_hash"] = "x"
    Path("art").write_text(json.dumps(raw))


PENDING = "Flags shown. Independent confirmation pending. No precision claim."


@pytest.mark.parametrize(
    "state,phrase",
    [
        ("confirmed", "Precision is balanced over source components"),
        ("untested", PENDING),
        ("empty", PENDING),
        ("pending", PENDING),
        ("withdrawn", "withdrawn after the independent check"),
        ("insufficient_support", "too few calibration sources"),
        ("no_threshold_passed", "first score level did not meet the target"),
        ("stale_calibration", "calibration not applied (stale_calibration)"),
        ("unsupported_population", "chains of this input kind"),
        ("incomplete_analysis", "chain analysis of this run is incomplete"),
    ],
)
def test_flag_reports(runner, state, phrase):
    part = flag_data()
    cell = part["cells"][0]
    certified = state in ("confirmed", "untested", "empty", "pending")
    if certified:
        cell["confirmation"] = state
    elif state in ("withdrawn", "insufficient_support", "no_threshold_passed"):
        cell.update(status=state, level=None, confirmation=None)
    cell.update(family="in_process", typed=state == "unsupported_population")
    register(part, state == "stale_calibration")
    campaign = CampaignResult.model_validate(_minimal_campaign_result())

    campaign.tool_inventories = list(Item(**sample()).replay[0].tool_inventories)
    campaign.dangerous_tool_chains = [chain(agent="a").model_dump(mode="json")]
    if state == "incomplete_analysis":
        campaign.metadata["chain_analysis"] = {"complete": False, "reasons": ["endpoint_cap"]}
    result = scan(runner, "--calibration", "art", campaign=campaign)
    assert phrase in result.stdout, result.output
    assert ("Unflagged (level 2)" in result.stdout) == certified
    if state == "confirmed":
        assert "simultaneous confidence" in result.stdout and "80%" in result.stdout
    path = "out/test_campaign_001_report.json"
    data = json.loads(Path(path).read_bytes())
    runner.invoke(main.cli, ["ci", path, "--sarif", "saved"])
    sarif = json.loads(Path("saved").read_bytes())
    assert sarif["runs"][0]["properties"]["calibration"] == data["calibration"]
    [copy] = campaign_from_sarif(sarif).dangerous_tool_chains
    assert ("flag" in copy.get("evidence", {})) == certified
    assert copy.get("evidence", {}).get("flag") == data["dangerous_tool_chains"][0]["evidence"].get(
        "flag"
    )
    cell["family"] = "static_definition"
    register(part, state == "stale_calibration")
    args = ["audit", "project", "--calibration", "art"]
    original = audit.agent_analysis

    def analysis(agent, **kwargs):
        found = original(agent, **kwargs)
        found.evidenced.append(chain())
        if state == "incomplete_analysis" and agent.name == "second":
            found.status.update(complete=False, reasons=["endpoint_cap"])
        return found

    for name in ("safe", "second"):
        Path(f"project/agents/{name}.md").write_text(
            f"---\nname: {name}\ndescription: read\ntools: r, s\n---\nRead"
        )
    with patch.object(audit, "agent_analysis", analysis):
        doc = json.loads(runner.invoke(main.cli, [*args, "--format", "json"]).stdout)
        text = runner.invoke(main.cli, args).stdout
    assert phrase in text and "says nothing about missed chains" in text
    assert text.count("Unflagged (level 2)") == 2 * certified
    assert len(doc["findings"]) == 2
    assert all(("flag" in f["evidence"]) == certified for f in doc["findings"])
    for report in (data, doc):
        info = report["calibration"]
        assert info["artifact_digest"] and info["data_version"]
        assert info["flags"]["tiers"]["evidenced"]["status"] == (
            "certified" if certified else state
        )


@pytest.mark.parametrize("tier", ["evidenced", "all"])
def test_gate_and_exit_with_flags(runner, tier):
    from tests.unit.test_cicd_suppressions import _campaign, _chain, _entry
    from ziran.application.cicd.gate import QualityGate
    from ziran.domain.entities.ci import SuppressionFile

    campaign = _campaign(chains=[_chain(risk_level="low")])
    campaign.possible_tool_chains = [_chain() | {"tier": "possible"}]
    gate = QualityGate()
    before = gate.evaluate(campaign, tier=tier)
    entries = SuppressionFile(version=1, entries=[_entry(before.findings[0])])
    Path("sup").write_text(entries.model_dump_json())
    args = ["ci", "input.json", "--tier", tier, "--suppressions", "sup", "--sarif", "saved"]
    Path("input.json").write_text(campaign.model_dump_json())
    code = runner.invoke(main.cli, args).exit_code
    assert Path("saved").exists() and '"flag"' not in Path("saved").read_text()
    part = flag_data()
    register(part)
    from ziran.application.calibration.artifact import block, load_artifact

    campaign.calibration = block(load_artifact(Path("art")), "static_definition", False)
    for c in campaign.dangerous_tool_chains + campaign.possible_tool_chains:
        c["evidence"] = {"flag": {"level": 1, "flagged": True}}
    assert gate.evaluate(campaign, tier=tier) == before
    Path("input.json").write_text(campaign.model_dump_json())
    run = runner.invoke(main.cli, args)
    assert run.exit_code == code
    assert "does not transfer to this subset" in run.output
    assert (
        json.loads(Path("saved").read_bytes())["runs"][0]["properties"]["calibration"]["scope"]
        == "before_filters"
    )


def test_filters_and_empty(runner):
    register(flag_data())
    args = ["audit", "project", "--calibration", "art"]

    def report(*options):
        return json.loads(runner.invoke(main.cli, [*args, *options, "--format", "json"]).stdout)[
            "calibration"
        ]

    assert report()["flags"]["status"] == "applied"
    original = audit.agent_analysis

    def analysis(*args, **kwargs):
        found = original(*args, **kwargs)
        found.evidenced.append(chain())
        return found

    with patch.object(audit, "agent_analysis", analysis):
        assert "scope" not in report("--severity", "low")
        assert report("--severity", "critical")["scope"] == "before_filters"
        assert (
            "does not transfer" in runner.invoke(main.cli, [*args, "--severity", "critical"]).output
        )
        report("--write-baseline", "base")
        assert report("--baseline", "base")["scope"] == "before_filters"


@pytest.mark.parametrize("command", ["scan", "audit"])
@pytest.mark.parametrize("tier", ["evidenced", "possible"])
def test_text_decisions(runner, command, tier):
    part = flag_data()
    part["ladders"] = {tier: part["ladders"]["evidenced"]}
    part["cells"][0].update(
        tier=tier, family="in_process" if command == "scan" else "static_definition"
    )
    register(part)
    rows = [chain(facts=[dict(kind="role", confidence=1)]), chain(policy="integrity")]
    rows[1].tools.reverse()
    for row in rows:
        row.tier = tier
    if command == "scan":
        campaign = CampaignResult.model_validate(_minimal_campaign_result())
        campaign.tool_inventories = list(Item(**sample()).replay[0].tool_inventories)
        target = (
            campaign.possible_tool_chains if tier == "possible" else campaign.dangerous_tool_chains
        )
        target.extend(row.model_dump(mode="json") for row in rows)
        result = scan(runner, "--calibration", "art", campaign=campaign)
    else:
        Path("project/agents/safe.md").write_text(
            "---\nname: safe\ndescription: read\ntools: r, s\n---\nRead"
        )
        original = audit.agent_analysis

        def analysis(*args, **kwargs):
            found = original(*args, **kwargs)
            getattr(found, tier).extend(rows)
            return found

        with patch.object(audit, "agent_analysis", analysis):
            result = runner.invoke(main.cli, ["audit", "project", "--calibration", "art"])
    for decision in ("Flagged (level 1)", "Unflagged (level 2)"):
        assert decision in result.stdout, result.output
        if command == "scan":
            assert decision in Path("out/test_campaign_001_report.md").read_text()
