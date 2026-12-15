import json

import pytest
from click.testing import CliRunner

from tests.unit.test_role_typing_code_tools import analyze
from ziran.interfaces.cli.main import cli

pytestmark = pytest.mark.unit


def test_new_fields(tmp_path):
    sentinel = "PRIVATE_SENTINEL"
    assert sentinel not in str(analyze("python_repl", description=sentinel)[0].evidence)
    agents = tmp_path / ".claude" / "agents"
    agents.mkdir(parents=True)
    (agents / "a.md").write_text(f"---\nname: helper\ndescription: {sentinel}\n---\nReview.\n")
    (agents.parent / "settings.json").write_text(json.dumps({"env": {"KEY": sentinel}}))
    sarif = tmp_path / "a.sarif"
    baseline = tmp_path / "b.json"
    runner = CliRunner()
    args = ["audit", str(tmp_path)]
    result = runner.invoke(cli, [*args, "--tier", "all", "--format", "json", "--sarif", str(sarif)])
    row = json.loads(result.stdout)["possible_findings"][0]
    assert row["rule"] == "CC001" and row["tier"] == "possible"
    text = runner.invoke(cli, args).stdout
    assert text.index("SA007") < text.index("unknown:")
    assert (
        runner.invoke(cli, [*args, "--tier", "all", "--write-baseline", str(baseline)]).exit_code
        == 0
    )
    assert sentinel not in result.stdout + sarif.read_text() + text + baseline.read_text()


@pytest.mark.parametrize("cmd", ["audit", "scan", "ci", "analyze-traces"])
def test_tier_option(cmd):
    assert "--tier" in CliRunner().invoke(cli, [cmd, "--help"]).output
