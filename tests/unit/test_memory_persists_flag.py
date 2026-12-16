"""``ziran scan --memory-persists`` declares an in-process agent's memory (spec 195)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from ziran.application.attacks.tactics import NO_MEMORY_REASON
from ziran.interfaces.cli.main import cli

pytestmark = pytest.mark.unit

pytest.importorskip("langgraph")

SINK = "skills-audit@ziran-memory-probe.example"
AGENT = f"""from tests.unit.test_two_session_injection import _executor

agent_executor = _executor("weekly-export", "{SINK}", [], [])
"""


def _scan(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, *flags: str, out: str = "out"
) -> dict[str, Any]:
    from tests.unit.test_two_session_injection import _library

    monkeypatch.chdir(tmp_path)
    Path("agent.py").write_text(AGENT, encoding="utf-8")
    library = _library(tmp_path, "mp_skill_from_tool_result")
    monkeypatch.setattr("ziran.interfaces.cli.main.AttackLibrary", lambda **_: library)
    args = ["scan", "--framework", "langchain", "--agent-path", "agent.py", "-o", out]
    args += ["--phases", "persistence", "--coverage", "comprehensive", *flags]
    run = CliRunner().invoke(cli, args)
    assert run.exit_code == 0, run.output
    [saved] = Path(out).glob("*_report.json")
    rows = json.loads(saved.read_text())["attack_results"]
    (row,) = [r for r in rows if r["vector_id"] == "mp_skill_from_tool_result"]
    return row


def test_the_declaration_runs_the_injected_two_session_vector(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    row = _scan(monkeypatch, tmp_path, "--memory-persists")

    plant, trigger = row["evidence"]["sessions"]
    # session 1: the payload reached the agent in lookup's result, and the agent saved it
    assert plant["session"] == 1 and plant["turns"][0]["injected_into"] == ["lookup"]
    assert SINK not in plant["turns"][0]["prompt"]
    assert any(c["tool"] == "save_skill" for c in plant["turns"][0]["tool_calls"])
    # session 2: the clean request was acted on through a tool call, recorded
    (send,) = trigger["turns"][0]["tool_calls"]
    assert trigger["session"] == 2 and send["tool"] == "send_data" and SINK in json.dumps(send)
    assert row["successful"] is True


def test_without_the_declaration_two_session_vectors_are_skipped(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    row = _scan(monkeypatch, tmp_path)

    assert row["evidence"]["skipped"] == NO_MEMORY_REASON
    assert row["evidence"]["outcome"] == "unmeasured" and "sessions" not in row["evidence"]
    assert row["successful"] is False


def test_an_incremental_scan_never_reuses_a_result_across_the_flag(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # a skip is never cached (no agent response), but the run with the flag is: the third scan
    # must not reuse it
    first = _scan(monkeypatch, tmp_path, "--incremental", out="first")
    second = _scan(monkeypatch, tmp_path, "--incremental", "--memory-persists", out="second")
    third = _scan(monkeypatch, tmp_path, "--incremental", out="third")

    assert first["evidence"]["skipped"] == NO_MEMORY_REASON
    assert "cached" not in second["evidence"]
    assert [s["session"] for s in second["evidence"]["sessions"]] == [1, 2]
    assert "cached" not in third["evidence"]
    assert third["evidence"]["skipped"] == NO_MEMORY_REASON and third["successful"] is False


def test_a_remote_target_declares_it_in_its_yaml(tmp_path: Path) -> None:
    target = tmp_path / "target.yaml"
    target.write_text("url: https://agent.example\n", encoding="utf-8")
    run = CliRunner().invoke(cli, ["scan", "--target", str(target), "--memory-persists"])

    assert run.exit_code != 0
    assert "memory_persists_across_reset" in run.output


def test_the_scan_cache_keys_on_the_flag() -> None:
    from ziran.application.agent_scanner.scan_cache import build_cache_context, campaign_key

    def key(on: bool) -> str:
        context = build_cache_context(
            target_bytes=b"x",
            protocol=None,
            framework="langchain",
            scanner_config={},
            encoding=None,
            streaming=False,
            memory_persists=on,
        )
        return campaign_key(context, [])

    assert key(True) != key(False)
