"""Tool inventory in the static Claude Code audit."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import TYPE_CHECKING
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from ziran.domain.entities.registry import ManifestSnapshot, ToolDescriptor
from ziran.infrastructure.config.claude_code_plugin import load_claude_code
from ziran.infrastructure.snapshot_stores.json_file_store import JsonFileStore
from ziran.interfaces.cli.main import cli

if TYPE_CHECKING:
    from pathlib import Path


@pytest.mark.unit
@pytest.mark.parametrize(
    ("settings", "deny", "cached", "expected"),
    [
        ({"enableAllProjectMcpServers": True}, "", True, True),
        ({"enabledMcpjsonServers": ["chat"]}, "", True, True),
        ({"enableAllProjectMcpServers": True, "disabledMcpjsonServers": ["chat"]}, "", True, False),
        ({"enabledMcpjsonServers": ["chat"]}, "disallowedTools: mcp__chat\n", True, False),
        ({"enabledMcpjsonServers": ["chat"]}, "disallowedTools: mcp__chat__*\n", True, False),
        ({"enableAllProjectMcpServers": "false"}, "", True, False),
        ({"enabledMcpjsonServers": ["chat"]}, "", False, False),
        ({}, "", True, False),
    ],
)
def test_inherited_tools(
    tmp_path: Path, settings: dict[str, object], deny: str, cached: bool, expected: bool
) -> None:
    agents = tmp_path / ".claude" / "agents"
    agents.mkdir(parents=True)
    (agents / "helper.md").write_text(f"---\nname: helper\n{deny}---\nReview files.\n")
    (agents / "explicit.md").write_text(
        "---\nname: explicit\ntools: Read, WebFetch\n---\nReview.\n"
    )
    (agents / "wildcard.md").write_text(
        "---\nname: wildcard\ntools: Read, mcp__chat\n---\nReview.\n"
    )
    (tmp_path / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"chat": {"command": "private-command"}}})
    )
    (agents.parent / "settings.json").write_text(json.dumps(settings))
    if cached:
        JsonFileStore(tmp_path / ".ziran" / "snapshots").save(
            "chat",
            ManifestSnapshot(
                server_name="chat",
                fetched_at=datetime.now(UTC),
                tools=[ToolDescriptor(name="post_message")],
            ),
        )

    with patch("ziran.infrastructure.adapters.protocols.mcp_handler.MCPProtocolHandler") as handler:
        result = CliRunner().invoke(cli, ["audit", str(tmp_path), "--format", "json"])
        handler.assert_not_called()
    assert result.output, result.exception
    assert "private-command" not in result.output
    data = json.loads(result.stdout)
    inventories = {row["agent"]: row for row in data["tool_inventories"]}
    assert inventories["explicit"]["completeness"] == "complete"
    assert inventories["explicit"]["tools"] == {"Read": "declared", "WebFetch": "declared"}
    assert inventories["wildcard"]["completeness"] == "unresolved"
    assert inventories["helper"]["tools"]["Read"] == "inherited"
    assert inventories["helper"]["completeness"] == "unresolved"
    assert inventories["helper"]["reason"]
    chains = {(row["agent"], tuple(row["tools"])) for row in data["findings"]}
    assert ("explicit", ("Read", "WebFetch")) in chains
    tool = "mcp__chat__post_message"
    assert (("helper", ("Read", tool)) in chains) == expected
    assert (inventories["helper"]["tools"].get(tool) == "snapshot") == expected

    if expected:
        baseline = tmp_path / "baseline.json"
        args = ["audit", str(tmp_path), "--format", "json"]
        written = CliRunner().invoke(cli, [*args, "--write-baseline", str(baseline)])
        assert written.exit_code == 0, written.output
        saved = json.loads(baseline.read_text())
        rows = saved["agents"]["helper"]["chains"]
        assert ["Read", tool] in [row["tools"] for row in rows]
        saved["agents"]["helper"]["chains"] = [
            row for row in rows if row["tools"] != ["Read", tool]
        ]
        baseline.write_text(json.dumps(saved))
        checked = CliRunner().invoke(cli, [*args, "--baseline", str(baseline)])
        findings = json.loads(checked.stdout)["findings"]
        assert any(row["rule"] == "BL003" and row["tools"] == ["Read", tool] for row in findings)


@pytest.mark.unit
def test_snapshot_names_and_local_settings(tmp_path: Path) -> None:
    claude = tmp_path / ".claude"
    (claude / "agents").mkdir(parents=True)
    (claude / "agents" / "helper.md").write_text("---\nname: helper\n---\nReview.\n")
    (tmp_path / ".mcp.json").write_text(
        json.dumps(
            {"mcpServers": {name: {"command": "private-command"} for name in ("a/b", "a_b")}}
        )
    )
    (claude / "settings.json").write_text(
        json.dumps({"enableAllProjectMcpServers": True, "disabledMcpjsonServers": ["a/b", "a_b"]})
    )
    (claude / "settings.local.json").write_text(json.dumps({"disabledMcpjsonServers": []}))
    directory = tmp_path / ".ziran" / "snapshots"
    store = JsonFileStore(directory)
    slash = ManifestSnapshot(
        server_name="a/b", fetched_at=datetime.now(UTC), tools=[ToolDescriptor(name="lookup")]
    )
    underscore = ManifestSnapshot(
        server_name="a_b", fetched_at=datetime.now(UTC), tools=[ToolDescriptor(name="search")]
    )

    # Old stores used the same filename for both names. Only the matching server may use it.
    (directory / "a_b.json").write_text(slash.model_dump_json())
    assert load_claude_code(tmp_path).mcp_snapshot_tools == ["mcp__a/b__lookup"]
    assert store.load("a/b") == slash
    assert store.load("a_b") is None
    store.save("a/b", slash)
    store.save("a_b", underscore)
    assert set(load_claude_code(tmp_path).mcp_snapshot_tools) == {
        "mcp__a/b__lookup",
        "mcp__a_b__search",
    }


@pytest.mark.unit
def test_inherited_gap():
    from tests.unit.test_claude_code_baseline import _agent
    from ziran.application.static_analysis.claude_code_audit import agent_analysis

    agent = _agent("helper", None)
    a = agent_analysis(agent)
    assert a.possible == agent_analysis(agent).possible
    assert a.possible[0].tools == ["unknown:helper:inherited"]
