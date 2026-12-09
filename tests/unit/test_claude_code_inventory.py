"""Tool inventory in the static Claude Code audit."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import TYPE_CHECKING
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from ziran.domain.entities.registry import ManifestSnapshot, ToolDescriptor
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
    assert inventories["helper"]["tools"]["Read"] == "inherited"
    assert inventories["helper"]["completeness"] == "unresolved"
    assert inventories["helper"]["reason"]
    chains = {(row["agent"], tuple(row["tools"])) for row in data["findings"]}
    assert ("explicit", ("Read", "WebFetch")) in chains
    tool = "mcp__chat__post_message"
    assert (("helper", ("Read", tool)) in chains) == expected
    assert (inventories["helper"]["tools"].get(tool) == "snapshot") == expected
