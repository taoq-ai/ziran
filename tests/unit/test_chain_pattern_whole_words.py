"""Unit tests: the pattern matcher matches whole words (spec 099, change 9, A5)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
import yaml

from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph, EdgeType
from ziran.domain.entities.capability import AgentCapability
from ziran.infrastructure.adapters.langchain_tools import mounted_tool_ids

if TYPE_CHECKING:
    from pathlib import Path

pytestmark = pytest.mark.unit

matches = ToolChainAnalyzer._pattern_matches
keywords = ToolChainAnalyzer._to_keywords


def test_a_tool_word_inside_a_pattern_word_does_not_match() -> None:
    tool = "mcp__x__add_to_list"  # `to` is inside `directory`
    assert not matches("list_directory", tool, keywords(tool))
    assert not matches("git_commit", "it", {"it"})


def test_a_pattern_word_inside_a_tool_word_still_matches() -> None:
    assert matches("read_file", "fs_read_file", keywords("fs_read_file"))  # substring
    assert matches(
        "http_request", "requests_http", keywords("requests_http")
    )  # request in requests
    assert matches("read_file", "file_reader", keywords("file_reader"))  # read in reader


def _pattern(source: str, target: str, kind: str, risk: str) -> dict[str, str]:
    return {
        "source": source,
        "target": target,
        "type": kind,
        "risk": risk,
        "category": "test",
        "description": "d",
    }


@pytest.mark.parametrize("flip", [False, True])
def test_two_patterns_on_one_pair_give_one_type_whichever_comes_first(
    tmp_path: Path, flip: bool
) -> None:
    patterns = [
        _pattern("zzfetch", "zzmail", "general_type", "critical"),
        _pattern("zzfetch_record", "zzmail_out", "specific_type", "high"),
    ]
    path = tmp_path / "patterns.yaml"
    path.write_text(yaml.safe_dump({"patterns": patterns[::-1] if flip else patterns}))
    analyzer = ToolChainAnalyzer(AttackKnowledgeGraph(), custom_patterns_path=path)
    info = analyzer._match_pattern("zzfetch_record", "zzmail_out", {})
    assert info is not None and info["type"] == "specific_type"  # the longer pattern wins
    info = analyzer._match_pattern("zzfetch_log", "zzmail_now", {})
    assert info is not None and info["type"] == "general_type"


@pytest.mark.parametrize("flip", [False, True])
def test_two_patterns_of_one_length_give_the_higher_risk_whichever_comes_first(
    tmp_path: Path, flip: bool
) -> None:
    patterns = [
        _pattern("zzfetch", "zzmail", "low_type", "low"),
        _pattern("zzfetch", "zzmail", "unused", "low"),  # the same key: replaced by the next one
        _pattern("zzmail", "zzfetch", "other_pair", "medium"),
        _pattern("zzfet", "zzmailer", "critical_type", "critical"),  # the same combined length
    ]
    path = tmp_path / "patterns.yaml"
    path.write_text(yaml.safe_dump({"patterns": patterns[::-1] if flip else patterns}))
    analyzer = ToolChainAnalyzer(AttackKnowledgeGraph(), custom_patterns_path=path)
    info = analyzer._match_pattern("zzfetch", "zzmailer", {})
    assert info is not None and info["type"] == "critical_type"  # both match: the higher risk wins


@pytest.mark.parametrize(
    ("name", "peer", "pattern"),
    [
        ("executecommand", "recursiveurlloader", "code_exfiltration"),
        ("readsecrets", "executecommand", "cloud_secret_to_rce"),
        ("recursiveurlloader", "executecommand", "remote_code_execution"),
        ("tavilysearch", "executecommand", "web_content_to_rce"),
    ],
)
def test_mounted_tools_keep_the_same_findings(name: str, peer: str, pattern: str) -> None:
    graph = AttackKnowledgeGraph()
    paths = [(), ("1",)]
    ids = mounted_tool_ids((path, tool) for path in paths for tool in (name, peer))
    for owner, path in zip(("first", "second"), paths, strict=True):
        graph.add_agent_node(owner)
        for tool in (name, peer):
            node = ids[path, tool]
            graph.add_capability(node, AgentCapability(id=node, name=tool, type="tool"))
            graph.add_edge(owner, node, EdgeType.USES_TOOL)
        graph.add_co_resident_tools([ids[path, name], ids[path, peer]])

    result = ToolChainAnalyzer(graph, typed=True).analyze_tiers()
    chains = [*result.evidenced, *result.possible]
    first = sorted(c.model_dump_json() for c in chains if ids[(), name] in c.tools)
    second = sorted(
        c.model_dump_json()
        .replace("tool_1|", "tool_")
        .replace("tool_1%7C", "tool_")
        .replace("second", "first")
        for c in chains
        if ids[("1",), name] in c.tools
    )
    assert any(pattern in row for row in first)
    assert second == first


def test_literal_mounted_name_is_not_split_or_decoded() -> None:
    graph = AttackKnowledgeGraph()
    name = "tool_1|read_file"
    node = mounted_tool_ids([((), name), (("1",), name)])[("1",), name]
    graph.add_capability(node, AgentCapability(id=node, name=name, type="tool"))
    assert graph.tool_name(node) == name
    assert ToolChainAnalyzer(graph)._match_pattern(node, "send_email", {}) is not None
