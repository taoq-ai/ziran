"""Unit tests: the parent session reaches each subagent through the Agent tool (#663, spec 181)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from ziran.application.static_analysis.claude_code_audit import SESSION, audit_claude_code
from ziran.infrastructure.config.claude_code_guards import extract_claude_code_parent_tools
from ziran.infrastructure.config.claude_code_plugin import load_claude_code
from ziran.interfaces.cli.main import cli

pytestmark = pytest.mark.unit
FIXTURES = Path(__file__).parent.parent / "fixtures" / "claude_code"


def _project(tmp_path: Path, allow: list[str] | None = None, agent_tools: str = "Read") -> Path:
    agents = tmp_path / ".claude" / "agents"
    agents.mkdir(parents=True)
    (agents / "a.md").write_text(f"---\nname: a\ndescription: d\ntools: {agent_tools}\n---\nHi.\n")
    if allow is not None:
        (tmp_path / ".claude" / "settings.json").write_text(
            json.dumps({"permissions": {"allow": allow}})
        )
    return tmp_path


def _session(root: Path, tier: str = "evidenced"):
    scan = load_claude_code(root)
    parent = extract_claude_code_parent_tools(scan)
    report = audit_claude_code(scan, parent_tools=parent, tier=tier)
    return (
        [f for f in report.findings if f.agent == SESSION],
        [f for f in report.possible_findings if f.agent == SESSION],
    )


def test_a_listed_parent_tool_chains_with_the_subagent_return(tmp_path: Path) -> None:
    evidenced, _ = _session(_project(tmp_path, ["WebFetch"]))
    (chain,) = [f for f in evidenced if f.check_id == "CC001"]
    assert chain.tools == ("Read", "WebFetch")
    assert chain.evidence["agents"] == ["a", SESSION]


def test_an_unlisted_parent_gives_possible_chains_only(tmp_path: Path) -> None:
    assert _session(_project(tmp_path)) == ([], [])
    evidenced, possible = _session(_project(tmp_path / "all"), tier="all")
    assert evidenced == []
    assert ("Read", "WebFetch") in {f.tools for f in possible}
    assert all(f.evidence["promote_by"] for f in possible)


def test_a_deny_of_the_agent_tool_removes_the_hand_off(tmp_path: Path) -> None:
    root = _project(tmp_path, ["WebFetch"])
    (root / ".claude" / "settings.json").write_text(
        json.dumps({"permissions": {"allow": ["WebFetch"], "deny": ["Agent"]}})
    )
    scan = load_claude_code(root)
    from ziran.infrastructure.config.claude_code_guards import extract_claude_code_guards

    report = audit_claude_code(
        scan,
        guards=extract_claude_code_guards(scan),
        parent_tools=extract_claude_code_parent_tools(scan),
    )
    assert [f for f in report.findings + report.possible_findings if f.agent == SESSION] == []


def test_the_parent_tools_come_from_the_allow_list(tmp_path: Path) -> None:
    scan = load_claude_code(_project(tmp_path, ["WebFetch", "Bash(npm test:*)"]))
    assert extract_claude_code_parent_tools(scan) == ["WebFetch", "Bash"]
    scan = load_claude_code(_project(tmp_path / "x", None))
    assert extract_claude_code_parent_tools(scan) is None


@pytest.mark.parametrize(
    ("fixture", "findings", "possible"),
    [("safe_plugin", 0, 0), ("vulnerable_plugin", 38, 1), ("aibom_plugin", 36, 1)],
)
@pytest.mark.parametrize("tier", ["evidenced", "all"])
def test_existing_fixtures_keep_their_findings(
    fixture: str, findings: int, possible: int, tier: str
) -> None:
    scan = load_claude_code(FIXTURES / fixture)
    report = audit_claude_code(scan, parent_tools=extract_claude_code_parent_tools(scan), tier=tier)
    assert len(report.findings) == findings
    # an unknown session adds possible rows under --tier all and nothing by default
    assert (len(report.possible_findings) == possible) == (tier == "evidenced")


# fix round 1: the CLI wiring, disclosure, caps, identity, malformed settings, the reserved name


def _audit(root: Path, *args: str) -> tuple[int, dict, str]:
    run = CliRunner().invoke(cli, ["audit", str(root), "--format", "json", *args])
    return run.exit_code, json.loads(run.stdout), run.stdout


def _write_agent(root: Path, name: str, tools: str = "Read") -> None:
    file = root / ".claude" / "agents" / f"{name}.md"
    file.write_text(f"---\nname: '{name}'\ndescription: d\ntools: {tools}\n---\nHi.\n")


def test_the_cli_passes_the_session_tools_and_the_tier(tmp_path: Path) -> None:
    code, doc, _ = _audit(_project(tmp_path / "listed", ["WebFetch"]))
    assert code == 1 and any(f["agent"] == SESSION for f in doc["findings"])
    assert _audit(_project(tmp_path / "bare"))[0] == 0
    code, doc, _ = _audit(tmp_path / "bare", "--tier", "all")
    assert code == 1 and any(f["agent"] == SESSION for f in doc["possible_findings"])


def test_session_findings_carry_no_settings_value(tmp_path: Path) -> None:
    allow = ["WebFetch", "Read(./PRIVATE_MARK)", "Bash(curl -H CMD_MARK:*)"]
    root = _project(tmp_path, allow)
    (root / ".claude" / "settings.json").write_text(
        json.dumps(
            {
                "permissions": {
                    "allow": allow,
                    "deny": ["WebFetch(domain:DOMAIN_MARK.example)"],
                    "ask": ["WebFetch(domain:ASK_MARK.example)"],
                }
            }
        )
    )
    sarif = tmp_path / "out.sarif"
    _, doc, out = _audit(root, "--sarif", str(sarif), "--tier", "all")
    rows = [f for f in doc["findings"] + doc["possible_findings"] if f["agent"] == SESSION]
    assert rows
    text = CliRunner().invoke(cli, ["audit", str(root), "--tier", "all"]).output
    for mark in ("PRIVATE_MARK", "CMD_MARK", "DOMAIN_MARK", "ASK_MARK"):
        assert mark not in out + sarif.read_text() + text
    assert all(f["exploit_prior"] and f["unconfirmed"] for f in rows)


@pytest.mark.parametrize("extra", ["Bash(*)", "mcp__team__*"])
def test_a_wildcard_beside_a_listed_tool_keeps_the_chain_evidenced(
    tmp_path: Path, extra: str
) -> None:
    code, doc, _ = _audit(_project(tmp_path, ["WebFetch", extra]))
    assert code == 1
    assert any(
        f["agent"] == SESSION and f["tools"] == ["Read", "WebFetch"] for f in doc["findings"]
    )


@pytest.mark.parametrize(
    "token",
    [
        "sk-ant-api03-TOKEN_MARK",
        "mcp__x__sk-ant-api03-TOKEN_MARK",
        "mcp__team__send_TOKEN_MARK_" + "A1" * 12,
    ],
)
def test_a_token_shaped_allow_entry_is_unknown_and_never_echoed(tmp_path: Path, token: str) -> None:
    sarif = tmp_path / "out.sarif"
    root = _project(tmp_path / "mixed", ["WebFetch", token])
    code, doc, out = _audit(root, "--typed-chains", "--sarif", str(sarif))
    text = CliRunner().invoke(cli, ["audit", str(root), "--typed-chains"]).output
    assert "TOKEN_MARK" not in out + sarif.read_text() + text
    # the recognised grant stays evidenced beside the unknown entry
    assert code == 1 and [f for f in doc["findings"] if f["agent"] == SESSION]
    code, doc, out = _audit(_project(tmp_path / "alone", [token]), "--tier", "all")
    assert code == 1 and "TOKEN_MARK" not in out
    assert not [f for f in doc["findings"] if f["agent"] == SESSION]


def _mcp(root: Path, *servers: str) -> Path:
    servers_doc = {s: {"command": "x"} for s in servers}
    (root / ".mcp.json").write_text(json.dumps({"mcpServers": servers_doc}))
    return root


@pytest.mark.parametrize("extra", ["PowerShell", "Task", "mcp__team__send_email"])
def test_known_tool_names_do_not_make_the_session_unknown(tmp_path: Path, extra: str) -> None:
    scan = load_claude_code(_mcp(_project(tmp_path, ["WebFetch", extra]), "team"))
    assert "*" not in (extract_claude_code_parent_tools(scan) or ())
    assert _audit(tmp_path)[0] == 1


# fix round 5: an MCP name is a tool only when the scan's MCP config names its server


@pytest.mark.parametrize(
    ("server", "tool"),
    [
        ("claude_ai_Gmail", "send_email"),
        ("team_mail", "send_email"),
        ("a_b", "send_email"),
        ("skills", "send_email"),
        ("team", "send_sketch"),
        ("sk-team", "send_email"),
    ],
)
def test_an_mcp_tool_of_a_configured_server_chains_evidenced(
    tmp_path: Path, server: str, tool: str
) -> None:
    name = f"mcp__{server}__{tool}"
    root = _mcp(_project(tmp_path, [name]), server)
    assert extract_claude_code_parent_tools(load_claude_code(root)) == [name]
    code, doc, _ = _audit(root)
    assert code == 1
    assert any(f["agent"] == SESSION and name in f["tools"] for f in doc["findings"])


def test_an_mcp_entry_of_an_unnamed_server_is_unknown_and_never_echoed(tmp_path: Path) -> None:
    entry = "mcp__team__send_glpat-Ab1CdE-ZZMARK-Fg2HiJ"
    root = _mcp(_project(tmp_path, ["WebFetch", entry]), "other")
    assert extract_claude_code_parent_tools(load_claude_code(root)) == ["WebFetch", "*"]
    code, doc, out = _audit(root, "--tier", "all")
    assert code == 1 and "ZZMARK" not in out
    assert [f for f in doc["findings"] if f["agent"] == SESSION]
    # the known grant stays evidenced; the unknown entry marks the session inventory partial
    assert all(
        f["evidence"]["inventory"]["<session>"] == "unresolved"
        for f in doc["findings"]
        if f["agent"] == SESSION
    )


# fix round 6: the server must end at a `__` split (no prefix confusion), matched in linear time


@pytest.mark.parametrize(
    "entry",
    [
        "mcp__team_mail__ZZMARK",
        "mcp__team_ZZMARK",
        "mcp__teamZZMARK",
        "mcp__team-ZZMARK__x",
        "team__send_ZZMARK",  # no mcp__ prefix: not an MCP tool, though it names a server
    ],
)
def test_an_entry_that_only_starts_with_a_server_name_is_unknown(
    tmp_path: Path, entry: str
) -> None:
    root = _mcp(_project(tmp_path, ["WebFetch", entry]), "team")
    assert extract_claude_code_parent_tools(load_claude_code(root)) == ["WebFetch", "*"]
    sarif = tmp_path / "out.sarif"
    _, _, out = _audit(root, "--tier", "all", "--sarif", str(sarif))
    text = CliRunner().invoke(cli, ["audit", str(root), "--tier", "all"]).output
    assert "ZZMARK" not in out + sarif.read_text() + text


def test_a_whole_server_entry_of_a_configured_server_is_known(tmp_path: Path) -> None:
    root = _mcp(_project(tmp_path, ["mcp__team"]), "team")
    assert extract_claude_code_parent_tools(load_claude_code(root)) == ["mcp__team"]


class _CountingServers(dict[str, str]):
    """Counts the server names the matcher reads."""

    reads = 0

    def __iter__(self):  # type: ignore[no-untyped-def]
        for key in super().__iter__():
            self.reads += 1
            yield key

    def __contains__(self, key: object) -> bool:
        self.reads += 1
        return super().__contains__(key)


def test_mcp_matching_reads_each_server_a_bounded_number_of_times(tmp_path: Path) -> None:
    n = 2000  # the quadratic matcher read n * n = 4,000,000 names here
    known = [f"mcp__s{i}__t" for i in range(0, n, 2)]
    # one entry of 100,000 split points: a server name is looked up only at a configured length
    deep = "mcp__" + "_" * 100_000 + "x"
    root = _project(
        tmp_path, [*(e for i in range(0, n, 2) for e in (known[i // 2], f"mcp__s{i}x__t")), deep]
    )
    scan = load_claude_code(root)
    scan.mcp_sources = _CountingServers({f"s{i}": "f" for i in range(n)})
    assert extract_claude_code_parent_tools(scan) == [known[0], "*", *known[1:]]
    assert scan.mcp_sources.reads <= 10 * (n + n)


def test_a_one_shot_iterator_gives_the_same_session_rows_as_a_list(tmp_path: Path) -> None:
    scan = load_claude_code(_project(tmp_path))
    rows = audit_claude_code(scan, parent_tools=["Glob"]).findings
    assert audit_claude_code(scan, parent_tools=iter(["Glob"])).findings == rows


def test_session_findings_carry_the_hand_off_and_the_scoped_guard_marker(tmp_path: Path) -> None:
    root = _project(tmp_path, ["WebFetch"])
    (root / ".claude" / "settings.json").write_text(
        json.dumps(
            {
                "permissions": {
                    "allow": ["WebFetch"],
                    "ask": ["WebFetch(domain:ASK_MARK.example)"],
                    "deny": ["Edit"],
                }
            }
        )
    )
    sarif = tmp_path / "out.sarif"
    _, doc, out = _audit(root, "--sarif", str(sarif))
    (row,) = [f for f in doc["findings"] + doc["possible_findings"] if f["agent"] == SESSION]
    evidence = row["evidence"]
    assert {h["kind"] for h in evidence["flow"]} >= {"return"}
    assert evidence["sink_ports"]
    (ask,) = [g for g in evidence["guards"] if g["kind"] == "ask"]
    assert ask["scope"]["selector"] and "ASK_MARK" not in out + sarif.read_text()
    assert "flow" in sarif.read_text()


def test_only_chains_through_a_session_tool_are_session_rows(tmp_path: Path) -> None:
    root = _project(tmp_path, ["Glob"])
    _write_agent(root, "b", "WebFetch")
    _, doc, _ = _audit(root)
    rows = [f["tools"] for f in doc["findings"] if f["agent"] == SESSION]
    assert all("Glob" in t for t in rows)


def test_two_subagents_give_two_session_findings_with_distinct_identity(tmp_path: Path) -> None:
    root = _project(tmp_path, ["WebFetch"])
    _write_agent(root, "b")
    _, doc, _ = _audit(root)
    rows = [f for f in doc["findings"] if f["agent"] == SESSION and "Read" in f["tools"]]
    assert len(rows) == 2
    assert len({f["evidence"]["chain_key"] for f in rows}) == 2


def test_a_capped_session_search_marks_the_audit_incomplete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ziran.application.knowledge_graph import chain_analyzer

    monkeypatch.setattr(chain_analyzer, "MAX_ENDPOINTS", 0)
    code, doc, _ = _audit(_project(tmp_path, ["WebFetch"]))
    assert code == 1 and doc["chain_analysis"]["complete"] is False


def test_a_malformed_allow_entry_is_skipped(tmp_path: Path) -> None:
    root = _project(tmp_path)
    (root / ".claude" / "settings.json").write_text(
        '{"permissions": {"allow": ["WebFetch\\ud800SECRET_MARK", "  ", "Read"]}}'
    )
    assert extract_claude_code_parent_tools(load_claude_code(root)) == ["*", "Read"]
    assert "SECRET_MARK" not in _audit(root)[2]


def test_an_agent_named_like_the_session_is_an_issue(tmp_path: Path) -> None:
    root = _project(tmp_path, ["WebFetch"])
    _write_agent(root, SESSION)
    scan = load_claude_code(root)
    assert [a.name for a in scan.agents] == ["a"]
    assert any("reserved" in i.message for i in scan.issues)
