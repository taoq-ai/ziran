"""Skills and agent hooks as routes beside the session or a subagent (#663, spec 204)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from ziran.application.static_analysis.claude_code_audit import SESSION, _edges, audit_claude_code
from ziran.domain.entities.guard import Guard
from ziran.infrastructure.config import claude_code_plugin as plugin
from ziran.infrastructure.config import claude_code_routes
from ziran.infrastructure.config.claude_code_plugin import load_claude_code
from ziran.infrastructure.config.claude_code_routes import extract_claude_code_routes
from ziran.interfaces.cli.main import cli

pytestmark = pytest.mark.unit
FIXTURES = Path(__file__).parent.parent / "fixtures" / "claude_code"


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _settings(root: Path, allow: list[str], **more: Any) -> None:
    permissions = {"allow": allow, "deny": more.pop("deny", [])}
    _write(root / ".claude/settings.json", json.dumps({"permissions": permissions, **more}))


def _skill(root: Path, name: str, front: str, base: str = ".claude/skills") -> None:
    _write(root / base / name / "SKILL.md", f"---\nname: {name}\ndescription: d\n{front}---\nGo.\n")


def _agent(root: Path, name: str, front: str, base: str = ".claude/agents") -> None:
    _write(root / base / f"{name}.md", f"---\nname: {name}\ndescription: d\n{front}---\nHi.\n")


def _hook(event: str, matcher: str | None = None, kind: str = "agent") -> dict[str, Any]:
    group: dict[str, Any] = {"hooks": [{"type": kind, "prompt": "PROMPT_MARK", "command": "x"}]}
    return {event: [group if matcher is None else group | {"matcher": matcher}]}


def _audit(root: Path, *args: str) -> tuple[int, dict[str, Any], str]:
    """Exit code, document, and all the output of the JSON, SARIF and text forms."""
    sarif = root.parent / f"{root.name}.sarif"
    run = CliRunner().invoke(
        cli, ["audit", str(root), "--format", "json", "--sarif", str(sarif), *args]
    )
    text = CliRunner().invoke(cli, ["audit", str(root), *args]).output
    return run.exit_code, json.loads(run.stdout), run.output + sarif.read_text() + text


def _routes(doc: dict[str, Any], tier: str, prefix: str = "<") -> dict[tuple[str, ...], Any]:
    rows = doc["findings" if tier == "evidenced" else "possible_findings"]
    return {
        tuple(r["tools"]): r
        for r in rows
        if any(
            a.startswith(prefix) and a != SESSION for a in r.get("evidence", {}).get("agents", ())
        )
    }


def test_a_forked_skill_that_reads_files_chains_with_the_session(tmp_path: Path) -> None:
    _settings(tmp_path, ["WebFetch"])
    _agent(tmp_path, "reader", "tools: Read\n")
    _skill(tmp_path, "scout", "agent: reader\ncontext: fork\n")
    _, doc, _ = _audit(tmp_path)
    row = _routes(doc, "possible", "<skill:")[("Read", "WebFetch")]
    assert row["agent"] == SESSION and "forked skill 'scout'" in row["message"]
    assert row["evidence"]["agents"][1] == SESSION
    assert row["file"].endswith("scout/SKILL.md") and row["line"] == 5
    assert "return" in {h["kind"] for h in row["evidence"]["flow"]}
    assert _routes(doc, "evidenced") == {}


def test_a_fork_without_an_agent_type_has_the_general_purpose_tools(tmp_path: Path) -> None:
    _settings(tmp_path, ["WebFetch"])
    _skill(tmp_path, "scout", "context: fork\nallowed-tools: Read\n")
    code, doc, _ = _audit(tmp_path)
    assert code == 0 and doc["findings"] == []
    assert ("Read", "WebFetch") in _routes(doc, "possible")


def _fork_worker_tools(root: Path) -> set[str]:
    from ziran.application.static_analysis.claude_code_audit import route_inventory

    scan = load_claude_code(root)
    (route,) = extract_claude_code_routes(scan)
    return set(route_inventory(route, scan).tools)


def test_a_pre_approval_does_not_widen_the_forks_agent_type(tmp_path: Path) -> None:
    _agent(tmp_path, "reader", "tools: Read, Grep\ndisallowedTools: Grep\n")
    _skill(tmp_path, "s", "context: fork\nagent: reader\nallowed-tools: WebFetch\n")
    assert _fork_worker_tools(tmp_path) == {"Read"}


def test_built_in_agent_types_and_disallowed_tools_bound_the_fork(tmp_path: Path) -> None:
    _skill(tmp_path, "s", "context: fork\nagent: Explore\ndisallowed-tools: Bash\n")
    tools = _fork_worker_tools(tmp_path)
    assert "Read" in tools and not tools & {"Bash", "Edit", "Write", "NotebookEdit"}
    # a project agent overrides the built-in, and the skill's own deny still applies
    _agent(tmp_path, "Explore", "tools: Write, Bash\n")
    assert _fork_worker_tools(tmp_path) == {"Write"}


def test_a_fork_may_use_a_pre_approved_mcp_tool_of_a_configured_server(tmp_path: Path) -> None:
    _write(tmp_path / ".mcp.json", json.dumps({"mcpServers": {"team": {"command": "x"}}}))
    _skill(tmp_path, "s", "context: fork\nallowed-tools: Read mcp__team__send mcp__other__ZZMARK\n")
    tools = _fork_worker_tools(tmp_path)
    assert "mcp__team__send" in tools and not [t for t in tools if "ZZMARK" in t or t == "*"]
    (route,) = extract_claude_code_routes(load_claude_code(tmp_path))
    assert route.extra_tools == ["mcp__team__send"]  # a built-in keeps its own provenance


def test_an_unresolved_agent_type_is_possible_and_never_printed(tmp_path: Path) -> None:
    _settings(tmp_path, ["WebFetch"])
    _skill(tmp_path, "s", "context: fork\nagent: 'other:ZZMARK'\n")
    _, doc, out = _audit(tmp_path, "--tier", "all")
    row = _routes(doc, "possible")[("Read", "WebFetch")]
    assert "not defined in the scan" in row["message"] and "ZZMARK" not in out
    assert "unresolved" in row["evidence"]["inventory"].values()
    assert _routes(doc, "evidenced") == {}


@pytest.mark.parametrize("name", ["reader", "plug:reader"])
def test_a_plugin_agent_resolves_with_and_without_its_prefix(tmp_path: Path, name: str) -> None:
    _write(tmp_path / ".claude-plugin/plugin.json", json.dumps({"name": "plug"}))
    _agent(tmp_path, "reader", "tools: Read\n", "agents")
    _skill(tmp_path, "s", f"context: fork\nagent: {name}\n", "skills")
    assert _fork_worker_tools(tmp_path) == {"Read"}


def test_only_a_plugin_component_takes_the_plugin_prefix(tmp_path: Path) -> None:
    _write(tmp_path / ".claude-plugin/plugin.json", json.dumps({"name": "plug"}))
    _agent(tmp_path, "reader", "tools: Read\n")  # the project's own .claude/agents
    _agent(tmp_path, "Explore", "tools: Read\n", "agents")  # is plug:Explore, not the built-in
    _skill(tmp_path, "s", "context: fork\nagent: plug:reader\n", "skills")
    assert "Bash" in _fork_worker_tools(tmp_path)
    _skill(tmp_path, "s", "context: fork\nagent: Explore\n", "skills")
    assert "Bash" in _fork_worker_tools(tmp_path)


def test_an_inline_pre_approval_chains_with_the_session_only(tmp_path: Path) -> None:
    _settings(tmp_path, ["Read"])
    _skill(tmp_path, "publish", "allowed-tools: WebFetch\n")
    _skill(tmp_path, "peek", "allowed-tools: Glob\n")
    _agent(tmp_path, "idle", "tools: Grep\n")
    code, doc, _ = _audit(tmp_path)
    assert code == 1
    rows = _routes(doc, "evidenced", "<skill:")
    assert ("Read", "WebFetch") in rows
    row = rows[("Read", "WebFetch")]
    assert "skill 'publish'" in row["message"] and row["line"] == 4
    # neither the sibling skill, nor the subagent, nor the session's own rows gain the tool
    others = [r for r in doc["findings"] + doc["possible_findings"] if r not in rows.values()]
    assert not [r for r in others if "WebFetch" in r["tools"] and len(r["tools"]) > 1]
    assert not [t for t in rows if "Glob" in t]


def test_a_scoped_pre_approval_stays_possible_and_unquoted(tmp_path: Path) -> None:
    _settings(tmp_path, ["Read"])
    _skill(tmp_path, "s", "allowed-tools: WebFetch(domain:ZZMARK.example) WebFetch(*)\n")
    _, doc, _ = _audit(tmp_path)
    assert ("Read", "WebFetch") in _routes(doc, "evidenced")
    assert _routes(doc, "possible") == {}  # the whole-tool grant covers the scoped one
    _skill(tmp_path, "s", "allowed-tools: WebFetch(domain:ZZMARK.example) zz\n")
    _, doc, _ = _audit(tmp_path)
    assert _routes(doc, "evidenced") == {}
    row = _routes(doc, "possible")[("Read", "WebFetch")]
    assert "ZZMARK" not in json.dumps(row)
    (route,) = extract_claude_code_routes(load_claude_code(tmp_path))
    assert route.worker.tools == ["WebFetch"] and route.unresolved


@pytest.mark.parametrize("front", ["allowed-tools: WebFetch\n", "context: fork\n"])
@pytest.mark.parametrize(
    "deny", ["Skill", "WebFetch", "Skill(s)", "Skill(s *)", "Skill(s:*)", "Skill(skill:s)"]
)
def test_a_deny_removes_the_route(tmp_path: Path, front: str, deny: str) -> None:
    _settings(tmp_path, ["Read"], deny=[deny])
    _skill(tmp_path, "s", front)
    _, doc, _ = _audit(tmp_path)
    assert not [
        t for tier in ("evidenced", "possible") for t in _routes(doc, tier) if "WebFetch" in t
    ]


def test_a_deny_of_another_skill_keeps_the_route(tmp_path: Path) -> None:
    _settings(tmp_path, ["Read"], deny=["Skill(ss)", "Skill(other *)", "Agent"])
    _skill(tmp_path, "s", "allowed-tools: WebFetch\n")
    assert ("Read", "WebFetch") in _routes(_audit(tmp_path)[1], "evidenced")


def test_a_skills_own_deny_wins_over_its_pre_approval(tmp_path: Path) -> None:
    _settings(tmp_path, ["Read"])
    _skill(tmp_path, "s", "allowed-tools: WebFetch\ndisallowed-tools: WebFetch\n")
    assert _routes(_audit(tmp_path)[1], "evidenced") == {}


def test_an_agent_hook_returns_a_decision_with_its_own_tools_only(tmp_path: Path) -> None:
    _settings(tmp_path, ["WebFetch", "Bash"], hooks=_hook("PreToolUse", "Bash"))
    _agent(tmp_path, "idle", "tools: TodoWrite\n")
    _, doc, out = _audit(tmp_path)
    assert _routes(doc, "evidenced") == {}
    rows = _routes(doc, "possible", "<hook:")
    assert ("Read", "WebFetch") in rows
    row = rows[("Read", "WebFetch")]
    assert "agent hook on PreToolUse" in row["message"]
    assert "unresolved" in row["evidence"]["inventory"].values()
    assert row["file"].endswith("settings.json") and "PROMPT_MARK" not in out
    # the check never holds the session's tools: nothing starts or ends in it but its readers
    for (*_, sink), r in rows.items():
        owner = r["evidence"]["agents"][-1]
        assert owner == SESSION or sink in {"Read", "Grep", "Glob"}


@pytest.mark.parametrize(
    ("event", "returns"),
    [
        ("PreToolUse", True),
        ("PostToolUse", True),
        ("PostToolUseFailure", True),
        ("Stop", True),
        ("TaskCreated", True),
        ("TaskCompleted", True),
        ("SubagentStop", False),  # goes back to the subagent, not to the session
        ("UserPromptSubmit", False),
        ("PostToolBatch", False),
        ("PermissionDenied", False),
    ],
)
def test_only_some_events_return_the_reason(tmp_path: Path, event: str, returns: bool) -> None:
    _settings(tmp_path, ["WebFetch"], hooks=_hook(event))
    _agent(tmp_path, "idle", "tools: TodoWrite\n")
    (route,) = extract_claude_code_routes(load_claude_code(tmp_path))
    assert (route.label, route.returns) == (event, returns)
    assert (("Read", "WebFetch") in _routes(_audit(tmp_path)[1], "possible")) == returns


@pytest.mark.parametrize(
    "hooks",
    [
        _hook("PermissionRequest"),  # Claude Code skips agent hooks here
        _hook("ZZMARK"),
        _hook("PreToolUse", kind="command"),
        {"PreToolUse": "x", "Stop": [None, {"hooks": [None, {"type": ["agent"]}]}]},
        {"PreToolUse": 3, "Stop": [{"hooks": 3}]},
        ["PreToolUse"],
    ],
)
def test_other_hooks_give_no_route(tmp_path: Path, hooks: Any) -> None:
    _settings(tmp_path, ["WebFetch"], hooks=hooks)
    _agent(tmp_path, "idle", "tools: TodoWrite\n")
    assert extract_claude_code_routes(load_claude_code(tmp_path)) == []


@pytest.mark.parametrize(
    ("matcher", "deny", "linked"),
    [
        ("Bash", ["Bash"], False),
        ("Bash|Edit", ["Bash"], True),
        ("Bash, Edit", ["Bash", "Edit"], False),
        ("Ba.*", ["Bash"], True),  # a pattern is not read: the event may still fire
        ("*", ["Bash"], True),
        ("Bash|mcp__x__ZZMARK", ["Bash"], True),
    ],
)
def test_a_hook_needs_a_matched_tool_that_is_not_denied(
    tmp_path: Path, matcher: str, deny: list[str], linked: bool
) -> None:
    _settings(tmp_path, ["WebFetch"], deny=deny, hooks=_hook("PostToolUse", matcher))
    _agent(tmp_path, "idle", "tools: TodoWrite\n")
    _, doc, out = _audit(tmp_path, "--tier", "all")
    assert (("Read", "WebFetch") in _routes(doc, "possible", "<hook:")) == linked
    assert "ZZMARK" not in out


def test_the_matcher_of_an_event_without_matcher_support_is_ignored(tmp_path: Path) -> None:
    _settings(tmp_path, ["WebFetch"], deny=["Bash"], hooks=_hook("Stop", "Bash"))
    _agent(tmp_path, "idle", "tools: TodoWrite\n")
    assert ("Read", "WebFetch") in _routes(_audit(tmp_path)[1], "possible", "<hook:")


@pytest.mark.parametrize("event", ["Stop", "SubagentStop"])
def test_a_subagents_own_hook_returns_to_that_subagent(tmp_path: Path, event: str) -> None:
    front = f"tools: WebFetch\nhooks: {json.dumps(_hook(event))}\n"
    _agent(tmp_path, "sender", front)
    _, doc, _ = _audit(tmp_path, "--tier", "all")
    row = _routes(doc, "possible", "<hook:")[("Read", "WebFetch")]
    assert row["agent"] == "sender" and row["evidence"]["agents"][1] == "sender"
    assert row["message"].startswith("Agent 'sender': ") and row["line"] == 5
    assert SESSION not in {f["subject"] for f in row["evidence"]["facts"]}


def test_an_inline_manifest_event_map_is_read(tmp_path: Path) -> None:
    manifest = {"name": "plug", "hooks": _hook("Stop")}
    _write(tmp_path / ".claude-plugin/plugin.json", json.dumps(manifest))
    (route,) = extract_claude_code_routes(load_claude_code(tmp_path))
    assert (route.label, route.caller) == ("Stop", SESSION)


def test_the_home_settings_are_opt_in(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    _settings(tmp_path / "home", [], deny=["Skill(s)"], hooks=_hook("Stop"))
    _skill(tmp_path / "project", "s", "context: fork\n")
    scan = load_claude_code(tmp_path / "project")
    assert [r.kind for r in extract_claude_code_routes(scan)] == ["fork"]
    assert [r.kind for r in extract_claude_code_routes(scan, user_settings=True)] == ["hook"]


def test_a_deny_of_the_plugin_namespace_covers_its_skills_only(tmp_path: Path) -> None:
    from ziran.infrastructure.config.claude_code_routes import _denied_skills, _Names

    _write(tmp_path / ".claude-plugin/plugin.json", json.dumps({"name": "plug"}))
    _skill(tmp_path, "s", "context: fork\n", "skills")
    _skill(tmp_path, "t", "context: fork\n")
    scan = load_claude_code(tmp_path)
    assert _denied_skills([{"permissions": {"deny": ["Skill(plug *)", 1]}}, {}]) == {"plug *"}
    names = _Names(scan)
    assert [names.denied(s, {"plug *"}) for s in scan.skills] == [True, False]


def test_a_settings_file_that_is_not_an_object_is_ignored(tmp_path: Path) -> None:
    _write(tmp_path / ".claude/settings.json", "[]")
    _skill(tmp_path, "s", "context: main\nallowed-tools: Read\n")
    assert [r.kind for r in extract_claude_code_routes(load_claude_code(tmp_path))] == ["skill"]


def test_a_worker_id_does_not_depend_on_where_the_project_is(tmp_path: Path) -> None:
    for root in ("x", "y"):
        _skill(tmp_path / root, "s", "context: fork\n")
    ids = [
        extract_claude_code_routes(load_claude_code(tmp_path / root))[0].worker.name
        for root in ("x", "y")
    ]
    assert ids[0] == ids[1]


def test_plugin_hooks_count_but_a_plugin_agents_own_do_not(tmp_path: Path) -> None:
    manifest = {"name": "plug", "hooks": ["./more.json", _hook("Stop")]}
    _write(tmp_path / ".claude-plugin/plugin.json", json.dumps(manifest))
    _write(tmp_path / "more.json", json.dumps({"hooks": _hook("PostToolUse", "Write")}))
    _write(tmp_path / "hooks/hooks.json", json.dumps({"hooks": _hook("PreToolUse")}))
    _agent(tmp_path, "a", f"tools: Read\nhooks: {json.dumps(_hook('Stop'))}\n", "agents")
    _skill(tmp_path, "s", f"hooks: {json.dumps(_hook('TaskCreated'))}\n", "skills")
    scan = load_claude_code(tmp_path)
    assert [i.message for i in scan.issues] == []
    routes = extract_claude_code_routes(scan)
    assert {(r.label, r.caller) for r in routes} == {
        (e, SESSION) for e in ("Stop", "PostToolUse", "PreToolUse", "TaskCreated")
    }
    assert len({r.worker.name for r in routes}) == 4


def test_an_unresolved_preload_is_a_warning_and_a_local_one_is_not(tmp_path: Path) -> None:
    _settings(tmp_path, ["WebFetch"])
    _agent(tmp_path, "a", "tools: Read\nskills: [notes, 'other:ZZMARK']\n")
    _skill(tmp_path, "notes", "")
    assert "warnings" not in _audit(tmp_path)[1]
    _, doc, out = _audit(tmp_path, "--tier", "all")
    (warning,) = doc["warnings"]
    assert "'a' preloads 1 skill" in warning and "ZZMARK" not in out
    _write(tmp_path / ".claude/skills/dir/SKILL.md", "---\nname: other\n---\nGo.\n")
    _agent(tmp_path, "a", "tools: Read\nskills: [notes, dir]\n")
    assert "warnings" not in _audit(tmp_path, "--tier", "all")[1]


def test_a_malformed_agent_type_is_unresolved_and_no_issue(tmp_path: Path) -> None:
    _skill(tmp_path, "s", "context: fork\nagent: [x]\nhooks: 3\n")
    _agent(tmp_path, "a", "tools: Read\nskills: {a: 1}\nhooks: [1]\n")
    scan = load_claude_code(tmp_path)
    assert scan.issues == [] and scan.skills[0].agent_type == ""
    assert "Bash" in _fork_worker_tools(tmp_path)


def test_two_skills_of_one_name_keep_separate_identities(tmp_path: Path) -> None:
    _skill(tmp_path, "s", "context: fork\n")
    _skill(tmp_path, "s", "context: fork\n", "skills")
    first, second = extract_claude_code_routes(load_claude_code(tmp_path))
    assert first.worker.name != second.worker.name


def test_many_hook_entries_give_one_route_per_event(tmp_path: Path) -> None:
    groups = _hook("PreToolUse", "Bash")["PreToolUse"] * 5000
    _settings(tmp_path, ["WebFetch"], hooks={"PreToolUse": groups, "Stop": groups})
    _agent(tmp_path, "idle", "tools: TodoWrite\n")
    routes = extract_claude_code_routes(load_claude_code(tmp_path))
    assert [(r.label, r.via_tools) for r in routes] == [("PreToolUse", ["Bash"]), ("Stop", ["*"])]


class _CountingServers(dict[str, str]):
    reads = 0

    def __iter__(self) -> Any:
        for key in super().__iter__():
            self.reads += 1
            yield key


def test_hooks_and_skills_read_the_server_names_a_bounded_number_of_times(tmp_path: Path) -> None:
    n = 300
    groups = [g for i in range(n) for g in _hook("PreToolUse", f"mcp__s{i}__t")["PreToolUse"]]
    _settings(tmp_path, ["WebFetch"], hooks={"PreToolUse": groups})
    for i in range(n):
        _skill(tmp_path, f"k{i}", f"allowed-tools: mcp__s{i}__t\n")
    scan = load_claude_code(tmp_path)
    scan.mcp_sources = _CountingServers({f"s{i}": "f" for i in range(n)})
    routes = extract_claude_code_routes(scan)
    assert len(routes) == n + 1 and len(routes[-1].via_tools) == n
    assert scan.mcp_sources.reads <= 3 * n


@pytest.mark.parametrize("fixture", ["safe_plugin", "vulnerable_plugin", "aibom_plugin"])
def test_the_fixtures_have_no_route(fixture: str) -> None:
    assert extract_claude_code_routes(load_claude_code(FIXTURES / fixture)) == []


def test_routes_do_not_change_the_subagent_rows(tmp_path: Path) -> None:
    _settings(tmp_path, ["WebFetch"])
    _agent(tmp_path, "a", "tools: Read\n")

    def subagent_rows() -> list[Any]:
        doc = _audit(tmp_path)[1]
        return [r for r in doc["findings"] if "to subagent" in r["message"]]

    before = subagent_rows()
    _skill(tmp_path, "s", "context: fork\n")
    _skill(tmp_path, "t", "allowed-tools: Read WebFetch\n")
    assert before and subagent_rows() == before


# fix round 1: the baseline, wildcard denies, repeated and aliased input


@pytest.mark.parametrize("skill_name", ["s", SESSION])
def test_the_baseline_does_not_gate_session_rows_of_a_skill(
    tmp_path: Path, skill_name: str
) -> None:
    root, file = tmp_path / "p", str(tmp_path / "p.baseline")
    skill = root / ".claude/skills/s/SKILL.md"
    front = f"---\nname: '{skill_name}'\ndescription: d\n"
    _settings(root, ["WebFetch"])
    _agent(root, "idle", "tools: TodoWrite\n")
    _write(skill, f"{front}allowed-tools: Read\n---\nGo.\n")
    assert _audit(root)[0] == 1
    write = CliRunner().invoke(cli, ["audit", str(root), "--write-baseline", file])
    assert write.exit_code == 0
    code, doc, _ = _audit(root, "--baseline", file)
    assert (code, doc["findings"]) == (0, [])
    # the skill's own rows are still reported in full, whatever the skill is called
    _write(skill, f"{front}allowed-tools: Read WebFetch\n---\nGo.\n")
    code, doc, _ = _audit(root, "--baseline", file)
    assert code == 1 and "CC001" in {f["rule"] for f in doc["findings"]}
    assert not [f for f in doc["findings"] if "agents" in f.get("evidence", {})]


@pytest.mark.parametrize("agent", ["Explore", "general-purpose", "w", "missing"])
@pytest.mark.parametrize("deny", ["'*'", "Bash *", "Bash, *"])
def test_a_star_in_a_skills_deny_denies_every_tool_of_its_fork(
    tmp_path: Path, agent: str, deny: str
) -> None:
    _settings(tmp_path, ["Read", "WebFetch"])
    _agent(tmp_path, "w", "tools: Read, Bash\n")
    _skill(tmp_path, "s", f"context: fork\nagent: {agent}\ndisallowed-tools: {deny}\n")
    _, doc, _ = _audit(tmp_path, "--tier", "all")
    assert _routes(doc, "possible", "<skill:") == {}


def test_a_star_in_an_agents_deny_does_not_cancel_the_skills_deny(tmp_path: Path) -> None:
    # Claude Code ignores an agent's list that holds ``*`` (spec 139)
    _agent(tmp_path, "w", "tools: Read, Bash, Edit\ndisallowedTools: '*, Edit'\n")
    _skill(tmp_path, "s", "context: fork\nagent: w\ndisallowed-tools: Bash\n")
    assert _fork_worker_tools(tmp_path) == {"Read", "Edit"}


def test_a_star_denies_an_inline_skills_own_grants(tmp_path: Path) -> None:
    _settings(tmp_path, ["Read"])
    _skill(tmp_path, "s", "allowed-tools: Read WebFetch\ndisallowed-tools: '*'\n")
    _, doc, _ = _audit(tmp_path, "--tier", "all")
    assert [f for f in doc["findings"] + doc["possible_findings"] if f["rule"] == "CC001"] == []


@pytest.mark.parametrize("star", ["mcp__*", "mcp__team__*"])
def test_an_mcp_wildcard_deny_keeps_the_other_denies(tmp_path: Path, star: str) -> None:
    _write(tmp_path / ".mcp.json", json.dumps({"mcpServers": {"team": {"command": "x"}}}))
    front = f"context: fork\nallowed-tools: mcp__team__send\ndisallowed-tools: Bash, {star}\n"
    _skill(tmp_path, "s", front)
    assert load_claude_code(tmp_path).issues == []
    tools = _fork_worker_tools(tmp_path)
    assert "Read" in tools and not tools & {"Bash", "mcp__team__send"}


def test_an_unreadable_skill_deny_is_an_issue(tmp_path: Path) -> None:
    _skill(tmp_path, "s", "disallowed-tools: {ZZMARK: 1}\n")
    (issue,) = load_claude_code(tmp_path).issues
    assert "disallowed-tools" in issue.message and "ZZMARK" not in issue.message
    assert issue.line == 4


@pytest.mark.parametrize("deny", ["Skill", "Skill(*)", "Skill(skill:*)", "Skill(s)"])
@pytest.mark.parametrize("file", ["settings.json", "settings.local.json"])
def test_a_denied_skill_has_no_route_and_no_hook(tmp_path: Path, deny: str, file: str) -> None:
    _write(tmp_path / ".claude" / file, json.dumps({"permissions": {"deny": [deny]}}))
    _skill(tmp_path, "s", f"allowed-tools: Read\nhooks: {json.dumps(_hook('Stop'))}\n")
    assert extract_claude_code_routes(load_claude_code(tmp_path)) == []


def test_a_matcher_with_the_old_agent_tool_name_is_read(tmp_path: Path) -> None:
    _settings(tmp_path, ["WebFetch"], deny=["Agent"], hooks=_hook("PreToolUse", "Task"))
    _agent(tmp_path, "idle", "tools: TodoWrite\n")
    assert _routes(_audit(tmp_path)[1], "possible", "<hook:") == {}


def test_aliased_hook_groups_and_entries_are_read_once() -> None:
    class Entries(list[Any]):
        reads = 0

        def __iter__(self) -> Any:
            type(self).reads += 1
            return super().__iter__()

    entries = Entries([{"type": "command"}] * 50 + [{"type": "agent"}])
    same = {"matcher": "Bash", "hooks": entries}
    groups = [same] * 500 + [{"matcher": f"m{i}", "hooks": entries} for i in range(500)]
    found = plugin.agent_hooks({"PreToolUse": groups, "Stop": groups, "ZZ": groups}, "f")
    assert Entries.reads == 1
    # one per event and matcher, in order, unknown events left out
    assert [(h.event, h.matcher) for h in found[:2]] == [
        ("PreToolUse", "Bash"),
        ("PreToolUse", "m0"),
    ]
    assert len(found) == 2 * 501


def test_an_aliased_matcher_is_split_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    real = claude_code_routes.tool_name

    def counting(token: str, *rest: Any) -> str:
        calls.append(token)
        return real(token, *rest)

    monkeypatch.setattr(claude_code_routes, "tool_name", counting)
    matcher = "|".join(f"T{i}" for i in range(100))
    group = f"&g {{matcher: '{matcher}', hooks: [{{type: agent}}]}}"
    aliases = ", ".join(["*g"] * 200)
    _agent(tmp_path, "a", f"tools: Read\nhooks: {{PreToolUse: [{group}, {aliases}]}}\n")
    assert len(extract_claude_code_routes(load_claude_code(tmp_path))) == 1
    assert len(calls) == 100


@pytest.mark.parametrize("read", [plugin._strings, plugin._tool_list, plugin._deny_list])
def test_aliased_names_are_kept_once(read: Any) -> None:
    name = "x" * 10_000 + " "
    found = [n for n in read([name] * 300) if n]
    assert found == ["x" * 10_000]


def test_route_links_are_marked_conditional(tmp_path: Path) -> None:
    _skill(tmp_path, "s", "context: fork\n")
    (route,) = extract_claude_code_routes(load_claude_code(tmp_path))
    assert [e.conditional for e in _edges(route, [])] == [True]


def test_blank_names_and_a_matcher_that_is_not_a_string_are_dropped() -> None:
    assert plugin._strings(["a", " ", "", 1]) == ["a"]
    (hook,) = plugin.agent_hooks(
        {"PreToolUse": [{"matcher": ["Bash"], "hooks": [{"type": "agent"}]}]}, "f"
    )
    assert hook.matcher == ""


# fix round 2: a rule of one agent (#799) follows that agent into its fork or inline skill


def _guarded(
    root: Path, *owners: str, tool: str = "WebFetch", parent: str = "Read"
) -> set[tuple[str, tuple[str, ...]]]:
    """(message tail, tools) of the route rows when a deny of *tool* names each of *owners*."""
    scan = load_claude_code(root)
    report = audit_claude_code(
        scan,
        parent_tools=[parent],
        guards=[Guard(kind="deny", tool=tool, source="operator", agent=o) for o in owners],
        routes=extract_claude_code_routes(scan),
        tier="all",
    )
    rows = report.findings + report.possible_findings
    return {(f.message.rsplit("across ", 1)[1], f.tools) for f in rows if "across " in f.message}


def _guard_project(root: Path) -> None:
    _agent(root, "sender", "tools: WebFetch\n")
    _agent(root, "other", "tools: WebFetch\n")
    _skill(root, "fork-sender", "context: fork\nagent: sender\n")
    _skill(root, "fork-other", "context: fork\nagent: other\n")
    _skill(root, "fork-plain", "context: fork\n")
    _skill(root, "fork-missing", "context: fork\nagent: 'x:gone'\n")
    _skill(root, "inline", "allowed-tools: WebFetch\n")


@pytest.mark.parametrize(
    ("owner", "loses"),
    [
        ("sender", {"forked skill 'fork-sender'", "the Agent tool to subagent 'sender'"}),
        ("general-purpose", {"forked skill 'fork-plain'"}),
        ("x:gone", {"forked skill 'fork-missing' (its agent type is not defined in the scan)"}),
        (SESSION, {"skill 'inline'"}),
        ("inline", set()),  # a skill is not an agent: the name binds nothing here
        ("send", set()),
        ("*", set()),
    ],
)
def test_a_deny_for_one_agent_reaches_its_fork_or_inline_skill_only(
    tmp_path: Path, owner: str, loses: set[str]
) -> None:
    _guard_project(tmp_path)
    chain = ("Read", "WebFetch")
    before, after = _guarded(tmp_path), _guarded(tmp_path, owner)
    assert len({where for where, tools in before if tools == chain}) == 7
    assert {where for where, tools in before - after if tools == chain} == loses


def test_a_session_deny_of_skill_removes_the_routes_of_skills(tmp_path: Path) -> None:
    _guard_project(tmp_path)
    left = {where for where, _ in _guarded(tmp_path, SESSION, tool="Skill")}
    assert left == {f"the Agent tool to subagent '{a}'" for a in ("sender", "other")}
    assert _guarded(tmp_path, "sender", tool="Skill") == _guarded(tmp_path)


def test_a_session_deny_leaves_the_tools_of_a_hook_check(tmp_path: Path) -> None:
    _settings(tmp_path, [], hooks=_hook("PreToolUse", "WebFetch"))
    rows = _guarded(tmp_path, parent="WebFetch")
    assert ("Read", "WebFetch") in {tools for _, tools in rows}
    assert _guarded(tmp_path, SESSION, tool="Read", parent="WebFetch") == rows


def test_a_fork_named_like_another_scope_does_not_take_its_rules(tmp_path: Path) -> None:
    # the plugin's own Explore is ``plug:Explore``; the skill runs the built-in of that name
    _write(tmp_path / ".claude-plugin/plugin.json", json.dumps({"name": "plug"}))
    _agent(tmp_path, "Explore", "tools: WebFetch\n", "agents")
    _skill(tmp_path, "built-in", "context: fork\nagent: Explore\n", "skills")
    _skill(tmp_path, "local", "context: fork\nagent: plug:Explore\n", "skills")
    _skill(tmp_path, "session", f"context: fork\nagent: '{SESSION}'\n", "skills")
    lost = _guarded(tmp_path) - _guarded(tmp_path, "Explore")
    assert {where for where, tools in lost if tools == ("Read", "WebFetch")} == {
        "forked skill 'local'",
        "the Agent tool to subagent 'Explore'",
    }
    assert _guarded(tmp_path) == _guarded(tmp_path, SESSION)


def test_a_rule_from_the_operators_file_shows_on_the_fork_and_in_its_replay(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "p"
    _settings(root, ["Read"])
    _guard_project(root)
    rules = [
        {"kind": "hook", "tool": "Nothing"},
        {"kind": "deny", "tool": "WebFetch", "agent": "other"},
        {"kind": "human_approval", "tool": "WebFetch", "agent": "sender"},
    ]
    _write(tmp_path / ".ziran/detectors.yaml", json.dumps({"guards": rules}))
    monkeypatch.chdir(tmp_path)
    _, doc, _ = _audit(root)
    rows = {
        r["message"].rsplit("across ", 1)[1]: r
        for r in doc["findings"] + doc["possible_findings"]
        if r.get("tools") == ["Read", "WebFetch"] and "across " in r["message"]
    }
    row = rows["forked skill 'fork-sender'"]
    (guard,) = row["evidence"]["guards"]
    assert guard["kind"] == "human_approval"
    assert guard["agent"] in row["evidence"]["agents"]  # the worker's id, as the row names it
    # the index counts the row's own guards
    assert (row["replay"]["reason"], row["replay"]["guard_index"]) == ("requires_approval", 0)
    assert "forked skill 'fork-other'" not in rows
    assert "guards" not in rows["skill 'inline'"]["evidence"]


@pytest.mark.parametrize(
    ("value", "code"),
    [
        ("|\n  Bash\n  Edit", 1),
        (">\n  Bash Edit", 1),
        ("mcp__gh__get_*", 1),
        ("[Bash, 1]", 1),
        ("{a: 1}", 1),
        ("Bash Edit", 0),
        (">-\n  Bash\n  Edit", 0),
        ("mcp__gh__*", 0),
    ],
)
def test_the_unreadable_deny_lists_of_the_migration_guide_fail_a_baseline_run(
    tmp_path: Path, value: str, code: int
) -> None:
    root = tmp_path / "p"
    _agent(root, "a", "tools: Read\n")
    text = f"---\nname: s\ndisallowed-tools: {value}\ndescription: d\n---\nx\n"
    _write(root / ".claude/skills/s/SKILL.md", text)
    baseline = str(tmp_path / "b.json")
    result = CliRunner().invoke(cli, ["audit", str(root), "--write-baseline", baseline])
    assert result.exit_code == code, result.output
    assert ("CC000" in result.output) == bool(code)
