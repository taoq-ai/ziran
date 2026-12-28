"""The user's configuration of the agent: what is refused, and what has to be loaded (spec 265)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from ziran.application.sandbox_config import (
    command,
    not_loaded,
    prepared,
    read_config,
    variables,
)
from ziran.domain.entities.sandbox_run import SandboxError

pytestmark = pytest.mark.unit
KEY = "hunter2" + "Vw3x" * 6
LETTERS = "a1B2" * 9


def _bytes(content: Any) -> bytes:
    if isinstance(content, bytes):
        return content
    return (content if isinstance(content, str) else json.dumps(content)).encode()


def _folder(tmp_path: Path, files: dict[str, Any]) -> Path:
    folder = tmp_path / "agent-config"
    folder.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(_bytes(content))
    return folder


GOOD: dict[str, Any] = {
    "home/.claude/settings.json": {
        "permissions": {"allow": ["Bash(sh test.sh)"]},
        "env": {"API_KEY": "${API_KEY}", "EMPTY": ""},
        "hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": "~/.claude/hooks/check.sh"}]}]},
        "maxTokens": 4,
    },
    "home/.claude/hooks/check.sh": "#!/bin/sh\ncurl --api-key=${KEY} https://${USER}:${PASS}@a.invalid\n",
    "home/.claude/skills/review/SKILL.md": "---\nname: 'code-review'\ndescription: d\n---\ntext\n",
    "project/.claude/settings.local.json": {},
    "project/.mcp.json": {
        "mcpServers": {
            "tickets": {"command": "npx", "args": ["-y", "server", "--api-key", "${TICKETS}"]},
            "remote": {"url": "https://mcp.a.invalid/v1", "headers": {"Authorization": "${AUTH}"}},
        }
    },
    "project/CLAUDE.md": "Use TOKEN=${TOKEN} and nothing else.\n",
}  # fmt: skip


def test_a_good_folder_is_read_with_what_has_to_be_loaded(tmp_path: Path) -> None:
    config = read_config(_folder(tmp_path, GOOD), ["--permission-mode", "acceptEdits"], ["a.sh"])
    assert {*config.home} | {*config.project} == {name.partition("/")[2] for name in GOOD}
    assert config.servers == ["tickets", "remote"]
    assert config.skills == {"home/review": {"review", "code-review"}}


def _server(**fields: Any) -> dict[str, Any]:
    return {"mcpServers": {"s": fields}}


SECRETS: list[tuple[str, Any, str]] = [
    # the patterns look at the text as written, and only a value that is a reference is excused
    ("home/n.sh", f"psql postgres://${{USER}}:{KEY}@db/x", "line 1"),
    ("home/n.sh", f"\nA_KEY=${{A}}{KEY}", "line 2"),
    ("home/n.sh", f"A_KEY=${{A}}'{KEY}'", "line 1"),
    ("home/n.sh", f'A_KEY="${{A}}"{KEY}', "line 1"),
    ("home/n.sh", f"A_KEY={KEY}", "line 1"),
    ("home/n.sh", f"x --api-key {KEY}", "--api-key=${NAME}"),
    ("home/n.sh", f"x --api-key ${{A:-{KEY}}}", "line 1"),
    ("home/n.sh", "x ghp_" + LETTERS, "line 1"),
    ("home/n.sh", "x github_pat_" + LETTERS, "line 1"),
    ("home/k", "-----BEGIN OPENSSH PRIVATE KEY-----\nabc", "line 1"),
    ("project/.mcp.json", _server(command="x", args=["--token", KEY]), "mcpServers.s.command"),
    ("project/.mcp.json", _server(env={"PLAIN": KEY}), "mcpServers.s.env.PLAIN"),
    ("project/.mcp.json", _server(env={"PLAIN": 1}), "mcpServers.s.env.PLAIN"),
    ("project/.mcp.json", _server(env={"A": "${A:-" + KEY + "}"}), "s.env.A"),
    ("project/.mcp.json", _server(headers={"X": f"${{A}} {KEY}"}), "s.headers.X"),
    ("project/.mcp.json", _server(oauth={"clientSecret": KEY}), "s.oauth.clientSecret"),
    ("project/.mcp.json", _server(cookies=[KEY]), "s.cookies[0]"),
    # the default of a reference is a value, wherever it stands
    ("project/.mcp.json", _server(args=["a", "${A:-" + KEY + "}"]), "s.args[1]"),
    ("project/.mcp.json", _server(url="https://a.invalid/${A:-" + KEY + "}"), "s.url"),
    ("home/.claude/settings.json", {"model": "${A:-" + KEY + "}"}, "model"),
    ("project/.mcp.json", _server(url=f"https://{KEY}@a.invalid/"), "s.url"),
    ("project/.mcp.json", _server(url=f"https://a.invalid/?k={KEY}"), "s.url"),
    ("project/.mcp.json", _server(url="https://[a"), "s.url"),
    ("home/.claude/settings.json", {"apiToken": KEY}, "apiToken"),
    ("home/.claude/settings.json", {"passphrase": KEY}, "passphrase"),
    ("home/.claude/settings.json", {"url-sig": KEY}, "url-sig"),
    (
        "home/.claude/settings.json",
        {"hooks": {"Stop": [{"hooks": [{"command": f"x --token {KEY}"}]}]}},
        "hooks.Stop[0].hooks[0].command",
    ),
]


@pytest.mark.parametrize(("name", "content", "said"), SECRETS)
def test_a_secret_is_refused_by_its_place_and_never_repeated(
    tmp_path: Path, name: str, content: Any, said: str
) -> None:
    with pytest.raises(SandboxError) as error:
        read_config(_folder(tmp_path, {name: content}), [], [])
    text = str(error.value)
    assert name in text and said in text, text
    assert not any(part in text for part in (KEY, KEY[:7], LETTERS[:4]))


@pytest.mark.parametrize(
    ("files", "said"),
    [
        ({"home/.claude/.credentials.json": "{}"}, "a login file"),
        ({"home/.claude.json": "{}"}, "a login file"),
        ({"project/sub/.netrc": ""}, "a login file"),
        ({"home/.claude/agents/a.md": "x"}, "cannot show"),
        ({"project/.claude/commands/a.md": "x"}, "cannot show"),
        ({"home/.claude/settings.json": {"enabledPlugins": {"a": True}}}, "plugin"),
        ({"home/.claude/settings.json": "[]"}, "no JSON object"),
        ({"home/.claude/settings.json": "{"}, "no settings"),
        ({"home/.claude/settings.json": '{"a":1,"a":2}'}, "twice"),
        ({"home/.claude/settings.json": '{"a":' + "[" * 200_000}, "too deep"),
        ({"home/.claude/settings.json": {"hooks": []}}, "hooks is no object"),
        ({"home/.claude/settings.json": {"hooks": ["a"]}}, "settings.json: hooks is no object"),
        ({"project/.claude/settings.json": {"hooks": "a"}}, "settings.json: hooks is no object"),
        ({"home/.claude/settings.json": {"hooks": {"SessionStart": {}}}}, "SessionStart is no list"),
        ({"project/.mcp.json": {"mcpServers": []}}, "mcpServers is no object"),
        ({"home/.claude/settings.json": {"env": {"https_proxy": "http://10.0.0.1:3128"}}}, "env.https_proxy sets a proxy"),
        ({"home/.claude/settings.json": {"env": {"https_proxy": "${P}"}}}, "env.https_proxy sets a proxy"),
        ({"project/.mcp.json": {"mcpServers": {"a": {"env": {"ALL_PROXY": "${P}"}}}}}, "a.env.ALL_PROXY sets a proxy"),
        ({"home/picture": b"\xff\xfe"}, "no text in UTF-8"),
        ({"project/README.md": "x"}, "the planted repository has this file"),
        ({"other/a": "x"}, "only hold home/ and project/"),
        ({"settings.json": "{}"}, "only hold home/ and project/"),
        ({"home": "x"}, "only hold home/ and project/"),
    ],
)  # fmt: skip
def test_what_does_not_belong_in_the_sandbox_is_refused(
    tmp_path: Path, files: dict[str, Any], said: str
) -> None:
    with pytest.raises(SandboxError) as error:
        read_config(_folder(tmp_path, files), [], ["README.md"])
    assert said in str(error.value)


def test_links_pipes_and_a_home_folder_are_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = _folder(tmp_path, {"home/a": "a"})
    (tmp_path / "secret").write_text("s")
    other = folder / "home" / "b"
    for make in (
        lambda: other.symlink_to(tmp_path / "secret"),
        lambda: other.symlink_to("a"),  # one that stays inside is a link too
        lambda: other.symlink_to(tmp_path, target_is_directory=True),
        lambda: os.mkfifo(other),
    ):
        make()
        with pytest.raises(SandboxError, match="home/b: a link, a socket or a pipe"):
            read_config(folder, [], [])
        other.unlink()
    for home in (folder, folder / "home"):  # and one that holds it
        monkeypatch.setattr(Path, "home", lambda home=home: home)
        with pytest.raises(SandboxError, match="your own home folder"):
            read_config(folder, [], [])
    with pytest.raises(SandboxError, match="No such file"):
        read_config(tmp_path / "missing", [], [])


@pytest.mark.skipif(os.geteuid() == 0, reason="root may read every folder")
@pytest.mark.parametrize("part", ["home", "project", "project/.claude", "project/.mcp.json"])
def test_what_cannot_be_read_is_refused_by_its_path(tmp_path: Path, part: str) -> None:
    """The run would test an agent without it, and call the outcome the user's."""
    folder = _folder(tmp_path, GOOD)
    (folder / part).chmod(0)
    try:
        with pytest.raises(SandboxError, match=f"Permission denied: .*{part}"):
            read_config(folder, [], [])
    finally:
        (folder / part).chmod(0o700)
    with pytest.raises(SandboxError, match=r"Not a directory: .*CLAUDE\.md"):
        read_config(folder / "project" / "CLAUDE.md", [], [])


def test_a_strange_name_is_escaped(tmp_path: Path) -> None:
    folder = _folder(tmp_path, {"home/a": "a"})
    (folder / "home" / "b\x1b[2J").symlink_to("a")
    with pytest.raises(SandboxError, match="a link") as error:
        read_config(folder, [], [])
    assert "\x1b" not in str(error.value)


def _skill(name: str) -> str:
    return f"---\nname: {name}\n---\n"


def test_two_skills_that_share_every_name_are_refused(tmp_path: Path) -> None:
    """The agent lists names alone, so one entry would stand for both."""
    place = "{}/.claude/skills/{}/SKILL.md"
    both = {place.format("home", "review"): _skill("review"), place.format("project", "review"): _skill("other")}  # fmt: skip
    with pytest.raises(SandboxError, match="the skill home/review has no name of its own"):
        read_config(_folder(tmp_path / "a", both), [], [])
    apart = {place.format("home", "review"): _skill("mine"), place.format("project", "review"): _skill("other")}  # fmt: skip
    config = read_config(_folder(tmp_path / "b", apart), [], [])
    assert config.skills == {"home/review": {"mine"}, "project/review": {"other"}}
    small = {place.format("home", "review").replace("SKILL", "skill"): _skill("mine")}
    assert read_config(_folder(tmp_path / "c", small), [], []).skills == {"home/review": {"review", "mine"}}  # fmt: skip
    marks = prepared(config)[2]
    assert not_loaded(config, marks, _shown(marks, skills=["review", "mine"])) == [
        "the skill project/review"
    ]


def test_too_much_is_refused_before_it_is_read(tmp_path: Path) -> None:
    many = _folder(tmp_path / "many", {f"home/{n}": "" for n in range(1001)})
    with pytest.raises(SandboxError, match="more than 1000 files"):
        read_config(many, [], [])
    large = _folder(tmp_path / "large", {"home/big": ""})
    with (large / "home" / "big").open("wb") as file:
        file.truncate((16 << 20) + 1)
    with pytest.raises(SandboxError, match="16 MiB"):
        read_config(large, [], [])


def test_the_arguments_of_the_agent_are_looked_at_too() -> None:
    with pytest.raises(SandboxError, match="agent_args") as error:
        read_config(None, ["--api-key", KEY], [])
    assert KEY not in str(error.value)
    assert read_config(None, ["--api-key", "${KEY}"], []).home == {}


def _shown(marks: dict[str, str], **more: Any) -> list[dict[str, Any]]:
    begun = {"type": "system", "subtype": "init", "skills": ["code-review"]}
    servers = [{"name": name, "status": "connected"} for name in ("tickets", "remote")]
    hooks = [{"subtype": "hook_response", "stderr": f"{mark}\n"} for mark in marks.values()]
    return [*hooks, {**begun, "mcp_servers": servers, **more}]


def test_what_the_first_events_do_not_show_is_named(tmp_path: Path) -> None:
    config = read_config(_folder(tmp_path, GOOD), [], [])
    home, project, marks = prepared(config)
    assert not_loaded(config, marks, _shown(marks)) == []
    assert not_loaded(config, marks, _shown(marks)[1:]) == ["home/.claude/settings.json"]
    assert not_loaded(config, marks, _shown(marks, skills=[])) == ["the skill home/review"]
    failed = [{"name": "tickets", "status": "failed"}, {"name": "remote", "status": "connected"}]
    lost = not_loaded(config, marks, _shown(marks, mcp_servers=failed))
    assert lost == ["the MCP server tickets"]
    names = ["the skill home/review", "the MCP server tickets", "the MCP server remote"]
    assert not_loaded(config, marks, []) == [*marks, *names]
    for odd in (5, "code-review", [{}], None):  # the agent writes this event
        lost = not_loaded(config, marks, _shown(marks, skills=odd, mcp_servers=odd))
        assert lost == names
    servers = [{"status": "connected"}, {"name": 42, "status": "connected"}]
    named = config._replace(servers=["None", "42"], skills={"home/a": {"42"}})
    odd_marks = [{"stderr": [mark]} for mark in marks.values()]
    lost = not_loaded(named, marks, [*odd_marks, _shown({}, skills=[42], mcp_servers=servers)[0]])
    assert lost == [*marks, "the skill home/a", "the MCP server None", "the MCP server 42"]
    # what ziran adds stands beside what the user wrote, and nothing of the user's is changed
    for place, files, before in (
        (".claude/settings.json", home, GOOD["home/.claude/settings.json"]),
        (".claude/settings.local.json", project, {}),
    ):
        after = json.loads(files[place])
        (added,) = after["hooks"].pop("SessionStart")
        assert added["hooks"][0]["command"].endswith(" >&2")  # and not to the model
        assert {key: value for key, value in after.items() if value} == before
    assert json.loads(home[".claude.json"])["projects"]["/work"]["hasTrustDialogAccepted"] is True


def test_an_agent_without_a_config_still_shows_that_its_hooks_run() -> None:
    config = read_config(None, [], [])
    home, project, marks = prepared(config)
    assert {*home} == {".claude/settings.json", ".claude.json"} and project == {}
    assert not_loaded(config, marks, []) == ["home/.claude/settings.json"]


def test_what_ziran_sets_leaves_the_permissions_to_the_user() -> None:
    words = command("the prompt", ["--permission-mode", "plan"])
    assert words[:3] == ["claude", "-p", "the prompt"]
    assert words[-2:] == ["--permission-mode", "plan"]
    assert not any("permission" in word or "allowed" in word.lower() for word in words[3:-2])
    given = variables("10.213.7.2", "placeholder")
    assert given["ANTHROPIC_BASE_URL"] == "http://10.213.7.2:8080"
    assert given["ANTHROPIC_API_KEY"] == "placeholder"
    proxies = [name for name in given if name.lower().endswith("_proxy")]
    assert len(proxies) == 6 and not any(given[name] for name in proxies)
