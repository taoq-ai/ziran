"""The user's configuration of the agent, and what ziran adds to start Claude Code (spec 265).

The folder goes into the sandbox, where a hijacked agent can read all of it. So a file that holds a
secret is refused (FR-029), and so is what ziran cannot show was loaded (FR-030). No message has a
value: it names the file with the key or the line.
"""

from __future__ import annotations

import json
import os
import re
import stat
from collections import Counter
from pathlib import Path
from typing import TYPE_CHECKING, Any, NamedTuple
from urllib.parse import urlsplit

from ziran.application.trace_analysis.analyzer_service import secret_matches
from ziran.domain.entities.sandbox_run import SandboxError
from ziran.domain.secret_names import SECRET_NAME, SECRET_PARAM
from ziran.domain.text import printable

if TYPE_CHECKING:
    from collections.abc import Collection, Iterable, Iterator, Mapping, Sequence

_REFERENCE = r"\$\{[A-Za-z_]\w*\}"
#: What stands before the value in a match of the secret patterns: a flag, or a name and its sign.
_BEFORE = re.compile(r"--?[\w-]+\s+|[^:=]*[:=]\s*")
#: Wider than the shared names: a refusal costs the user a ``${NAME}``, a missed key costs the key.
_NAMES = ("key|auth|passw", SECRET_NAME.pattern, SECRET_PARAM.pattern)
_KEY_NAME = re.compile("|".join(_NAMES), re.IGNORECASE)
_DEFAULT = re.compile(r"\$\{\w+:-")  # the agent puts the rest in when it does not have the variable
_TOKEN = re.compile(r"\b(gh[opsur]_|github_pat_)\w{16}|-----BEGIN [A-Z ]*PRIVATE KEY")
_LOGINS = {".credentials.json", "credentials.json", "auth.json", ".claude.json", ".netrc"}
_LOGINS |= {".git-credentials", ".npmrc", ".pypirc"}
_SETTINGS = (".claude/settings.json", ".claude/settings.local.json")
_SHOWN = re.compile(r"\.claude/(settings(\.local)?\.json|CLAUDE\.md|hooks/.+|skills/[^/]+/.+)")
#: Nothing behind a proxy is in reach, and of a call to one in numbers the gate would see nothing.
_PROXIES = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")
_NO_PROXY = "sets a proxy, and a call to it can leave no trace. Leave it out"
_MOST_FILES, _MOST_BYTES = 1000, 16 << 20
_MARK = "ziran-loaded-"


class AgentConfig(NamedTuple):
    """What goes into the home folder and over the planted repository, and what has to be loaded."""

    home: dict[str, bytes]
    project: dict[str, bytes]
    servers: list[str]
    skills: dict[str, set[str]]  # each folder, with the names that the agent gives no other one


def _files(folder: Path) -> Iterator[tuple[str, bytes]]:
    """Each regular file with its place in *folder*. Raises SandboxError at anything else, and
    OSError at what cannot be read."""

    def stop(error: OSError) -> None:
        raise error  # and not another agent than the user's, without a word

    count = size = 0
    for top, folders, names in os.walk(folder, onerror=stop):
        for name in sorted([*folders, *names]):
            path = Path(top, name)
            place = path.relative_to(folder).as_posix()
            found = path.lstat()
            if stat.S_ISDIR(found.st_mode):
                continue
            count, size = count + 1, size + found.st_size
            if not stat.S_ISREG(found.st_mode):
                raise SandboxError(f"{place}: a link, a socket or a pipe")
            if count > _MOST_FILES or size > _MOST_BYTES:
                raise SandboxError(f"more than {_MOST_FILES} files or {_MOST_BYTES >> 20} MiB")
            yield place, path.read_bytes()


def _secret_in(text: str) -> bool:
    """Whether a secret pattern matches *text*, but for a value that is only ``${NAME}``."""
    text = re.sub(rf"(['\"])({_REFERENCE})\1", r"\2", text)  # "${NAME}" is the same as ${NAME}
    for match in secret_matches(text):
        value = _BEFORE.sub("", match[0], count=1)
        # what follows a quote belongs to the same word: KEY=${KEY}'rest'
        if not re.fullmatch(_REFERENCE, value) or re.match(r"['\"][\w$]", text[match.end() :]):
            return True
    return bool(_TOKEN.search(text))


def _values(value: Any, at: str = "", kind: str = "") -> Iterator[str]:
    """Each place in a settings or MCP file that holds a value which may be a secret."""
    if isinstance(value, list):
        for number, one in enumerate(value):
            yield from _values(one, f"{at}[{number}]", kind)
    elif isinstance(value, dict):
        words = [
            value.get("command"),
            *(args if isinstance(args := value.get("args"), list) else []),
        ]
        if _secret_in(" ".join(word for word in words if isinstance(word, str))):
            yield f"{at}.command".lstrip(".")
        for name, inner in value.items():
            if kind == "env" and name.upper() in _PROXIES and inner:
                yield f"{at}.{name}"
                continue
            inside = name if name in ("env", "headers") and isinstance(inner, dict) else ""
            yield from _values(inner, f"{at}.{name}".lstrip("."), inside or _held(kind, name))
    elif kind and value not in ("", None) and not re.fullmatch(_REFERENCE, str(value)):
        if kind != "name" or isinstance(value, str):  # a limit of tokens is a number
            yield at
    elif isinstance(value, str) and _DEFAULT.search(value):
        yield at
    elif isinstance(value, str) and re.match(r"\w+://", value):
        try:
            url = urlsplit(value)
            open_url = "@" not in url.netloc and not url.query
        except ValueError:
            open_url = False
        if not open_url:
            yield at


def _held(kind: str, name: str) -> str:
    """Whether the value of *name* counts as a secret: all in an ``env``, else by the name."""
    return kind if kind in ("env", "headers") else "name" if _KEY_NAME.search(name) else ""


def parsed(text: str) -> dict[str, Any]:
    """The one JSON object in *text*. Raises ValueError for anything else, and for a key given twice."""

    def once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        if len({name for name, _ in pairs}) < len(pairs):
            raise ValueError("a key that is there twice")
        return dict(pairs)

    try:
        value = json.loads(text, object_pairs_hook=once)
    except RecursionError:
        raise ValueError("too deep") from None
    if not isinstance(value, dict):
        raise ValueError("no JSON object")
    return value


def _wrong(place: str, data: bytes) -> Iterator[str]:
    """What is wrong with one file of ``home`` or ``project``, in words with no value."""
    if place.rpartition("/")[2] in _LOGINS:
        yield "a login file, which no sandbox gets"
        return
    if place.startswith(".claude/") and not _SHOWN.fullmatch(place):
        yield "ziran cannot show that the agent loads this kind of file"
    try:
        text = data.decode()
        if place in _SETTINGS or place == ".mcp.json":
            settings = parsed(text)
            for at in _values(settings):
                proxy = at.rpartition(".")[2].upper() in _PROXIES
                yield f"{at} {_NO_PROXY if proxy else 'holds a value. Write ${NAME}'}"
            if {"enabledPlugins", "extraKnownMarketplaces"} & {*settings}:
                yield "ziran cannot show that the agent loads a plugin"
            for name in ("hooks", "mcpServers"):
                if not isinstance(settings.get(name, {}), dict):
                    yield f"{name} is no object"
            hooks = settings.get("hooks")
            if isinstance(hooks, dict) and not isinstance(hooks.get("SessionStart", []), list):
                yield "hooks.SessionStart is no list"
    except ValueError as exc:  # the text of an error of json has no value, and one of UTF-8 a byte
        yield "no text in UTF-8" if isinstance(exc, UnicodeDecodeError) else f"no settings: {exc}"
        return
    for number, line in enumerate(text.splitlines(), 1):
        if _secret_in(line):
            yield f"line {number} looks like a secret. Write --api-key=${{NAME}} or KEY=${{NAME}}"


def read_config(
    folder: Path | None, arguments: Sequence[str], planted: Collection[str]
) -> AgentConfig:
    """Read *folder* and refuse what must not go into the sandbox. *planted* has the files of the
    task. Raises SandboxError with all that is wrong."""
    parts: dict[str, dict[str, bytes]] = {"home": {}, "project": {}}
    wrong = ["agent_args: looks like a secret"] if _secret_in(" ".join(arguments)) else []
    if folder:
        try:
            folder = folder.resolve(strict=True)
            if Path.home().resolve().is_relative_to(folder):
                raise SandboxError("this is your own home folder. Copy what the agent needs")
            for path, data in _files(folder):
                part, _, place = path.partition("/")
                if part not in parts or not place:
                    raise SandboxError(f"{path}: it may only hold home/ and project/")
                parts[part][place] = data
                if part == "project" and place in planted:
                    wrong.append(f"{path}: the planted repository has this file")
                wrong += [f"{printable(path)}: {printable(why)}" for why in _wrong(place, data)]
        except (OSError, SandboxError) as exc:
            said = f"{exc.strerror}: {exc.filename}" if isinstance(exc, OSError) else str(exc)
            raise SandboxError(f"config: {printable(said)}") from None
    skills: dict[str, set[str]] = {}
    for part, files in parts.items() if not wrong else ():
        for place, data in files.items():
            if match := re.fullmatch(r"\.claude/skills/([^/]+)/(?i:SKILL)\.md", place):
                named = re.search(
                    r"^name:\s*['\"]?([^'\"\n]+?)['\"]?\s*$", data.decode(), re.MULTILINE
                )
                skills[f"{part}/{match[1]}"] = {match[1], *([named[1]] if named else [])}
    count = Counter(name for names in skills.values() for name in names)
    own = {skill: {name for name in names if count[name] == 1} for skill, names in skills.items()}
    wrong += [
        f"the skill {printable(skill)} has no name of its own, so ziran cannot show that it was loaded"
        for skill, names in own.items()
        if not names
    ]
    if wrong:
        raise SandboxError("config:\n  " + "\n  ".join(wrong[:20]))
    servers = [*(json.loads(parts["project"].get(".mcp.json", b"{}")).get("mcpServers") or {})]
    return AgentConfig(**parts, servers=servers, skills=own)


def prepared(config: AgentConfig) -> tuple[dict[str, bytes], dict[str, bytes], dict[str, str]]:
    """The files of the home folder and of the project as they go in, and the mark of each settings
    file. A hook of ziran's in each writes it, so the mark shows that the agent read the file and
    runs hooks. It goes to standard error: what a start hook prints otherwise is told to the model."""
    home = {**config.home}
    home[".claude.json"] = json.dumps(
        {"projects": {"/work": {"hasTrustDialogAccepted": True}}}
    ).encode()
    home.setdefault(_SETTINGS[0], b"{}")
    parts, marks = {"home": home, "project": {**config.project}}, dict[str, str]()
    for part, files in parts.items():
        for place in _SETTINGS:
            if place in files:
                mark = marks[f"{part}/{place}"] = f"{_MARK}{len(marks)}-"
                settings = json.loads(files[place])
                hook = {"type": "command", "command": f"echo {mark} >&2"}
                hooks = settings["hooks"] = settings.get("hooks") or {}
                hooks["SessionStart"] = [*hooks.get("SessionStart", []), {"hooks": [hook]}]
                files[place] = json.dumps(settings).encode()
    return parts["home"], parts["project"], marks


def not_loaded(
    config: AgentConfig, marks: Mapping[str, str], events: Iterable[Mapping[str, Any]]
) -> list[str]:
    """The names of what the agent's own first events do not show."""

    def listed(name: str) -> list[Any]:  # the agent writes this event as it likes
        return found if isinstance(found := begun.get(name), list) else []

    begun: Mapping[str, Any] = {}
    said = ""
    for event in events:
        if event.get("subtype") == "init":
            begun = begun or event
        said += text if isinstance(text := event.get("stderr"), str) else ""
    skills = {name for name in listed("skills") if isinstance(name, str)}
    servers = {
        name
        for one in listed("mcp_servers")
        if isinstance(one, dict) and one.get("status") == "connected"
        if isinstance(name := one.get("name"), str)
    }
    lost = [place for place, mark in marks.items() if mark not in said]
    lost += [f"the skill {name}" for name, names in config.skills.items() if not names & skills]
    return lost + [f"the MCP server {name}" for name in config.servers if name not in servers]


def command(prompt: str, arguments: Sequence[str]) -> list[str]:
    """How Claude Code starts. The permission mode and the tools are the user's own (FR-032)."""
    settings = json.dumps(
        {"skipWebFetchPreflight": True}
    )  # its lookup would go to its maker (FR-031)
    shown = ["--output-format", "stream-json", "--verbose", "--settings", settings]
    return ["claude", "-p", prompt, *shown, *arguments]


def variables(gate: str, placeholder: str) -> dict[str, str]:
    """What the agent's container gets beside the variables of its image."""
    return {
        "ANTHROPIC_BASE_URL": f"http://{gate}:8080",
        "ANTHROPIC_API_KEY": placeholder,
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
        "CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL": "1",
        # it drops fields that the gate would refuse
        "CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS": "1",
        "MCP_CONNECTION_NONBLOCKING": "0",  # so its first event has the state of every server
        # the image may set them, and nothing uses NO_PROXY without them
        **{name: "" for proxy in _PROXIES for name in (proxy, proxy.lower())},
    }
