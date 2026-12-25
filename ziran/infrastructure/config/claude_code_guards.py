"""Read the Claude Code settings keys that describe guards."""

from __future__ import annotations

import json
import os
import re
from itertools import dropwhile
from pathlib import Path
from typing import TYPE_CHECKING, Final

import yaml

from ziran.domain.entities.claude_code import CHECKED_MODES, CLAUDE_CODE_BUILTIN_TOOLS
from ziran.domain.entities.guard import Guard, GuardScope
from ziran.domain.tool_aliases import KNOWN_CLIENT_TOOLS

if TYPE_CHECKING:
    from collections.abc import Container

    from yaml import Node

    from ziran.domain.entities.claude_code import ClaudeCodeScan
    from ziran.domain.entities.guard import GuardKind

_SOURCE: Final = "claude_code_settings"
_PERMISSION = re.compile(r"([\w*?.-]+)(?:\((.+)\))?")
_TOOL = re.compile(r"[\w*]+")
_SPLIT = re.compile("(?=__)")  # every split point of an MCP name, overlapping ones too
# shortcut: common programs only, any other reads as a named command; add one when a rule for it
# keeps a pair from the judge
_SENDERS: Final = frozenset(
    {"curl", "wget", "ssh", "scp", "sftp", "rsync", "nc", "ncat", "telnet", "ftp"}
    | {"invoke-webrequest", "iwr", "invoke-restmethod", "irm"}
)
_INTERPRETERS: Final = frozenset(
    {"python", "node", "nodejs", "deno", "bun", "ruby", "perl", "php", "tsx", "ts-node"}
    | {"bash", "sh", "zsh", "dash", "ksh", "fish", "pwsh", "powershell", "cmd"}
)
#: they run the command that follows, some of them after a word of their own such as run
_LAUNCHERS: Final = frozenset(
    {"env", "xargs", "eval", "sudo", "timeout", "time", "nice", "nohup", "stdbuf", "command"}
    | {"exec", "source", "npx", "bunx", "uvx", "uv", "poetry", "npm", "pnpm", "yarn", "dlx"}
    | {"docker", "podman", "direnv", "devbox", "mise"}
    | {"invoke-expression", "iex", "invoke-command", "icm", "start-process", "saps"}
)
_PROGRAMS: Final = _SENDERS | _INTERPRETERS | _LAUNCHERS | {"git", "gh", "find", "awk"}
#: after run or exec they take an image, a container or a folder before the command
_BOXES: Final = frozenset({"docker", "podman", "direnv", "devbox", "mise"})
#: they work on the local repository. Not rebase and grep: --exec and -O run a program
_LOCAL_GIT: Final = frozenset(
    {"add", "apply", "blame", "branch", "cat-file", "check-ignore", "checkout", "cherry-pick"}
    | {"clean", "commit", "describe", "diff", "format-patch", "log", "ls-files", "ls-tree"}
    | {"merge", "merge-base", "mv", "reflog", "reset", "restore", "rev-list", "rev-parse"}
    | {"revert", "rm", "shortlog", "show", "stash", "status", "switch", "tag", "worktree"}
)
_GH_READS: Final = frozenset({"view", "list", "status", "diff", "checks"})
_COMMANDS = re.compile(r"[|&;()`\n]+")  # what stands between two commands
_ASSIGNMENT = re.compile(r"\w+=[^*]*")
_NAME = re.compile(r"[A-Za-z_][^*${}<>!]*")
_COUNT = re.compile(r"[\d.]+[smhd]?")  # of nice and timeout
_SCRIPT = re.compile(r"(?!-|/dev/|/\w*$)[^*<>./]*[./][^*<>]*")  # a path or a suffix, and not cmd /c
#: python -v and the -v and -h of a shell go on to read their input
_NO_CODE = re.compile(r"\S+ --(?:version|help)|python -V|(?!python |(?:ba|z|da|k)?sh )\S+ -[Vvh]")
_RENAMED: Final = {"Task": "Agent"}  # Claude Code's old name of the Agent tool


def _mapping(node: Node | None) -> dict[str, Node]:
    if not isinstance(node, yaml.MappingNode):
        return {}
    return {k.value: v for k, v in node.value if isinstance(k, yaml.ScalarNode)}


def _sequence(node: Node | None) -> list[Node]:
    return node.value if isinstance(node, yaml.SequenceNode) else []


def _string(node: Node | None) -> str:
    if isinstance(node, yaml.ScalarNode) and node.tag == "tag:yaml.org,2002:str":
        return str(node.value)
    return ""


def _read_settings(path: Path) -> dict[str, Node] | None:
    """The settings of one file, or None when ziran cannot read them."""
    try:
        # Validate as JSON, then use marks for provenance. Never render parser errors.
        text = path.read_text(encoding="utf-8")
        json.loads(text)
        node = yaml.compose(text, Loader=yaml.SafeLoader)
    except (OSError, ValueError, yaml.YAMLError, RecursionError):
        return None
    if not isinstance(node, yaml.MappingNode):
        return None
    return {k: v for k, v in _mapping(node).items() if k in {"permissions", "sandbox", "hooks"}}


def _settings(path: Path) -> dict[str, Node]:
    return _read_settings(path) or {}


def _hooks(matcher: str, file: str, line: int | None = None) -> list[Guard]:
    # Translate common matchers without running settings-provided regular expressions.
    pattern = matcher.removeprefix("^").removesuffix("$")
    pattern = (
        pattern.removeprefix("(?:").removesuffix(")") if pattern.startswith("(?:") else pattern
    )
    if pattern.startswith("(") and pattern.endswith(")"):
        pattern = pattern[1:-1]
    tools = pattern.split("|") if pattern and pattern != ".*" else ["*"]
    facts = []
    for tool in tools:
        tool = tool.replace(".*", "*")
        if _TOOL.fullmatch(tool):
            facts.append(
                Guard(
                    kind="hook",
                    tool=tool,
                    source=_SOURCE,
                    file=file,
                    line=line,
                    rule="PreToolUse",
                )
            )
        else:
            facts.append(
                Guard(
                    kind="hook",
                    tool="*",
                    scope=GuardScope(selector=matcher),
                    source=_SOURCE,
                    file=file,
                    line=line,
                    rule="PreToolUse (unresolved matcher)",
                )
            )
    return facts


def _hook_groups(node: Node | None, file: str) -> list[Guard]:
    facts = []
    for group in _sequence(_mapping(node).get("PreToolUse")):
        fields = _mapping(group)
        if _sequence(fields.get("hooks")):
            facts.extend(_hooks(_string(fields.get("matcher")), file, group.start_mark.line + 1))
    return facts


def _permission_scope(tool: str, spec: str) -> GuardScope:
    """Translate a Claude Code permission selector into scope patterns."""
    if tool == "WebFetch" and spec.startswith("domain:") and spec[7:]:
        return GuardScope(hosts=(spec[7:],))
    if tool in {"Bash", "PowerShell"} and not spec.startswith("command:"):
        return GuardScope(commands=(spec,))
    if tool in {"Read", "Edit", "Write", "Glob", "Grep", "NotebookEdit"}:
        return GuardScope(paths=(spec,), path_style="gitignore")
    return GuardScope(selector=spec)


def _permissions(node: Node | None, file: str) -> list[Guard]:
    facts: list[Guard] = []
    fields = _mapping(node)
    # allow only pre-authorizes matching calls. It cannot override deny or ask.
    kinds: tuple[GuardKind, ...] = ("deny", "ask")
    for kind in kinds:
        kind_facts: list[Guard] = []
        negated_paths: set[str] = set()
        for entry in reversed(_sequence(fields.get(kind))):
            rule = _string(entry)
            match = _PERMISSION.fullmatch(rule)
            if not match:
                continue
            tool, spec = match.groups()
            scope = _permission_scope(tool, spec) if spec and spec != "*" else GuardScope()
            if tool.startswith("mcp__") and tool.count("__") == 1 and "*" not in tool:
                tool += "__*"
            if scope.paths:
                if scope.paths[0].startswith("!"):
                    negated_paths.add(tool)
                    scope = GuardScope(selector=spec)
                elif tool in negated_paths:
                    # A later negation can carve out part of the rule. Keep the
                    # rule as evidence until the overlap can be established.
                    scope = scope.model_copy(update={"selector": spec})
            kind_facts.append(
                Guard(
                    kind=kind,
                    source=_SOURCE,
                    tool=tool,
                    scope=scope,
                    tool_id_arg=(
                        ("path", "")
                        if scope.paths
                        else ("command", "")
                        if scope.commands
                        else ("host", "domain:")
                        if scope.hosts
                        else None
                    ),
                    rule=rule,
                    file=file,
                    line=entry.start_mark.line + 1,
                )
            )
        facts.extend(reversed(kind_facts))
    return facts


def _sandbox(fields: list[tuple[str, dict[str, Node], Node | None]]) -> list[Guard]:
    enabled_at: tuple[str, int] | None = None
    for file, sandbox, _ in fields:
        node = sandbox.get("enabled")
        if isinstance(node, yaml.ScalarNode) and node.tag == "tag:yaml.org,2002:bool":
            enabled_at = (file, node.start_mark.line + 1) if node.value == "true" else None
    if enabled_at is None:
        return []

    shells = ("Bash", "PowerShell", "Monitor")
    excluded = tuple(
        value
        for _, sandbox, _ in fields
        for node in _sequence(sandbox.get("excludedCommands"))
        if (value := _string(node))
    )
    allowed: list[str] = []
    allowed_origin = enabled_at
    facts: list[Guard] = []
    for file, sandbox, permissions in fields:
        network = _mapping(sandbox.get("network"))
        rules: tuple[tuple[GuardKind, str, list[Node]], ...] = (
            (
                "sandbox_excluded",
                "sandbox.excludedCommands",
                _sequence(sandbox.get("excludedCommands")),
            ),
            ("deny", "sandbox.network.deniedDomains", _sequence(network.get("deniedDomains"))),
        )
        for kind, rule, entries in rules:
            for node in entries:
                if value := _string(node):
                    scope = (
                        GuardScope(hosts=(value,), except_commands=excluded)
                        if kind == "deny"
                        else GuardScope(commands=(value,))
                    )
                    facts.extend(
                        Guard(
                            kind=kind,
                            tool=tool,
                            scope=scope,
                            tool_id_arg=("command", ""),
                            source=_SOURCE,
                            file=file,
                            line=node.start_mark.line + 1,
                            rule=rule,
                        )
                        for tool in shells
                    )
        if (node := network.get("allowedDomains")) is not None:
            allowed.extend(s for n in _sequence(node) if (s := _string(n)))
            allowed_origin = file, node.start_mark.line + 1
        # Claude Code also pre-allows sandbox domains from explicit WebFetch allow rules.
        for node in _sequence(_mapping(permissions).get("allow")):
            if (
                (match := _PERMISSION.fullmatch(_string(node)))
                and match[1] == "WebFetch"
                and match[2]
            ):
                allowed.extend(_permission_scope(match[1], match[2]).hosts)

    file, line = allowed_origin
    facts.extend(
        Guard(
            kind="ask",
            tool=tool,
            scope=GuardScope(except_hosts=tuple(dict.fromkeys(allowed))),
            tool_id_arg=("command", ""),
            source=_SOURCE,
            file=file,
            line=line,
            rule="sandbox.network.allowedDomains",
        )
        for tool in shells
    )
    return facts


def _settings_root(scan: ClaudeCodeScan) -> Path:
    root = Path(scan.root)
    if root.is_file():
        root = root.parent
    if root.name in {"agents", "skills"}:
        root = root.parent
    if root.name == ".claude":
        root = root.parent
    return root


def claude_code_plugin_root(scan: ClaudeCodeScan) -> Path | None:
    """Find the plugin boundary even when the target is a component or lacks a manifest."""
    target = Path(scan.root).absolute()
    for path in (target, target.resolve()):
        for root in (path, *path.parents):
            if (root / ".claude-plugin").is_dir():
                return root
    return None


def tool_name(rule: str, servers: Container[str], lengths: Container[int]) -> str:
    """The tool name of an allow rule when it names a known tool, else ``*`` (unknown).

    A known client tool, or ``mcp__<server>[__<tool>]`` whose server the scan's MCP config
    names (*lengths*: the lengths of those names). The selector of a rule is never kept, and
    no other name is guessed at.
    """
    match = _PERMISSION.fullmatch(rule)
    name = match[1] if match else ""
    name = _RENAMED.get(name, name)
    if name in CLAUDE_CODE_BUILTIN_TOOLS or name in KNOWN_CLIENT_TOOLS:
        return name
    rest = name.removeprefix("mcp__")
    if rest != name and (rest in servers or _names_mcp_tool(rest, servers, lengths)):
        return name
    return "*"


def _names_mcp_tool(rest: str, servers: Container[str], lengths: Container[int]) -> bool:
    """Whether *rest* is ``<server>__<tool>`` for a configured server (CWE-407: no server loop).

    One pass over the ``__`` split points; a prefix is hashed only at a configured name's length.
    """
    # The tool part is [\w-]+ or *: _PERMISSION leaves only * ? . outside [\w-].
    tool_from = max(map(rest.rfind, "*?.")) + 1
    for split in _SPLIT.finditer(rest):
        end, tool = split.start(), split.start() + 2
        valid = tool_from <= tool < len(rest) or (tool == len(rest) - 1 and rest[tool] == "*")
        if valid and end in lengths and rest[:end] in servers:
            return True
    return False


def _settings_paths(scan: ClaudeCodeScan, user_settings: bool) -> list[Path]:
    """Where the settings of the audited definitions can lie. `settings_files` leaves links out."""
    plugin_root = claude_code_plugin_root(scan)
    files = []
    # A plugin's project settings do not govern installations of that plugin.
    if plugin_root is None:
        project = _settings_root(scan) / ".claude"
        files = [project / "settings.json", project / "settings.local.json"]
    if user_settings:
        user_file = Path.home() / ".claude" / "settings.json"
        if plugin_root is None or not user_file.parent.resolve().is_relative_to(
            plugin_root.resolve()
        ):
            files.insert(0, user_file)
    return files


def settings_files(scan: ClaudeCodeScan, user_settings: bool) -> list[Path]:
    paths = _settings_paths(scan, user_settings)
    return [p for p in paths if not (p.is_symlink() or p.parent.is_symlink())]


def extract_claude_code_parent_tools(
    scan: ClaudeCodeScan, *, user_settings: bool = False
) -> list[str] | None:
    """The tool names of ``permissions.allow`` in the settings: the parent session's tools (#663).

    A rule's selector stays in the settings: a scoped rule counts as its whole tool. An entry
    that is not a known tool name (with an optional selector) is never echoed: it is the
    unknown tool ``*``, which marks the session's inventory partial while the known grants
    stay evidenced. An MCP name counts only when the scan's MCP config names its server.

    None when no settings file lists any, so the parent's tool set is unknown.
    """
    lengths = set(map(len, scan.mcp_sources))
    allowed = [
        tool_name(_string(node), scan.mcp_sources, lengths)
        for path in settings_files(scan, user_settings)
        for node in _sequence(_mapping(_settings(path).get("permissions")).get("allow"))
    ]
    return list(dict.fromkeys(allowed)) or None


def _program(word: str) -> str:
    """The name of a program without its folder, ``.exe`` and version: python3.12 is python."""
    return re.split(r"[/\\]", word.lower())[-1].removesuffix(".exe").rstrip("0123456789.")


def _named(word: str) -> bool:
    """Whether a word names one program: no wildcard, variable, assignment or option."""
    return not {"*", "="} & {*word} and _NAME.fullmatch(_program(word)) is not None


def _names_a_command(command: str) -> bool:
    """Whether one command of an allow rule plainly names what may run. In doubt it does not.

    Not plain: a network client at any place, a way to run any code, and a git or gh command that
    can reach a remote or write there.
    """
    words = [*dropwhile(_ASSIGNMENT.fullmatch, re.sub("[\"']", "", command).split()), "", ""]
    wild = max((i for i, word in enumerate(words) if "*" in word), default=-1)
    only_options = all(word[:1] in ("-", "") for word in words[1:])
    first, star, _ = words[0].partition("*")
    # a wildcard stands for any text: it can be the program, or finish the name of one
    if wild >= 0 and not _named(first):
        return False
    if star and any(p.startswith(_program(first)) for p in _PROGRAMS):
        return False
    seen: set[str] = set()
    for i, (word, form, arg) in enumerate(zip(words, words[1:], words[2:], strict=False)):
        name, more = _program(word), i < wild  # more: a wildcard follows
        if name in _SENDERS:
            return False
        plain = True
        if name == "git":
            plain = form in _LOCAL_GIT
        elif name == "gh":
            plain = form == "status" or (form != "api" and _named(form) and arg in _GH_READS)
        elif name in _INTERPRETERS and form.lower() in ("run", "x", "-m", "-file"):
            plain = _named(arg)  # deno run, bun x, python -m, pwsh -File
        elif name in _INTERPRETERS:
            fixed = not more and form != "repl" and _NAME.fullmatch(form)
            plain = bool(fixed or _SCRIPT.fullmatch(form))
        elif name in ("find", "awk") or (name in ("run", "exec") and seen & _BOXES):
            plain = not more
        elif name in _LAUNCHERS or (name == "run" and seen & {"uv", "poetry"}):
            plain = _named(arg if _COUNT.fullmatch(form) else form) if more else not only_options
        if not plain and (arg or not _NO_CODE.fullmatch(f"{name} {form}")):
            return False
        seen.add(name)
    return True


def extract_claude_code_checked_shells(
    scan: ClaudeCodeScan, *, user_settings: bool = False
) -> frozenset[str]:
    """``Bash`` and ``PowerShell``, each when the settings allow only named commands of it
    (spec 264). A person or Claude Code's classifier then checks any other command, or it is denied.

    A shell is left out when no rule names a command of it, when a rule allows the whole shell, a
    network client or any code, and when a mode or the sandbox runs commands unchecked.
    """
    allowed: dict[str, list[str]] = {"Bash": [], "PowerShell": []}
    sandbox: dict[str, Node] = {}
    files = settings_files(scan, user_settings)
    for path in _settings_paths(scan, user_settings):
        if not os.path.lexists(path):
            continue
        fields = _read_settings(path) if path in files else None
        if fields is None:  # Claude Code may read the file, and it can allow anything
            return frozenset()
        permissions = _mapping(fields.get("permissions"))
        # any file: another user of the project has no settings.local.json that changes the mode.
        # current versions ignore bypassPermissions in a project's settings, older ones do not
        if (
            "defaultMode" in permissions
            and _string(permissions["defaultMode"]) not in CHECKED_MODES
        ):
            return frozenset()
        sandbox |= _mapping(fields.get("sandbox"))
        for node in _sequence(permissions.get("allow")):
            shell, _, command = _string(node).partition("(")
            # Claude Code ignores Bash(command:...)
            if shell in allowed and not command.startswith("command:"):
                allowed[shell].append(re.sub(r":\*$", " *", command.removesuffix(")")) or "*")
    # until Claude Code 2.1.324 a sandbox without autoAllowBashIfSandboxed ran commands unchecked
    on, unasked = (sandbox.get(k) for k in ("enabled", "autoAllowBashIfSandboxed"))
    if getattr(on, "value", "") == "true" and getattr(unasked, "value", "") != "false":
        return frozenset()
    return frozenset(
        shell
        for shell, rules in allowed.items()
        if rules and all(_names_a_command(c) for r in rules for c in _COMMANDS.split(r))
    )


def extract_claude_code_guards(scan: ClaudeCodeScan, *, user_settings: bool = False) -> list[Guard]:
    """Project and local files plus PreToolUse plugin hooks. The home file is opt-in."""
    facts: list[Guard] = []
    sandbox: list[tuple[str, dict[str, Node], Node | None]] = []
    for path in settings_files(scan, user_settings):
        file = str(path)
        fields = _settings(path)
        permissions = fields.get("permissions")
        facts.extend(_permissions(permissions, file))
        sandbox.append((file, _mapping(fields.get("sandbox")), permissions))
        facts.extend(_hook_groups(fields.get("hooks"), file))
    facts.extend(_sandbox(sandbox))
    sources = dict.fromkeys(h.file for h in scan.hooks if h.event == "PreToolUse")
    for file in sources:
        hook_facts = _hook_groups(_settings(Path(file)).get("hooks"), file)
        if not hook_facts:
            for hook in scan.hooks:
                if hook.event == "PreToolUse" and hook.file == file:
                    hook_facts.extend(_hooks(hook.matcher or "", file))
        facts.extend(hook_facts)
    return facts
