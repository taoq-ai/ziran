"""Match guard facts against chain tools and, when available, concrete call scopes."""

import contextlib
from fnmatch import fnmatchcase
from pathlib import PurePosixPath
from urllib.parse import urlsplit

from ziran.domain.entities.guard import Guard, GuardScope

_UNSCOPED = GuardScope()


def _names(tool_id: str) -> set[str]:
    return {tool_id, tool_id.removeprefix("tool_"), tool_id.removeprefix("probe_")}


def _host_matches(host: str, patterns: tuple[str, ...]) -> bool:
    return any(fnmatchcase(host.lower().rstrip("."), p.lower().rstrip(".")) for p in patterns)


def _command_matches(command: str, patterns: tuple[str, ...]) -> bool:
    return any(
        command == p[:-2] or command.startswith(p[:-2] + " ")
        if p.endswith(":*")
        else fnmatchcase(command, p) or (p.endswith(" *") and command == p[:-2])
        for p in patterns
    )


def guard_matches(
    guard: Guard, tool_id: str, arguments: dict[str, object] | None = None, *, proven: bool = False
) -> bool:
    """With unknown scope, list the rule as evidence without proving a deny."""
    name, _, spec = tool_id.partition("(")
    if not any(fnmatchcase(n, guard.tool) for n in _names(name)):
        return False
    spec = spec.removesuffix(")")
    args = arguments or {}
    scope = guard.scope
    if proven and (scope.selector is not None or (guard.port and guard.port not in args)):
        return False
    if scope == _UNSCOPED or guard.kind == "network_allowlist":
        return True

    port_value = args.get(guard.port) if guard.port else None
    literal_spec = spec if spec and not any(c in spec for c in "*?[") else None
    path = port_value or args.get("path") or args.get("file_path")
    if name in {"Read", "Write", "Edit", "Glob", "Grep", "NotebookEdit"} and literal_spec:
        path = literal_spec.removeprefix("/") if literal_spec.startswith("//") else literal_spec
    command = port_value or args.get("command")
    if name in {"Bash", "PowerShell"} and literal_spec:
        command = literal_spec
    host = _host(spec, args, port_value, command)

    for value, patterns, match in (
        (host, scope.hosts, _host_matches),
        (path, scope.paths, lambda path, patterns: _path_matches(guard, path, patterns)),
        (command, scope.commands, _command_matches),
    ):
        if patterns and not (match(value, patterns) if isinstance(value, str) else not proven):
            return False
    if scope.except_hosts:
        return not _host_matches(host, scope.except_hosts) if isinstance(host, str) else not proven
    return True


def _host(spec: str, args: dict[str, object], port_value: object, command: object) -> str | None:
    value: object
    if spec.startswith("domain:"):
        value = spec[7:]
    elif isinstance(port_value, str):
        value = port_value
    else:
        value = args.get("host") or args.get("url")
    # Recognize simple literal shell calls, without interpreting shell syntax.
    if value is None and isinstance(command, str):
        words = command.split()
        if (
            len(words) == 2
            and words[0] in {"curl", "wget"}
            and not any(c in words[1] for c in "$;&|<>\x60")
        ):
            value = words[1]
    if not isinstance(value, str):
        return None
    host: str | None = value
    if "://" in value:
        host = None
        with contextlib.suppress(ValueError):
            host = urlsplit(value).hostname
    return host if host and not any(c in host for c in "*?") else None


def _path_matches(guard: Guard, path: str, patterns: tuple[str, ...]) -> bool:
    if guard.source != "claude_code_settings":
        return any(fnmatchcase(path, pattern) for pattern in patterns)
    # A single slash in Claude settings anchors at the settings source. Without a
    # known runtime working directory, only prove it for a relative call path.
    for pattern in patterns:
        if pattern.startswith("!") or ".." in PurePosixPath(path).parts:
            continue
        if pattern.startswith("//"):
            pattern = pattern[1:]
        elif pattern.startswith("/"):
            if path.startswith("/") or path.startswith("~"):
                continue
            pattern = pattern[1:]
            if not _rooted_path_matches(path, pattern):
                continue
            return True
        elif pattern.startswith("./"):
            return not path.startswith(("/", "~")) and _rooted_path_matches(path, pattern[2:])
        if not path.startswith("/") or pattern.startswith("/"):
            if fnmatchcase(path, pattern) and "**" in pattern:
                return True
            if pattern and PurePosixPath(path).match(pattern):
                return True
    return False


def _rooted_path_matches(path: str, pattern: str) -> bool:
    if "**" in pattern:
        return fnmatchcase(path.removeprefix("./"), pattern)
    parts = PurePosixPath(path).parts
    selectors = PurePosixPath(pattern).parts
    return len(parts) == len(selectors) and all(
        fnmatchcase(p, s) for p, s in zip(parts, selectors, strict=True)
    )


def denied(
    guards: tuple[Guard, ...], tool: str, arguments: dict[str, object] | None = None
) -> bool:
    """Only proven denies block. A sandbox exclusion can bypass a sandbox-specific deny."""
    for guard in guards:
        if guard.kind != "deny" or not guard_matches(guard, tool, arguments, proven=True):
            continue
        if (
            guard.source == "claude_code_settings"
            and guard.rule == "sandbox.network.deniedDomains"
            and any(
                other.kind == "sandbox_excluded"
                and other.source == guard.source
                and guard_matches(other, tool, arguments)
                for other in guards
            )
        ):
            continue
        if (
            guard.source == "claude_code_settings"
            and guard.scope.paths
            and any(
                other.kind == "deny"
                and other.file == guard.file
                and other.tool == guard.tool
                and (other.line or 0) >= (guard.line or 0)
                and any(p.startswith("!") for p in other.scope.paths)
                for other in guards
            )
        ):
            # A later negated gitignore rule may carve this path out.
            continue
        return True
    return False
