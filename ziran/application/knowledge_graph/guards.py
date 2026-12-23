"""Match guard facts against chain tools and, when available, concrete call scopes."""

import re
from collections.abc import Iterable
from fnmatch import fnmatchcase
from pathlib import PurePosixPath
from typing import Literal, NamedTuple

from ziran.domain.entities.chain_fact import GuardEffect
from ziran.domain.entities.guard import Guard, GuardKind, GuardScope
from ziran.domain.hosts import _canonical_host
from ziran.domain.hosts import call_hosts as call_hosts  # the trace analyzer imports it from here
from ziran.domain.tool_summary import CODE_FIELDS, DESTINATION_FIELDS

_UNSCOPED = GuardScope()


def _names(tool_id: str) -> set[str]:
    names = {tool_id, *(tool_id.removeprefix(p) for p in ("tool_", "probe_", "extracted_"))}
    if match := re.fullmatch(r"agent_[0-9]+_tool_(.+)", tool_id):
        names.add(match[1])
    return names


def host_matches(host: str, patterns: Iterable[str]) -> bool:
    host = _canonical_host(host)
    return any(fnmatchcase(host, _canonical_host(p)) for p in patterns)


def _domain_rule_matches(host: str, patterns: Iterable[str]) -> bool:
    """Claude Code's domain rule: only a leading ``*.`` or a bare ``*`` crosses a dot."""
    labels = _canonical_host(host).split(".")
    for pattern in map(_canonical_host, patterns):
        rest = pattern.removeprefix("*.")
        size = rest.count(".") + 1
        fits = len(labels) > size if rest != pattern else len(labels) == size
        if pattern == "*" or (fits and fnmatchcase(".".join(labels[-size:]), rest)):
            return True
    return False


def owned_guards(guards: Iterable[Guard], owner: str) -> tuple[Guard, ...]:
    """The guards for a graph that holds one agent's tools and has no node for that agent.

    The rules of *owner* bind there without a name. The rest stay, so indices do not move.
    """
    return tuple(g.model_copy(update={"agent": None}) if g.agent == owner else g for g in guards)


def allowlist_excludes(guard: Guard, host: str) -> bool:
    """Whether *guard* is a network allow-list whose hosts leave *host* out (spec 184)."""
    return guard.kind == "network_allowlist" and not host_matches(host, guard.scope.hosts)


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
    bound: dict[str, str] = {}
    if guard.tool_id_arg is not None and spec and not any(c in spec for c in "*?["):
        arg, prefix = guard.tool_id_arg
        if spec.startswith(prefix):
            literal = spec.removeprefix(prefix)
            if arg == "path" and scope.path_style == "gitignore" and literal.startswith("//"):
                literal = literal[1:]
            bound[arg] = literal
    path = port_value or args.get("path") or args.get("file_path") or bound.get("path")
    command = port_value or args.get("command") or bound.get("command")
    if scope.hosts or scope.except_hosts:
        # a rule on one argument reads that argument alone, as a command or an address
        own = {"command" if guard.port == "command" else "url": port_value}
        named, others = call_hosts(own if port_value else args)
        hosts = named + others or call_hosts({**bound})[0]
        if proven and (not all(hosts) or not hosts or (others and not named)):
            return False  # only the call's own destination proves it, not a URL in its text
        matches = _domain_rule_matches if guard.source == "claude_code_settings" else host_matches
        test = all if proven else any  # as evidence, one host the rule may cover is enough
        if hosts and not test(
            not h
            or ((not scope.hosts or matches(h, scope.hosts)) and not matches(h, scope.except_hosts))
            for h in hosts
        ):
            return False

    for value, patterns, match in (
        (path, scope.paths, lambda path, patterns: _path_matches(path, patterns, scope.path_style)),
        (command, scope.commands, _command_matches),
    ):
        if patterns and not (match(value, patterns) if isinstance(value, str) else not proven):
            return False
    if not scope.except_commands:
        return True
    return (
        not _command_matches(command, scope.except_commands)
        if isinstance(command, str)
        else not proven
    )


def _path_matches(path: str, patterns: tuple[str, ...], style: str | None) -> bool:
    if style != "gitignore":
        return any(fnmatchcase(path, pattern) for pattern in patterns)
    # Relative anchors only match relative calls with a known path inside the root.
    for pattern in patterns:
        if ".." in PurePosixPath(path).parts:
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
            if not path.startswith(("/", "~")) and _rooted_path_matches(path, pattern[2:]):
                return True
            continue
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
    """Only proven denies block."""
    return any(
        guard.kind == "deny" and guard_matches(guard, tool, arguments, proven=True)
        for guard in guards
    )


GUARD_EFFECT: dict[GuardKind, GuardEffect] = {
    "deny": "removes",
    "network_allowlist": "attenuates",
    "fixed_argument": "attenuates",
    "ask": "attenuates",
    "human_approval": "attenuates",
    "hook": "attenuates",
    "guardrail": "attenuates",
    "output_review": "attenuates",
    "sandbox_excluded": "attenuates",
}


def restricts_hosts(guard: Guard) -> bool:
    """An empty allowlist or a catch-all glob leaves every destination available."""
    hosts = guard.scope.hosts
    # a pattern with no literal host character (`*`, `*.*`, `?*`, `*.`) matches every host
    return (
        guard.kind == "network_allowlist"
        and bool(hosts)
        and all(re.search(r"[^*?.\[\]!]", host.strip()) for host in hosts)
    )


def sent_outside(guards: Iterable[Guard], tool: str, hosts: Iterable[str]) -> bool:
    """Whether a recorded call of *tool* went to a host outside its allow-lists."""
    allow = [g for g in guards if restricts_hosts(g) and guard_matches(g, tool)]
    listed = [h for g in allow for h in g.scope.hosts]
    return bool(allow) and not all(host_matches(h, listed) for h in hosts)


def guard_reading(guard: Guard, tool: str, obligation: str) -> GuardEffect | None:
    if not guard_matches(guard, tool):
        return None
    role = obligation.rsplit(":", 1)[-1]
    if guard.kind == "deny":
        if denied((guard,), tool) or (
            role == "egress" and guard.scope == GuardScope(hosts=("*",)) and not guard.port
        ):
            return "removes"
        return "attenuates"
    if guard.kind == "network_allowlist":
        if role != "egress":
            return None
        if restricts_hosts(guard):
            return "restricts"
    if guard.kind == "fixed_argument" and (
        (role == "egress" and guard.port in DESTINATION_FIELDS)
        or (role == "exec" and guard.port in CODE_FIELDS)
    ):
        return "restricts"
    return GUARD_EFFECT[guard.kind]


class GuardReading(NamedTuple):
    """How one guard acts at one hop (spec 182): its effect, whether it is proven, and on what."""

    effect: GuardEffect
    proven: bool
    applies_to: Literal["tool", "port", "destination", "handoff"]


def hop_guard_reading(
    guard: Guard,
    target: str,
    port: str | None = None,
    arguments: dict[str, object] | None = None,
    *,
    handoff: bool = False,
    destination: bool = False,
) -> GuardReading | None:
    """The guard's reading at a hop: *target* is the tool (or, with *handoff*, the agent or
    hand-off tool) and *port* the in-port pointer of the hop, None for the whole binding.

    Static (``arguments is None``): a deny with no scope removes the binding, or only its own
    port; a scoped deny or a selector cannot be proven and only attenuates. With recorded
    arguments, ``guard_matches(proven=True)`` decides. ``fixed_argument`` and
    host-limited ``network_allowlist`` restrict their own port or the destination and nothing else.
    """
    if not guard_matches(guard, target, arguments):
        return None
    where: Literal["tool", "handoff"] = "handoff" if handoff else "tool"
    own = guard.port is not None and port is not None and port.lstrip("/") == guard.port
    if guard.port is not None and port is not None and not own:
        return None  # a rule on another argument says nothing about this port
    if guard.kind == "deny":
        if arguments is not None:
            proven = guard_matches(guard, target, arguments, proven=True)
        else:
            proven = guard.scope == _UNSCOPED
        if not proven:
            return GuardReading("attenuates", False, where)
        return GuardReading("removes", True, "port" if guard.port else where)
    if guard.kind == "fixed_argument":
        if not own:
            return None
        return GuardReading("restricts", True, "destination" if destination else "port")
    if restricts_hosts(guard):
        return GuardReading("restricts", True, "destination")
    return GuardReading("attenuates", False, where)
