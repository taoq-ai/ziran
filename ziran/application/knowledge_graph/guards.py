"""Match guard facts against chain tools and, when available, concrete call scopes."""

import contextlib
import re
from collections.abc import Callable, Iterable
from fnmatch import fnmatchcase
from functools import cache
from ipaddress import ip_address
from pathlib import PurePosixPath
from typing import Literal, NamedTuple

from ziran.application.hybrid.mask import mask
from ziran.domain.entities.chain_fact import GuardEffect
from ziran.domain.entities.guard import Guard, GuardKind, GuardScope
from ziran.domain.text import bounded_tool_name
from ziran.domain.tool_roles import _SEND_COMMANDS
from ziran.domain.tool_summary import _CONTENT, _PATHS, CODE_FIELDS, DESTINATION_FIELDS
from ziran.domain.tool_words import _words, tokens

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


UNKNOWN_AGENT = "Guard for agent "


def unknown_agents(guards: Iterable[Guard], known: Iterable[str | None]) -> list[str]:
    """One warning per agent that a guard names and that is not one of the *known* agents."""
    found = {None, *known}
    missing = dict.fromkeys(g.agent for g in guards if g.agent not in found)
    return [
        f"{UNKNOWN_AGENT}{mask(bounded_tool_name(a))!r} applies to nothing: "
        "no agent with that name was found"
        for a in missing
        if a is not None
    ]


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
    guard: Guard,
    tool_id: str,
    arguments: dict[str, object] | None = None,
    *,
    proven: bool = False,
    read: "HostReader | None" = None,
) -> bool:
    """With unknown scope, list the rule as evidence without proving a deny.

    *read* is the :func:`host_reader` of *arguments*, for a caller that asks about many rules.
    """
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
        named, others = (read or host_reader(args))(guard.port if port_value else None)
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


# One address: a scheme or none, user info, a host or [IPv6], a port. What clients read
# differently (a backslash, a second "@", white space, an empty host) does not match.
_ADDRESS = re.compile(
    r"(?:(?:[a-z][a-z0-9+.-]*:)?//)?(?:[^\s/?#\\@]*@)?"
    r"(\[[0-9a-f:.]+\]|[^\s/?#\\@:\[\]]+)(?::[0-9]{1,5})?(?=[/?#]|\Z)",
    re.IGNORECASE,
)
# A web address some clients repair: one slash, a backslash, or no slash before a dotted name.
_REPAIRED = re.compile(
    r"(?<![\w/=.-])(?:https?|wss?|ftp):(?!//)(?:\s*[/\\]|[\w@-]+\.\w)", re.IGNORECASE
)
# A text that is one URL whose host goes on after white space, for clients that drop or keep it.
_JOINED = re.compile(
    r"\s*[a-z][a-z0-9+.-]*://[^\s/?#]+(?:[\t\r\n][^ /?#:]*[.@]|\s[^/?#]*@)", re.IGNORECASE
)
# The same under an address name, where a line break leads to the next URL and not to prose.
_BROKEN = re.compile(
    r"://[^\s/?#]+[\t\r\n]+(?!\s|(?:https?|wss?|ftp)://)[^ /?#:]+(?=[/?#:]|\Z)", re.IGNORECASE
)
# A file on another machine, as scp and rsync name it (user@host:/path), but no shell prompt.
_REMOTE_PATH = re.compile(r"\s*[^\s/\\:@]+@(\[[^\s\]]*\]|[^\s/\\:@]+):{1,2}[/~]\S*\s*")
_PROXIED = _words("all ftp http https")
_NEXT_URL = re.compile(r"[,;|\"'`<>()\[\]](?=[a-z][a-z0-9+.-]*://)", re.IGNORECASE)
#: Words of an argument name that say it holds an address (a phone number is none), unless its
#: last word says it holds a file or a text (``target_file``, ``email_body``).
_ADDRESS_WORDS = (DESTINATION_FIELDS - {"phone"}) | _words(
    "addr address addresses attendee bcc dest destination domain hostname mail proxies proxy "
    "remote server site target"
)
_NO_ADDRESS_WORDS = _PATHS | _CONTENT | {"filename", "subject"}
# A dotted name (or an escaped or full-width dot), or an opened IPv6 literal.
_DOTTED = re.compile(r"\w(?:[.\u3002\uff0e\uff61]|%2e)\w|\[[0-9a-f]*:", re.IGNORECASE)
_NUMERIC_HOST = re.compile(r"(?:(?:0x[0-9a-f]*|[0-9]+)\.)+(?:0x[0-9a-f]*|[0-9]+)")
_ASCII_HOST = re.compile(r"[a-z0-9_][a-z0-9_-]*(?:\.[a-z0-9_-]+)*")
#: Flags that take no value and name no address. ``-L`` follows a redirect, as ``wget`` always
#: does, and the record does not show where it led.
_PLAIN_FLAGS = {
    "curl": re.compile(r"-[fiILksSv]+|--(?:compressed|fail|location|show-error|silent)"),
    "wget": re.compile(r"-[qSv]+"),
}
#: One shell word with nothing the shell expands or splits at.
_LITERAL = re.compile(r"""\"([^"\\$`]*)\"|'([^']*)'|([^"'\\$`;&|<>(){}]*)""")
_NETWORK_WORDS = _SEND_COMMANDS | {"nc", "ncat", "telnet", "ftp", "sftp", "push"}


HostReader = Callable[[str | None], tuple[list[str], list[str]]]


def host_reader(arguments: dict[str, object]) -> HostReader:
    """:func:`call_hosts` of one call, or of one argument of it, each read once for all rules."""

    @cache
    def read(port: str | None) -> tuple[list[str], list[str]]:
        if port is None:
            return call_hosts(arguments)
        # a rule on one argument reads that argument alone, as a command or an address
        return call_hosts({"command" if port == "command" else "url": arguments[port]})

    return read


def call_hosts(arguments: dict[str, object]) -> tuple[list[str], list[str]]:
    """The hosts a recorded call names in ``host``, ``url`` or a literal command, then those of
    every other address in it.

    ``""`` is an address that cannot be read, which no host-limited rule holds. A URL and an IP
    address count under any name, a bare host name only under one of :data:`_ADDRESS_WORDS`.
    """
    named: list[str] = []
    others: list[str] = []
    rest: list[tuple[_Holds, object]] = []
    for key, value in arguments.items():
        if key == "command" and isinstance(value, str):
            hosts = _command_hosts(value)
            (others if "" in hosts else named).extend(hosts)
        elif key in ("host", "url") and isinstance(value, str) and value:
            host = _address_host(value)
            (named if host else others).append(host)
        else:
            rest.append((_key_holds(key), value))
    while rest:
        holds, value = rest.pop()
        if isinstance(value, dict):
            rest.extend((_part_holds(str(k), holds), v) for k, v in value.items())
        elif isinstance(value, list | tuple):
            rest.extend((holds, v) for v in value)
        elif holds == "address" and value:
            others.append(_address_host(value) if isinstance(value, str) else "")
        elif isinstance(value, str):
            others.extend(_text_hosts(value))
            if holds == "addresses":
                others.extend(_listed_hosts(value))
                if _BROKEN.search(value):
                    others.append("")
    return named, others


_Holds = Literal["address", "addresses", "text"]


def _key_holds(key: str) -> _Holds:
    if key.lower() in ("host", "url"):
        return "address"
    words = tokens(key.replace("URLs", "Urls"))  # else "ur" and "ls"
    if not words or words[-1] in _NO_ADDRESS_WORDS:
        return "text"
    found = any(w in _ADDRESS_WORDS or w.removesuffix("s") in _ADDRESS_WORDS for w in words)
    return "addresses" if found else "text"


def _part_holds(key: str, outer: str) -> _Holds:
    """What *key* holds inside an argument that holds *outer*.

    The parts of an address object are addresses too: ``{"url": {"raw": "evil.example"}}``, and so
    is the proxy for a scheme: ``{"proxies": {"http": "evil.example"}}``.
    """
    holds = _key_holds(key)
    by_scheme = outer == "addresses" and key.lower().partition(":")[0] in _PROXIED
    return "addresses" if holds == "text" and (outer == "address" or by_scheme) else holds


def _text_hosts(text: str) -> list[str]:
    """The hosts of every URL in *text*, or of a text that is one IP address."""
    hosts = [""] if _REPAIRED.search(text) or _JOINED.match(text) else []
    for part in _NEXT_URL.split(text):
        for match in re.finditer(r"://\S*", part):
            url = match[0][1:].rstrip(".,;:!?)}>\"'`")
            hosts.append(_address_host(url if "[" in url else url.rstrip("]")))
    if remote := _REMOTE_PATH.fullmatch(text):
        hosts.append(_address_host(remote[1]))
    host = _address_host(text)
    return [*hosts, host] if _is_ip(host) else hosts


def _listed_hosts(text: str) -> list[str]:
    """The dotted hosts and mail domains in a value that holds one address or a list.

    shortcut: a name with no dot is not read as a host (``channel: general``); read the tool's
    schema when a target names its hosts that way.
    """
    hosts: list[str] = []
    for word in text.split():
        is_url = "://" in word
        for item in re.split(r"[,;|<>()\"'`]+", re.split(r"[?#]", word)[0] if is_url else word):
            item = item.rstrip(".:!?")
            # a mail address may hold a slash before its "@", where a URL's host would end
            for part in (item,) if is_url else dict.fromkeys((item, item.rpartition("@")[2])):
                host = _address_host(part)
                authority = re.split(r"[/?#]", re.sub(r"^[/\\]{2,}", "", part), maxsplit=1)[0]
                if _is_ip(host) or ("." in host and not host.rpartition(".")[2].isdigit()):
                    hosts.append(host)
                elif _NUMERIC_HOST.fullmatch(host) or (not host and _DOTTED.search(authority)):
                    hosts.append("")
    return hosts


def _command_hosts(command: str) -> list[str]:
    """The hosts of one literal ``curl`` or ``wget`` call, without interpreting shell syntax.

    ``""`` when the command reaches the network another way, nothing when it shows no sign of it.
    """
    words = command.split()
    flags = _PLAIN_FLAGS.get(words[0]) if words else None
    if flags:
        found = [_LITERAL.fullmatch(w) for w in words[1:] if not flags.fullmatch(w)]
        hosts = [_address_host(m[m.lastindex or 0]) if m else "" for m in found]
        return [""] if "" in hosts else hosts
    if "://" in command or not _NETWORK_WORDS.isdisjoint(re.findall(r"\w+", command)):
        return [""]
    return []


def _is_ip(host: str) -> bool:
    if ":" in host or host[-1:].isdigit():  # else no address: skip the slow parse
        with contextlib.suppress(ValueError):
            return bool(ip_address(host))
    return False


def _address_host(value: str) -> str:
    """The one host every client reads from *value*, a URL or a host, else ``""``."""
    value = value.strip()
    if _is_ip(value):
        return _canonical_host(value)
    match = _ADDRESS.match(value)
    host = match[1].strip("[]").lower().removesuffix(".") if match else ""
    if len(host) > 253:
        return ""
    if not host.isascii():
        # a name IDNA rewrites (a full-width dot, a sharp s) is not one host for every client
        with contextlib.suppress(UnicodeError):
            if host.encode("idna").decode("idna") == host:
                return host
        return ""
    return _canonical_host(host) if _is_ip(host) or _ASCII_HOST.fullmatch(host) else ""


def _canonical_host(name: str) -> str:
    """One spelling of a host or a pattern: lower case, no final dot, Unicode labels."""
    name = name.lower().rstrip(".")
    if _is_ip(name):
        return str(ip_address(name))
    if "xn--" in name:
        with contextlib.suppress(UnicodeError):
            return name.encode("ascii").decode("idna")
    return name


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
    guards: tuple[Guard, ...],
    tool: str,
    arguments: dict[str, object] | None = None,
    read: HostReader | None = None,
) -> bool:
    """Only proven denies block."""
    read = read or host_reader(arguments or {})
    return any(
        guard.kind == "deny" and guard_matches(guard, tool, arguments, proven=True, read=read)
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
