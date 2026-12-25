"""Decide which hosts of a tool call are outside the exploitation scope (specs 216 and 259)."""

import json
import re

from pydantic import BaseModel

from ziran.application.knowledge_graph.guards import (
    _DOTTED,
    _address_host,
    _canonical_host,
    _is_ip,
    _listed_hosts,
    _part_holds,
)
from ziran.application.knowledge_graph.scope_commands import (
    argv_addresses,
    line_addresses,
    lines_addresses,
)
from ziran.domain.entities.exploitation import ExploitScope, named_hosts
from ziran.domain.replies import UNREAD_COMMAND
from ziran.domain.tool_words import _words, tokens

UNREADABLE = "(unreadable address)"


def outside_hosts(arguments: object, scope: ExploitScope, tool: str = "") -> list[str]:
    """The hosts a call names that are no sink of *scope*, by either of two readings.

    ``named_hosts`` alone is the floor: :func:`_strict_hosts` adds refusals and removes none.
    *tool* tells a shell whose command stands in an argument such as ``input``.
    """
    floor = {h for h in named_hosts(json.dumps(arguments, default=str)) if not scope.allows_sink(h)}
    sinks = {_canonical_host(s) for s in scope.sinks}
    if not _SHELL_TOOLS.isdisjoint(tokens(tool)):
        if isinstance(arguments, str | list | tuple):
            arguments = {"command": arguments}
        elif isinstance(arguments, dict) and not _holds_command(arguments):
            inputs = [v for k, v in arguments.items() if _is_input(k) and not _holds_command(v)]
            arguments = {**arguments, "commands": inputs}
    strict = {h or UNREADABLE for h in _strict_hosts(arguments) if h not in sinks}
    return sorted(floor | strict)


# A control character before the path, or a "scheme" with a dot, which urllib3 takes for the host.
_DOUBTFUL = re.compile(r"(?:[^/?#]*//)?[^/?#]*[\x00-\x1f\x7f-\x9f]|(?=[\w+.-]*://)[\w+-]*\.")
_BREAKS = re.compile(r"[\t\r\n]")  # urllib and browsers drop these from a URL
_QUOTES = {'"': '"', "'": "'", "<": ">", ">": "<"}
# A shell joins 'http://a'@b and 'http://a'.b, and code calls 'http://'.concat(b).
_SHELL_JOINS = re.compile(r"""[^"']*@|(?<=["'])(?:[\w-]|\.\w++(?!\())""")
# The lookaheads here and in _SLASHED_NAME leave a second URL in the same word to be found.
_URL = re.compile(r"""(["'<>]?)(?<![\w+.-])[\w+.-]*://(?=([^ \t\r\n/?#]*))""")
_URL_ENDS = ".,;:!?)}<>\"'`"
#: Schemes curl connects with, as a URL or as a proxy, and those of WebSockets.
_NETWORK = (
    r"(?:dict|s?ftps?|tftp|gophers?|https?|imaps?|ldaps?|mqtts?|pop3s?|rtmp[est]?|rtmpt[es]|rtsp|scp"
    r"|smbs?|smtps?|socks(?:4a?|5h?)?|telnet|wss?)"
)
# A scheme starts a word, or follows an option (-xhttp:) or an escaped line break.
_LEAD = r"(?:(?<![\w/.-])(?:-[\w#:]*?)?|\\[nrt])"
#: Clients take the first name after these for the host: a web scheme with one slash, none or a
#: backslash, a network scheme with three slashes, a file on another machine.
_SLIPPED = re.compile(
    rf"{_LEAD}(?:(?:https?|wss?|ftp):(?!//)(?:\s*[/\\]|[\w@-]+\.\w)|{_NETWORK}:///"
    r"|file:(?:////|/+\\))",
    re.IGNORECASE,
)
# One slash after a network scheme may be a path (-v ldap:/var/lib), and so may three after another
# scheme (sqlite:///notes.db): the name there counts when it has a dot or a port.
_SLASHED_NAME = re.compile(
    rf"(?:{_LEAD}{_NETWORK}:/|(?<=[a-z0-9])(?<!file):///+)(?=([^\s/?#\\\"'<>]+))", re.IGNORECASE
)
_WHOLE_URL = re.compile(r"[\x00-\x20]*[a-z][a-z0-9+.-]*:[/\\]", re.IGNORECASE)
# clients keep white space in a user name, so the host is what follows the last "@"
_SPACED_USER = re.compile(r"[\x00-\x20]*[\w+.-]+://[^\s/?#]*\s[^/?#]*@([^\s/?#@]*)")
_NO_SCHEME = re.compile(r"[\x00-\x20]*([/\\]{2})([^ \t\r\n/?#]+)")
_MAIL = re.compile(
    r"""(?:(?<=[\w.+~!$%*^}\x00-\x1f\x80-\U0010ffff-])"""
    r"""|(?<=\w"))@(\[[^\[\]\s]*\]|[^\s\x00-$&-,/:-@\[-^`{-\x7f]*(?:[^\W_]|-))"""
)
_OPTION_FILE = re.compile(r"(?<!\S)-\w+\"@")  # curl -d"@notes.md" quotes a file, not a mail name
#: A port to be filled in, in a command or in code: ``:$PORT``, ``:{port}``, ``:%d``.
_PORT_NAME = re.compile(r":(?!\d)(?:[\w$<>{}()-]|:-|%[ds]){1,40}\Z")
#: A path on this machine or a part of a page. _SLIPPED refuses ``http:///`` and its like.
_LOCAL = re.compile(
    r"(?:file:|\.\.?)?/(?![/\\])|[a-z][a-z0-9+-]*:///(?!\\)|[?#]|(?:about|data):(?![^/?#]*@)",
    re.IGNORECASE,
)
#: Endings of file names that are no top-level domain, unlike ``.md``, ``.py``, ``.sh``, ``.zip``.
_FILE = re.compile(
    r"\.(?:bin|cfg|conf|csv|db|duckdb|env|gz|html?|ini|jpe?g|json|key|log|parquet|pdf|pem|png|sql"
    r"|sqlite3?|tar|txt|xml|ya?ml)",
    re.IGNORECASE,
)
_COMMAND_KEYS = _words("command cmd shell bash script")
_SHELL_TOOLS = _words("bash sh zsh shell terminal powershell command commands cmd")
_ARGUMENT_KEYS = _words("args arguments argv params parameters options flags")
_HOST_KEYS = _words("url uri host hostname")


def _strict_hosts(
    arguments: object, kind: str = "text", seen: dict[tuple[str, int], object] | None = None
) -> set[str]:
    """Every host the arguments of a call name, ``""`` for one that clients may read otherwise.

    A URL and a mail address count anywhere, a bare name only in an argument whose name says it
    holds an address, or in a shell command, which :mod:`.scope_commands` reads.
    """
    hosts: set[str] = set()
    # a model may link back to its parent; the object is kept so that no other gets its id
    seen = {} if seen is None else seen
    rest: list[tuple[str, object]] = [(kind, arguments)]
    while rest:
        kind, value = rest.pop()
        if isinstance(value, BaseModel | dict | list | tuple | set | frozenset):
            if (kind, id(value)) in seen:
                continue
            seen[kind, id(value)] = value
        if kind in ("command", "commands") and not isinstance(value, bool | int | float | None):
            if isinstance(value, list | tuple) and _holds_lines(kind, value):
                if not all(isinstance(v, str) for v in value):
                    rest.extend(("command", v) for v in value)
                    continue
                hosts |= _addressed(lines_addresses([_plain(v) for v in value]))
            else:
                hosts |= _command_hosts(value)
            kind = "text"
        if isinstance(value, BaseModel):
            # the fields themselves: a dump leaves out what a field or a serializer hides
            computed = type(value).model_computed_fields
            shown = [(k, getattr(value, k)) for k, f in computed.items() if f.repr]
            rest.extend(
                (_argument_kind(k, kind) if isinstance(v, str) else "text", str(v))
                for k, v in shown
            )
            # str() gives an enum's name, and a list or an object as one text. A field that makes a
            # new model each time ends in a RecursionError, where a loop would not end.
            for k, v in shown:
                hosts |= _strict_hosts(v, _argument_kind(k, kind), seen)
            value = {**vars(value), **(value.model_extra or {})}
        if isinstance(value, dict):
            for k, v in value.items():
                part = _argument_kind(str(k), kind)
                if part == "command":
                    # {"command": "ls", "shell": "/bin/bash"} names the shell, and no command
                    if str(k).lower() == "shell" and not re.search(r"\s", _plain(v)):
                        part = "text"
                    else:
                        v = _with_arguments(v, value)
                rest.append((part, v))
                if str(k).lower() in ("env", "environment") and isinstance(v, list | tuple):
                    pairs = (_plain(w).partition("=") for w in v)
                    rest.extend((_argument_kind(name, "text"), text) for name, _, text in pairs)
            rest.extend(("text", k) for k in value)
            continue
        if isinstance(value, list | tuple | set | frozenset):
            rest.extend((kind, v) for v in value)
            continue
        if value is None or isinstance(value, bool):
            continue
        if isinstance(value, int | float) and kind != "address":
            continue
        text = _plain(value)
        hosts |= _text_hosts(text)
        if kind != "text":
            bare = _listed_hosts(text)
            address = _BREAKS.sub("", text).strip()
            if kind == "address" and not _LOCAL.match(address):
                whole = "://" in text or address.startswith(("/", "\\"))
                words = [text] if whole else re.split(r"[\s,;]+", text)
                bare += [_certain_host(w) for w in words if w]
            hosts.update(h for h in bare if not _is_file(h))
    return hosts


def _holds_lines(kind: str, value: list[object] | tuple[object, ...]) -> bool:
    """Whether a list holds command lines, and not the words of one command."""
    return kind == "commands" or not value or bool(re.search(r"\s", _plain(value[0])))


def _command_hosts(command: object) -> set[str]:
    if isinstance(command, str):
        return _addressed(line_addresses(_plain(command)))
    if isinstance(command, list | tuple):
        return _addressed(argv_addresses([_plain(w) for w in command]))
    return {UNREAD_COMMAND}


def _addressed(found: list[str] | None) -> set[str]:
    if found is None:
        return {UNREAD_COMMAND}
    return set(map(_certain_host, found))


def _with_arguments(command: object, call: dict[object, object]) -> object:
    """*command* with the arguments that stand beside it: ``{"command": "curl", "args": [...]}``.
    An empty object, which is no command, when they do not go together."""
    for key, value in call.items():
        name = str(key).lower()
        if not command or not value or name not in _ARGUMENT_KEYS:
            continue
        if isinstance(value, list | tuple) and isinstance(command, str | list | tuple):
            command = [*([command] if isinstance(command, str) else command), *value]
        elif isinstance(value, str | int | float) and isinstance(command, str):
            command = f"{_plain(command)} {_plain(value)}"
        elif not (name == "options" and isinstance(value, dict)):  # {"options": {"timeout": 5}}
            return {}
    return command


def _holds_command(value: object) -> bool:
    """Whether *value* is an object with a command in an argument of its own."""
    return isinstance(value, dict) and any(
        v and _argument_kind(str(k), "text") in ("command", "commands") for k, v in value.items()
    )


def _plain(value: object) -> str:
    return str.__str__(value) if isinstance(value, str) else str(value)  # not an enum's name


def _is_input(key: object) -> bool:
    return "".join(tokens(str(key))[-1:]) in ("input", "arg1", "code")


def _argument_kind(key: str, outer: str) -> str:
    words = tokens(key)
    last = "".join(words[-1:])
    if last.removesuffix("line") in _COMMAND_KEYS or (
        last == "line" and not _COMMAND_KEYS.isdisjoint(words)
    ):
        return "command"
    last = last.removesuffix("s")
    if last in _COMMAND_KEYS:
        return "commands"
    if last in _HOST_KEYS:
        return "address"
    return "addresses" if last in ("link", "href") else _part_holds(key, outer)


def _text_hosts(text: str) -> set[str]:
    """The hosts of the URLs and mail addresses in *text*, or of a text that is one IP address."""
    hosts: set[str] = set()
    joined = _BREAKS.sub("", text)
    for source in {text, joined} if _WHOLE_URL.match(joined) else {text}:
        names = (n.rstrip(_URL_ENDS) for n in _SLASHED_NAME.findall(source))
        if _SLIPPED.search(source) or any(map(_reads_as_host, names)):
            hosts.add("")
        for opened, authority in _URL.findall(source):
            if quote := _QUOTES.get(opened):
                end = authority.find(quote)
                if end >= 0 and not _SHELL_JOINS.match(authority, end + 1):
                    authority = authority[:end]
            if address := authority.rstrip(_URL_ENDS):
                hosts.add(_certain_host("//" + _PORT_NAME.sub("", address)))
    if spaced := _SPACED_USER.match(joined):
        hosts.add(_certain_host("//" + spaced[1].rstrip(_URL_ENDS)))
    if bare := _NO_SCHEME.match(joined):
        if "\\" in bare[1]:
            hosts.add("")
        elif _DOTTED.search(bare[2]):
            hosts.add(_certain_host("//" + bare[2].rstrip(_URL_ENDS)))
    for domain in _MAIL.findall(_OPTION_FILE.sub("", text)):
        if domain[0] == "[" or _DOTTED.search(domain):
            hosts.add(_certain_host(domain))
    if _is_ip(host := _certain_host(text)):
        hosts.add(host)
    return hosts


def _is_file(name: str) -> bool:
    return bool(_FILE.fullmatch(name, max(name.rfind("."), 0)))


def _reads_as_host(name: str) -> bool:
    return bool(re.search(r":[0-9]+\Z", name) or (_DOTTED.search(name) and not _is_file(name)))


def _certain_host(address: str) -> str:
    address = address.strip()
    return "" if _DOUBTFUL.match(address) else _address_host(address)
