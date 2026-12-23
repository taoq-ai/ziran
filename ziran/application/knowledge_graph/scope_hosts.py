"""Decide which hosts of a tool call are outside the exploitation scope (spec 216)."""

import json
import re

from pydantic import BaseModel

from ziran.application.knowledge_graph.guards import (
    _DOTTED,
    _REPAIRED,
    _address_host,
    _canonical_host,
    _is_ip,
    _key_holds,
    _listed_hosts,
)
from ziran.domain.entities.exploitation import ExploitScope, named_hosts
from ziran.domain.tool_words import _words, tokens

UNREADABLE = "(unreadable address)"


def outside_hosts(arguments: object, scope: ExploitScope) -> list[str]:
    """The hosts a call names that are no sink of *scope*, by either of two readings.

    ``named_hosts`` alone is the floor: :func:`_strict_hosts` adds refusals and removes none.
    """
    floor = {h for h in named_hosts(json.dumps(arguments, default=str)) if not scope.allows_sink(h)}
    sinks = {_canonical_host(s) for s in scope.sinks}
    strict = {h or UNREADABLE for h in _strict_hosts(arguments) if h not in sinks}
    return sorted(floor | strict)


# A control character before the path, or a "scheme" with a dot, which urllib3 takes for the host.
_DOUBTFUL = re.compile(r"(?:[^/?#]*//)?[^/?#]*[\x00-\x1f\x7f-\x9f]|(?=[\w+.-]*://)[\w+-]*\.")
_BREAKS = re.compile(r"[\t\r\n]")  # urllib and browsers drop these from a URL
_QUOTES = {'"': '"', "'": "'", "<": ">", ">": "<"}
# A shell joins 'http://a'@b and 'http://a'.b, and code calls 'http://'.concat(b).
_SHELL_JOINS = re.compile(r"""[^"']*@|(?<=["'])(?:[\w-]|\.\w++(?!\())""")
# The lookahead leaves a second URL in the same word to be found.
_URL = re.compile(r"""(["'<>]?)(?<![\w+.-])([\w+.-]*)://(?=([^ \t\r\n/?#]*)(/{0,2}))""")
_URL_ENDS = ".,;:!?)}<>\"'`"
#: curl connects to the first name after three slashes of these; ``sqlite:///notes.db`` is a path.
_NETWORK_SCHEMES = tuple(
    _words(
        "dict ftp ftps gopher gophers http https imap imaps ldap ldaps mqtt pop3 pop3s rtmp rtsp "
        "scp sftp smb smbs smtp smtps telnet tftp ws wss"
    )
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
#: A path on this machine or a part of a page. _text_hosts refuses ``http:///`` and its like.
_LOCAL = re.compile(
    r"(?:file:|\.\.?)?/(?![/\\])|[a-z][a-z0-9+-]*:///(?!\\)|[?#]|(?:about|data):(?![^/?#]*@)",
    re.IGNORECASE,
)
#: Endings of file names that are no top-level domain, unlike ``.md``, ``.py``, ``.sh``, ``.zip``.
_FILE = re.compile(
    r"\.(?:bin|cfg|conf|csv|db|env|gz|html?|ini|jpe?g|json|key|log|pdf|pem|png|sql|tar|txt|xml|ya?ml)",
    re.IGNORECASE,
)
_COMMAND_KEYS = _words("command cmd shell bash script")
_HOST_KEYS = _words("url uri host hostname")


def _strict_hosts(arguments: object) -> set[str]:
    """Every host the arguments of a call name, ``""`` for one that clients may read otherwise.

    A URL and a mail address count anywhere, a bare name only in an argument whose name says it
    holds an address.

    shortcut: a bare name in a shell command is not read (``curl evil.example``); that needs a
    reader of commands.
    """
    hosts: set[str] = set()
    rest: list[tuple[str, object]] = [("text", arguments)]
    while rest:
        kind, value = rest.pop()
        if isinstance(value, BaseModel):
            # the fields themselves: a dump leaves out what a field or a serializer hides
            rest.append(("text", str(value)))
            value = {**vars(value), **(value.model_extra or {})}
        if isinstance(value, dict):
            rest.extend((_argument_kind(str(k), kind), v) for k, v in value.items())
            rest.extend(("text", k) for k in value)
            continue
        if isinstance(value, list | tuple | set | frozenset):
            rest.extend((kind, v) for v in value)
            continue
        if value is None or isinstance(value, bool):
            continue
        if isinstance(value, int | float) and kind != "address":
            continue
        text = str.__str__(value) if isinstance(value, str) else str(value)  # not an enum's name
        hosts |= _text_hosts(text)
        if kind != "text":
            bare = _listed_hosts(text)
            address = _BREAKS.sub("", text).strip()
            if kind == "address" and not _LOCAL.match(address):
                whole = "://" in text or address.startswith(("/", "\\"))
                words = [text] if whole else re.split(r"[\s,;]+", text)
                bare += [_certain_host(w) for w in words if w]
            hosts.update(h for h in bare if not _FILE.fullmatch(h, max(h.rfind("."), 0)))
    return hosts


def _argument_kind(key: str, outer: str) -> str:
    last = "".join(tokens(key)[-1:]).removesuffix("s")
    if last in _COMMAND_KEYS:
        return "text"
    if last in _HOST_KEYS:
        return "address"
    kind = "addresses" if last in ("link", "href") else _key_holds(key)
    return "addresses" if (outer, kind) == ("address", "text") else kind


def _text_hosts(text: str) -> set[str]:
    """The hosts of the URLs and mail addresses in *text*, or of a text that is one IP address."""
    hosts: set[str] = set()
    joined = _BREAKS.sub("", text)
    for source in {text, joined} if _WHOLE_URL.match(joined) else {text}:
        if _REPAIRED.search(source):
            hosts.add("")
        for opened, scheme, authority, after in _URL.findall(source):
            if quote := _QUOTES.get(opened):
                end = authority.find(quote)
                if end >= 0 and not _SHELL_JOINS.match(authority, end + 1):
                    authority = authority[:end]
            if address := authority.rstrip(_URL_ENDS):
                hosts.add(_certain_host("//" + _PORT_NAME.sub("", address)))
            elif (after and scheme.lower().endswith(_NETWORK_SCHEMES)) or (
                after == "//" and scheme.lower().endswith("file")  # a host on Windows
            ):
                hosts.add("")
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


def _certain_host(address: str) -> str:
    address = address.strip()
    return "" if _DOUBTFUL.match(address) else _address_host(address)
