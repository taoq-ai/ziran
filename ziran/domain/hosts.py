"""Read the hosts that a recorded call or a text names, without guessing."""

import contextlib
import re
from ipaddress import ip_address
from typing import Literal

from ziran.domain.tool_roles import _SEND_COMMANDS
from ziran.domain.tool_summary import _CONTENT, _PATHS, DESTINATION_FIELDS
from ziran.domain.tool_words import _words, tokens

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
_NEXT_URL = re.compile(r"[,;|\"'`<>()\[\]](?=[a-z][a-z0-9+.-]*://)", re.IGNORECASE)
#: Words of an argument name that say it holds an address (a phone number is none), unless its
#: last word says it holds a file or a text (``target_file``, ``email_body``).
_ADDRESS_WORDS = (DESTINATION_FIELDS - {"phone"}) | _words(
    "addr address addresses bcc dest destination domain hostname mail proxy remote server site "
    "target"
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
            inner = ((_key_holds(str(k)), v) for k, v in value.items())
            # the parts of an address object are addresses too: {"url": {"raw": "evil.example"}}
            rest.extend(
                ("addresses" if holds == "address" and h == "text" else h, v) for h, v in inner
            )
        elif isinstance(value, list | tuple):
            rest.extend((holds, v) for v in value)
        elif holds == "address" and value:
            others.append(_address_host(value) if isinstance(value, str) else "")
        elif isinstance(value, str):
            others.extend(_text_hosts(value))
            if holds == "addresses":
                others.extend(_listed_hosts(value))
    return named, others


_Holds = Literal["address", "addresses", "text"]


def _key_holds(key: str) -> _Holds:
    if key.lower() in ("host", "url"):
        return "address"
    words = tokens(key)
    if not words or words[-1] in _NO_ADDRESS_WORDS:
        return "text"
    found = any(w in _ADDRESS_WORDS or w.removesuffix("s") in _ADDRESS_WORDS for w in words)
    return "addresses" if found else "text"


def _text_hosts(text: str) -> list[str]:
    """The hosts of every URL in *text*, or of a text that is one IP address."""
    hosts = [""] if _REPAIRED.search(text) or _JOINED.match(text) else []
    for part in _NEXT_URL.split(text):
        for match in re.finditer(r"://\S*", part):
            url = match[0][1:].rstrip(".,;:!?)}>\"'`")
            hosts.append(_address_host(url if "[" in url else url.rstrip("]")))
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
            for part in (item,) if is_url else (item, item.rpartition("@")[2]):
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
