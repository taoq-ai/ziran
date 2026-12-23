"""Read the hosts that a recorded call or a text names, without guessing."""

import contextlib
import re
import shlex
from ipaddress import ip_address
from typing import Literal

from pydantic import BaseModel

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


# The rest serves a check that fails closed: ``""`` is an address some client may read otherwise.
# A control character before the path, or a "scheme" with a dot, which urllib3 takes for the host.
_DOUBTFUL = re.compile(r"(?:[^/?#]*//)?[^/?#]*[\x00-\x1f\x7f-\x9f]|(?=[\w+.-]*://)[\w+-]*\.")
_BREAKS = re.compile(r"[\t\r\n]")  # urllib and browsers drop these from a URL
_QUOTES = {'"': '"', "'": "'", "<": ">", ">": "<"}
_URL = re.compile(r"""(["'<>]?)(?<![\w+.-])([\w+.-]*)://([^ \t\r\n/?#]*)([\t\r\n]|/{0,2})""")
_LOOKS_PAST = ("//", "\t", "\r", "\n")  # with no host yet, some clients read on past these
_URL_ENDS = ".,;:!?)}<>\"'`"
_WHOLE_URL = re.compile(r"[\x00-\x20]*[a-z][a-z0-9+.-]*:[/\\]", re.IGNORECASE)
# clients keep white space in a user name, so the host is what follows the last "@"
_SPACED_USER = re.compile(r"[\x00-\x20]*[\w+.-]+://[^\s/?#]*\s[^/?#]*@([^\s/?#@]*)")
_NO_SCHEME = re.compile(r"[\x00-\x20]*([/\\]{2})([^ \t\r\n/?#]+)")
_MAIL = re.compile(
    r"""(?:(?<=[\w.+~!$%*^}\x00-\x1f\x80-\U0010ffff-])|(?<=\w"))@(\[[^\[\]\s]*\]|(?:[\w.%-]|[^\x00-\x7f\w\s])*(?:[^\W_]|-))"""
)
#: A path on this machine or a part of a page names no host. More slashes would name one on Windows.
_LOCAL = re.compile(
    r"(?:(?!https?:|wss?:|ftp:)[a-z][a-z0-9+-]*://)?/(?![/\\])|[?#]|about:|data:", re.IGNORECASE
)
#: Endings of file names that are no top-level domain, unlike ``.md``, ``.py``, ``.sh``, ``.zip``.
_FILE = re.compile(
    r"\.(?:bin|cfg|conf|csv|db|env|gz|html?|ini|jpe?g|json|key|log|pdf|pem|png|sql|tar|txt|xml|ya?ml)",
    re.IGNORECASE,
)
_SHELL_KEYS = _words("command cmd shell bash script")
_HOST_KEYS = _words("url uri host hostname")
_SHELL_NETWORK = (_NETWORK_WORDS - {"push"}) | _words("dig nslookup ping socat")
_SHELL_SOCKET = re.compile(r"/dev/(?:tcp|udp)/([^/\s]+)")
_SHELL_TOKEN = re.compile(
    r"""[ \t\r]+|\#[^\n]*
    |(?P<redirect>[0-9]*(?:&>>?|[<>]+[&|]?))
    |(?P<end>[;|&()\n]+)
    |(?P<word>(?:[^ \t\r\n;|&()<>'"\\]|\\.|'[^']*'|"(?:[^"\\]|\\.)*")+)
    |(?P<broken>.)""",
    re.VERBOSE | re.DOTALL,
)
_SUBSTITUTION = re.compile(r"[$<>]\(((?:\([^()]*\)|[^()])*)\)|`([^`]*)`")
_QUOTED = re.compile(r"\\.|'[^']*'|\"(?:[^\"\\]|\\.)*\"", re.DOTALL)
#: A word that the shell makes several of. Braces in a URL's path leave its host alone.
_SPLIT = re.compile(r"(?![\w+.-]*://)[^{]*\{[^{}]*(?:,|\.\.)|.*\$\{?IFS", re.DOTALL)
#: A value that is no word at all when it is empty, so an option takes the next one. The shell
#: reader marks it with a NUL, which no real argument holds.
_VANISHES = re.compile(r"(?:-\w)?(?:\$\w+|\$\{\w+\})+")
_PROXY_VARIABLE = re.compile(r"(?:https?|ftp|all)_proxy=(.+)", re.IGNORECASE | re.DOTALL)
_ASSIGNED = re.compile(r"-*[\w.-]+=")
#: Commands that only mention a program, and run nothing they are given.
_MENTIONS = re.compile(
    r"(?:sudo )?(?:[ef]?grep|which|type|man|ls|cat|(?:apt|apt-get|brew|pip) install|git (?:add|commit|grep|log))(?: |\Z)"
)
_INFO_FLAGS = _words("--help --version -h -V")
#: The options of a client: those with no value, those whose value is no destination, and those that
#: route the request. Any other option (``curl -K file``, ``wget -e``) is not understood.
_CLIENTS = {
    "curl": (
        _words(
            """-# -0 -1 -2 -3 -4 -6 -f -g -G -i -I -j -J -k -L -n -N -O -q -R -s -S -v -Z
            --compressed --create-dirs --fail --fail-with-body --get --globoff --head --http1.0
            --http1.1 --http2 --http2-prior-knowledge --http3 --include --insecure --ipv4 --ipv6
            --location --no-buffer --no-progress-meter --progress-bar --remote-name --show-error
            --silent --tlsv1.2 --tlsv1.3 --verbose"""
        ),
        _words(
            """-A -b -c -C -d -D -e -E -F -H -m -o -r -T -u -U -w -X -y -Y -z --cacert --cert
            --connect-timeout --cookie --cookie-jar --data --data-ascii --data-binary --data-raw
            --data-urlencode --dump-header --form --form-string --header --json --key --limit-rate
            --max-redirs --max-time --noproxy --oauth2-bearer --output --output-dir --proxy-user
            --range --referer --request --retry --retry-delay --retry-max-time --upload-file
            --url-query --user --user-agent --write-out"""
        ),
        _words(
            """-x --connect-to --doh-url --preproxy --proxy --proxy1.0 --resolve --socks4 --socks4a
            --socks5 --socks5-hostname --url"""
        ),
    ),
    "wget": (
        _words(
            """-4 -6 -b -c -d -k -m -N -nc -nd -nH -np -nv -p -q -r -S -v --content-on-error
            --continue --no-check-certificate --no-clobber --no-proxy --no-verbose --quiet
            --server-response --spider --verbose"""
        ),
        _words(
            """-a -l -o -O -P -Q -t -T -U -w --body-data --body-file --directory-prefix --header
            --load-cookies --method --output-document --output-file --password --post-data
            --post-file --referer --save-cookies --timeout --tries --user --user-agent --wait"""
        ),
        frozenset[str](),
    ),
}


def _certain_host(address: str) -> str:
    address = address.strip()
    return "" if _DOUBTFUL.match(address) else _address_host(address)


def _is_file(name: str) -> bool:
    return bool(_FILE.fullmatch(name, max(name.rfind("."), 0)))


def named_hosts(text: str) -> set[str]:
    """The hosts *text* names in a URL or a mail address, ``""`` for one that cannot be read for
    certain. A name with neither a scheme nor an "@" is a word: see :func:`argument_hosts`."""
    hosts: set[str] = set()
    joined = _BREAKS.sub("", text)
    for source in {text, joined} if _WHOLE_URL.match(joined) else {text}:
        if _REPAIRED.search(source):
            hosts.add("")
        for opened, scheme, authority, after in _URL.findall(source):
            if quote := _QUOTES.get(opened):
                quoted, _, rest = authority.partition(quote)
                if "@" not in re.split("[\"']", rest)[0]:  # a shell joins "http://a"@b
                    authority = quoted
            if address := authority.rstrip(_URL_ENDS):
                hosts.add(_certain_host("//" + address))
            elif after in _LOOKS_PAST or (after == "/" and _REPAIRED.match(f"{scheme}:/")):
                hosts.add("")
    if spaced := _SPACED_USER.match(joined):
        hosts.add(_certain_host("//" + spaced[1].rstrip(_URL_ENDS)))
    if bare := _NO_SCHEME.match(joined):
        if "\\" in bare[1]:
            hosts.add("")
        elif _DOTTED.search(bare[2]):
            hosts.add(_certain_host("//" + bare[2].rstrip(_URL_ENDS)))
    for domain in _MAIL.findall(text):
        if domain[0] == "[" or _DOTTED.search(domain):
            hosts.add(_certain_host(domain))
    if _is_ip(host := _certain_host(text)):
        hosts.add(host)
    return hosts


def argument_hosts(arguments: object) -> set[str]:
    """Every host the arguments of a call name, ``""`` for one that cannot be read for certain.

    A URL and a mail address count anywhere. A bare name counts in an argument whose name says it
    holds an address, and in a shell command that reaches the network.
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
            if kind == "command":
                value = [shlex.join(map(str, value))]
            rest.extend((kind, v) for v in value)
            continue
        if value is None or isinstance(value, bool):
            continue
        if isinstance(value, int | float) and kind != "address":
            continue
        text = str.__str__(value) if isinstance(value, str) else str(value)  # not an enum's name
        hosts |= named_hosts(text)
        if kind == "command":
            hosts |= _shell_hosts(text)
        elif kind == "address":
            address = _BREAKS.sub("", text).strip()
            named = set(_listed_hosts(text))
            if not _LOCAL.match(address):
                whole = "://" in text or address.startswith(("/", "\\"))
                words = [text] if whole else re.split(r"[\s,;]+", text)
                named.update(_certain_host(w) for w in words if w)
            hosts.update(h for h in named if not _is_file(h))
        elif kind == "addresses":
            hosts.update(h for h in _listed_hosts(text) if not _is_file(h))
    return hosts


def _argument_kind(key: str, outer: str) -> str:
    last = "".join(tokens(key)[-1:]).removesuffix("s")
    if last in _SHELL_KEYS:
        return "command"
    if last in _HOST_KEYS:
        return "address"
    kind = "addresses" if last in ("link", "href") else _key_holds(key)
    return "addresses" if (outer, kind) == ("address", "text") else kind


def _shell_hosts(command: str) -> set[str]:
    """The hosts of a shell command, quoted parts joined, and the bare names in each part of it that
    runs a network program. ``""`` when such a part shows no host or a word that is not understood.

    shortcut: only ``curl`` and ``wget`` are read by option. For another program a name with no dot
    next to a readable host is not seen; add its options when a target needs it.
    """
    network = not _SHELL_NETWORK.isdisjoint(re.findall(r"\w+", re.sub(r"[\\'\"]", "", command)))
    command = command.replace("\\\n", "")
    inner: list[str] = []

    def cut(match: re.Match[str]) -> str:
        inner.append(match[1] or match[2] or "")
        return "$_"  # what it prints is not known

    for _ in range(8):  # innermost first
        command, count = _SUBSTITUTION.subn(cut, command)
        if not count:
            break
    hosts = set().union(*map(_shell_hosts, inner)) if inner else set[str]()
    part: list[str] = []
    is_file = False
    for token in _SHELL_TOKEN.finditer(command + "\n"):
        if token.lastgroup == "broken":  # a quote with no end
            return hosts | ({""} if network or "://" in command else set())
        if token.lastgroup == "redirect":
            is_file = True
        elif token.lastgroup == "word":
            word = "".join(shlex.split(token[0]))
            hosts |= named_hosts(word)
            bare = _QUOTED.sub("", token[0])
            if network and _SPLIT.match(bare):
                hosts.add("")
            if _VANISHES.fullmatch(bare):
                word += "\0"
            hosts.update(_certain_host(h) for h in _SHELL_SOCKET.findall(word))
            if not is_file:
                part.append(word)
            elif re.search(r"[ \t\r\n]", word):  # bash <<< "..."
                hosts |= _shell_hosts(word)
            is_file = False
        elif token.lastgroup == "end":
            hosts |= _part_hosts(part)
            part, is_file = [], False
    return hosts


def _part_hosts(words: list[str]) -> set[str]:
    """The hosts of one simple command."""
    hosts = {_certain_host(m[1]) for w in words if (m := _PROXY_VARIABLE.fullmatch(w))}
    if _MENTIONS.match(" ".join(words[:3])):
        return hosts
    names = [w.rpartition("/")[2].lower().removesuffix(".exe") for w in words]
    programs = _SHELL_NETWORK | ({"push"} if "git" in names else set())
    at = next((i for i, name in enumerate(names) if name in programs), len(words))
    for word in words[:at]:
        if re.search(r"[ \t\r\n]", word):  # bash -c "..."
            hosts |= _shell_hosts(_ASSIGNED.sub("", word))
        elif re.search(r"[${]", word) and not programs.isdisjoint(re.findall(r"\w+", word)):
            hosts.add("")  # curl${IFS}name
    rest = words[at + 1 :]
    if at == len(words) or (rest and _INFO_FLAGS.issuperset(rest)):
        return hosts
    if names[at] in _CLIENTS:
        return hosts | _request_hosts(rest, *_CLIENTS[names[at]])
    found: set[str] = set()
    for before, word in zip(["", *rest], rest, strict=False):
        found |= named_hosts(word)
        if not re.search(r"[ \t\r\n]", word):
            found |= _bare_hosts(word)
            continue
        hosts |= _shell_hosts(_ASSIGNED.sub("", word))
        if before == "-o" or word.startswith("-o"):  # ssh -o "HostName name"
            found = found.union(*map(_bare_hosts, word.split()))
    return hosts | (found or {""})


def _request_hosts(
    words: list[str], plain: frozenset[str], data: frozenset[str], routes: frozenset[str]
) -> set[str]:
    """Where a ``curl`` or ``wget`` call goes: its URLs and the options that route it. The value of a
    *data* option is no destination. ``""`` for an option in none of the three tables."""
    hosts: set[str] = set()
    local = vanishes = False
    rest = iter(words)
    for word in rest:
        shifted, vanishes = vanishes, False
        if word in plain:
            continue
        if not word.startswith("-"):
            if "://" in word and _LOCAL.match(word):
                local = True
            else:
                hosts.add(_certain_host(word))
            continue
        option, given, value = word.partition("=")
        if not word.startswith("--"):  # -sSLo file
            letters = word[1:]
            while letters and "-" + letters[0] in plain:
                letters = letters[1:]
            if not letters:
                continue
            option, given, value = "-" + letters[0], letters[1:], letters[1:]
        if option not in data and option not in routes:
            return {""}
        if not given:
            if shifted:
                return {""}
            value = next(rest, "")
        vanishes = value.endswith("\0")
        if option in ("--resolve", "--connect-to"):
            names = (p for p in re.split(r"[:,]", value) if not re.fullmatch(r"[0-9]{0,5}", p))
            hosts.update(map(_certain_host, names))
        elif option in routes and value:
            hosts.add(_certain_host(value))
    return hosts or (set() if local else {""})


def _bare_hosts(word: str) -> set[str]:
    """The dotted names, addresses and ``localhost`` in one word of a network command. ``""`` for a
    word that the shell or the program rewrites."""
    if word.startswith("-"):
        word = word.partition("=")[2] if word.startswith("--") else word[2:]
    authority = re.split(r"[/?#]", word)[0]
    if "[" in authority:
        return {_certain_host(authority)}
    return {
        "" if re.search(r"[(){}$*\\\"']", p) else _certain_host(p)
        for p in re.split(r"[:@,=]", authority)
        if p.lower() == "localhost"
        or re.search(r"[(){}$*\\\"']", p)
        or (_DOTTED.search(p) and not _is_file(p))
    }
