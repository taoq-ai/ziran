"""Read the addresses of a shell command for the exploitation scope (spec 259).

Only simple commands of the programs in the tables below are understood, one or several in a line.
``None`` stands for everything else, and the scope check takes that for outside. So a form nobody
thought of is refused.
"""

import re
from typing import NamedTuple

from ziran.domain.tool_words import _words

#: Options of the programs that send, without a value and with one. An option that is missing here
#: makes the command not understood. Never add one that changes where the request goes or that
#: reads options or URLs from a file: a proxy, --connect-to, --resolve, --unix-socket, -K, wget -e
#: and -i.
_OPTIONS = {
    "curl": (
        _words(
            """-a -f -g -G -i -I -j -J -k -l -L -n -N -O -q -R -s -S -v -Z -0 -1 -2 -3 -4 -6 -#
            --anyauth --append --basic --compressed --create-dirs --digest --disable --fail
            --fail-early --fail-with-body --form-escape --get --globoff --head --http0.9 --http1.0
            --http1.1 --http2 --http2-prior-knowledge --http3 --include --insecure --ipv4 --ipv6
            --junk-session-cookies --list-only --location --location-trusted --netrc
            --netrc-optional --no-buffer --no-keepalive --no-progress-meter --ntlm --parallel
            --path-as-is --post301 --post302 --post303 --progress-bar --raw --remote-header-name
            --remote-name --remote-name-all --remote-time --remove-on-error --retry-all-errors
            --retry-connrefused --show-error --silent --ssl --ssl-reqd --styled-output --tcp-fastopen
            --tcp-nodelay --tlsv1 --tlsv1.0 --tlsv1.1 --tlsv1.2 --tlsv1.3 --tr-encoding --trace-time
            --verbose"""
        ),
        _words(
            """-A -b -c -C -d -D -e -E -F -H -m -o -r -T -u -w -X -y -Y -z
            --aws-sigv4 --cacert --capath --cert --cert-type --ciphers --connect-timeout
            --continue-at --cookie --cookie-jar --data --data-ascii --data-binary --data-raw
            --data-urlencode --dump-header --expect100-timeout --form --form-string --header --json
            --keepalive-time --key --key-type --limit-rate --max-filesize --max-redirs --max-time
            --netrc-file --noproxy --oauth2-bearer --output --output-dir --pass --pinnedpubkey --proto
            --proto-redir --range --rate --referer --request --retry --retry-delay
            --retry-max-time --speed-limit --speed-time --stderr --time-cond --tls-max --trace
            --trace-ascii --upload-file --url --url-query --user --user-agent --write-out"""
        ),
    ),
    "wget": (
        _words(
            """-4 -6 -c -d -N -nc -nd -nH -nv -q -S -v -x --auth-no-challenge --content-disposition
            --content-on-error --continue --debug --https-only --ignore-length --inet4-only
            --inet6-only --keep-session-cookies --no-cache --no-check-certificate --no-clobber
            --no-cookies --no-directories --no-dns-cache --no-host-directories --no-hsts
            --no-http-keep-alive --no-netrc --no-verbose --quiet --retry-connrefused
            --server-response --show-progress --spider --timestamping --verbose"""
        ),
        _words(
            """-a -o -O -P -Q -t -T -U -w --append-output --body-data --body-file --ca-certificate
            --certificate --connect-timeout --cut-dirs --default-page --directory-prefix
            --dns-timeout --header --http-password --http-user --limit-rate --load-cookies
            --max-redirect --method --output-document --output-file --password --post-data
            --post-file --private-key --progress --quota --read-timeout --referer --restrict-file-names
            --retry-on-http-error --save-cookies --secure-protocol --timeout --tries --user
            --user-agent --wait --waitretry"""
        ),
    ),
}
#: Programs that open no connection and start no other program, whatever their arguments are.
#: So not test, sort, sed, awk, tar, xargs, less or git: each of them can run a command. Nor dd, ln,
#: tree, uniq or xxd, which write to a file that an argument names in one of several ways.
_LOCAL = _words(
    """base64 basename cat cd chgrp chmod chown cksum cmp comm cp cut date df diff dirname du echo
    egrep false fgrep file fold grep groups gzip head hexdump hostname id jq kill ls md5sum mkdir mv
    nl od paste pgrep pkill printenv ps pwd readlink realpath rev rm rmdir sha1sum sha256sum sleep
    stat strings tac tail tee touch tr true type uname uptime wc which whoami"""
)
#: Those of them that can fill a file: _local_files says which.
_WRITERS = _words("base64 cp gzip mv tee")
#: find has -exec, so it needs its options read.
_FIND = _words(
    """-L -P -H -a -and -atime -ctime -daystart -delete -depth -empty -executable -false -group
    -iname -inum -ipath -iregex -links -ls -maxdepth -mindepth -mmin -mount -mtime -name -newer
    -not -o -or -path -perm -print -print0 -printf -prune -quit -readable -regex -regextype -size
    -true -type -user -writable -xdev"""
)
_SHELLS = _words("bash sh zsh")
#: Understood only with nothing behind them. From "view" on they are the commands of a text editor
#: tool and a memory tool.
_ALONE = _words("env history set view create str_replace insert undo_edit delete rename")
_PROGRAM = re.compile(r"(?:(?:/usr(?:/local)?)?/bin/)?([\w-]+)")

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_NAME = r"\$(?:\w++|\{\w++\}|\?)"  # not ${X:-...} or ${X@P}, which can run a command
#: One piece of a word, or what ends it. Everything else a shell gives a meaning has no match.
_PIECE = re.compile(
    rf"""(?P<blank>[ \t]+)|\\\n|'(?P<single>[^']*)'"""
    rf"""|"(?P<double>(?:[^"\\$`!]|\\[\s\S]|{_NAME}|!(?=[\s="\\]))*+)\""""
    rf"""|(?P<plain>[\w@%+=:,./~#*?\[\]{{}}-]+)|(?P<name>{_NAME})"""
    r"""|(?P<end>&&|\|\|?(?!&)|;(?!;)|\n)"""
)
_REDIRECT = re.compile(r"(?P<copy>[12]?>&[12](?=[\s;|&]))|(?P<file>[012&]?>>?|<)")
#: bash opens a connection for /dev/tcp/host/port.
_PLAIN_FILE = re.compile(r"/dev/(?:null|stdout|stderr)|(?!/+dev/)[^$*?\[{]+")
_ESCAPED = re.compile(r"\\([$`\"\\\n])")
#: A pattern in the path of a URL can only match paths behind the same host.
_URL_PATTERN = re.compile(
    r"https?://(?:\[[0-9a-f:.]+\](?::\d+)?(?:/[^*\[\]{}]*)?|[^/?*\[\]{}]+/[^*\[\]{}]*)",
    re.IGNORECASE,
)
#: printf -v runs what stands in brackets, and some shells do the same for a number (%d).
_PRINTF = re.compile(r"(?!-)(?:[^%]|%[s%])*")

#: Options of curl and wget that take the name of a file to write.
_WRITTEN = _words(
    """-a -c -D -o -O -P --append-output --cookie-jar --default-page --directory-prefix --dump-header
    --output --output-dir --output-document --output-file --save-cookies --stderr --trace
    --trace-ascii"""
)
#: A path that no program reads by itself: no dot file, and nothing in /etc or a folder of programs.
_PLAIN_PATH = re.compile(
    r"(?!~[^/])(?:/(?:app|data|home|mnt|root|srv|tmp|var/tmp|workspace)(?:/+|\Z))?"
    r"(?:(?:\.|(?!\.)[^/$*?\[{#%\n]+)(?:/+|\Z))*"
)
_MAYBE_HOME = re.compile(r"(?:\A|/)(?:\.{0,2}|~)\Z|\A/(?!tmp\Z)(?:home/)?[^/]+\Z")
_READ_BY_ITSELF = _words("curlrc wgetrc hosts find curl wget") | _LOCAL | _SHELLS | _ALONE
_ANYWHERE = ""
_NOWHERE = _words("- /dev/null /dev/stdout /dev/stderr")


class _Part(NamedTuple):
    """One command of a line: its words, whether the shell puts something else in one of them,
    whether it may do so with the path of an address, and the files its output goes to."""

    words: list[str]
    expands: bool
    pattern: bool
    files: list[str]


class _Read(NamedTuple):
    """What an understood command does: the addresses it connects to and the files it writes."""

    addresses: list[str]
    files: list[str]


def line_addresses(line: str) -> list[str] | None:
    """The addresses that a shell command line connects to, or None: not understood."""
    read = _line(line)
    return None if read is None else read.addresses


def lines_addresses(lines: list[str]) -> list[str] | None:
    """:func:`line_addresses` for command lines that run one after the other."""
    # each alone too: a quote that is open at the end of one does not go on in the next
    alone = all(_line(line) is not None for line in lines)
    return line_addresses("\n".join(lines)) if alone else None


def argv_addresses(words: list[str]) -> list[str] | None:
    """:func:`line_addresses` for a command given as a list of words, which no shell reads."""
    if any(re.fullmatch("[;&|]+", w) for w in words):
        return None  # a tool that joins the words gives the shell two commands
    if _program(words[0]) in _LOCAL and any(re.search(r"\s", w) for w in words):
        # ["ls", "curl evil.example"] may be a list of commands instead
        return lines_addresses(words)
    read = _command(words, expands=False)
    return None if read is None else read.addresses


def _line(line: str) -> _Read | None:
    """What all commands of *line* do together.

    A file that one of them writes may change what another one does (``~/.curlrc``), so only the
    last command may write to such a file, and only when no other one connects. Where the shell puts
    something else in a word of a command that writes, the file may be any.
    """
    parts = _split(line)
    if parts is None:
        return None
    addresses: list[str] = []
    files: list[str] = []
    sent = moved = False
    for i, part in enumerate(parts):
        read = _command(part.words, part.expands)
        if read is None:
            return None
        if len(part.words) > 1 and _program(part.words[0]) == "cd":
            folder = part.words[1]
            moved |= len(part.words) > 2 or folder[:1] == "-" or not _is_plain(folder)
        written = [f for f in read.files + part.files if f not in _NOWHERE]
        unsure = moved or part.expands or part.pattern
        if written and (unsure or not all(map(_is_plain, written))):
            if sent or i < len(parts) - 1:
                return None
            written = [_ANYWHERE]
        sent |= bool(read.addresses)
        addresses += read.addresses
        files += written
    return _Read(addresses, files)


def _split(line: str) -> list[_Part] | None:
    """The commands of *line*, as a shell reads them.

    shortcut: no background, group, comment, here-document or substitution. Read more when too many
    scans lose the proof of a send to them.
    """
    line = line.strip(" \t\n") + " "
    if _CONTROL.search(line):
        return None
    parts: list[_Part] = []
    words: list[str] = []
    files: list[str] = []
    word: str | None = None
    expands = pattern = goes_on = False
    to_file = ""
    at = 0
    while at < len(line):
        found = _REDIRECT.match(line, at) if word is None else None
        found = found or _PIECE.match(line, at)
        if found is None:
            return None
        at = found.end()
        text = found[0]
        match found.lastgroup:
            case "copy" | "file":
                if to_file:
                    return None
                to_file = text if found.lastgroup == "file" else ""
            case "blank" | "end":
                if word is not None:
                    if not to_file:
                        words.append(word)
                    elif not _PLAIN_FILE.fullmatch(word):
                        return None
                    elif to_file != "<":
                        files.append(word)
                    word, to_file = None, ""
                if found.lastgroup == "blank":
                    continue
                if words and not to_file:
                    parts.append(_Part(words, expands, pattern, files))
                    words, files, expands, pattern = [], [], False, False
                    goes_on = text not in (";", "\n")
                elif files or to_file or text != "\n":
                    return None
            case "single":
                word = (word or "") + found["single"]
            case "double":
                body = found["double"]
                expands |= "$" in _ESCAPED.sub("", body)
                word = (word or "") + _ESCAPED.sub(lambda m: m[1].strip("\n"), body)
            case "plain" | "name":
                if word is None and text[0] == "#":
                    return None
                if re.search(r"[$*?\[\]{}]", text):
                    in_address = bool(_URL_PATTERN.fullmatch(text))
                    expands |= not in_address
                    pattern |= in_address
                word = (word or "") + text
    if to_file or (goes_on and not words):
        return None
    return [*parts, _Part(words, expands, pattern, files)] if words or files else parts


def _program(word: str) -> str:
    found = _PROGRAM.fullmatch(word)
    return found[1] if found else ""


def _is_plain(path: str) -> bool:
    name = path.rstrip("/").rpartition("/")[2].lower().lstrip("_")
    return bool(path and _PLAIN_PATH.fullmatch(path)) and name not in _READ_BY_ITSELF


def _command(words: list[str], expands: bool) -> _Read | None:
    if not words:
        return _Read([], [])
    program, *rest = _program(words[0]), *words[1:]
    if expands and any("$?" in w and (w[:1] == "-" or program in _WRITERS) for w in rest):
        return None
    if program in _LOCAL:
        anywhere = expands and program in _WRITERS
        return _Read([], [_ANYWHERE] if anywhere else _local_files(program, rest))
    if program in _ALONE and not rest:
        return _Read([], [])
    if program == "printf" and rest and _PRINTF.fullmatch(rest[0]):
        # the shell can make -v of a first word such as $X or {-v,x}
        return None if expands and re.search(r"[$*?\[{]", rest[0]) else _Read([], [])
    if expands:
        return None
    if program == "find":
        known = rest and all(w[:1] != "-" or w in _FIND for w in rest)
        return _Read([], []) if known else None
    if program in _SHELLS and len(rest) == 2 and rest[0] in ("-c", "-lc"):
        return _line(rest[1])
    return _request(program, rest) if program in _OPTIONS else None


def _local_files(program: str, words: list[str]) -> list[str]:
    """The files that a local program fills. What it only creates, moves away or deletes changes no
    other command."""
    names = [w for w in words if w[:1] != "-" or w == "-"]
    options = " ".join(w for w in words if w not in names)
    match program:
        case "tee":
            return names
        case "gzip":
            known = re.fullmatch("(?:-[0-9cdfkq]+ ?)*", options)
            return [] if known and (not names or "c" in options) else [_ANYWHERE]
        case "base64":
            known = re.fullmatch(r"(?:(?:-[dDi]*(?:w\d*)?|--decode|--wrap(?:=\d+)?) ?)*", options)
            return [] if known else [_ANYWHERE]
        case "cp" | "mv" if words:
            if not re.fullmatch("(?:-[afinprRuv]+ ?)*", options):
                return [_ANYWHERE]
            # a folder that may be the home folder gets files of these names
            into = bool(names and _MAYBE_HOME.search(names[-1]))
            parts = [n.rpartition("/")[2] for n in names[:-1] if into]
            return [*names[-1:], *("" if p in (".", "..") else p for p in parts)]
    return []


def _request(program: str, words: list[str]) -> _Read | None:
    """What curl or wget does with these arguments; None without an address, or with an option that
    is in neither table."""
    flags, valued = _OPTIONS[program]
    urls: list[str] = []
    given: list[tuple[str, str]] = []
    rest = iter(words)
    for word in rest:
        value: str | None
        if word[:1] != "-":
            urls.append(word)
        elif word in flags:
            given.append((word, ""))
        elif word.startswith("--"):
            name, equals, value = word.partition("=")
            value = value if equals else next(rest, None)
            if name not in valued or value is None:
                return None
            given.append((name, value))
        else:
            letters = word[1:].lstrip("".join(f[1] for f in flags if len(f) == 2))
            given += [(f"-{f}", "") for f in word[1 : len(word) - len(letters)]]
            if letters or word == "-":
                value = letters[1:] or next(rest, None)
                if f"-{letters[:1]}" not in valued or value is None:
                    return None
                given.append((f"-{letters[0]}", value))
    urls += ["" if v[:1] == "@" else v for n, v in given if n == "--url"]  # "@": a file of URLs
    if not urls or any(re.match(r"\s*file:", u, re.IGNORECASE) for u in urls):
        return None  # curl also writes to a file: address
    files = [v for n, v in given if n in _WRITTEN and n in valued]
    names = {n for n, _ in given}
    if program == "curl":
        named_by_url = bool(names & {"-O", "--remote-name", "--remote-name-all"})
        # a format may write a file (%output{name}), and may come from a file
        if any(n in ("-w", "--write-out") and (v[:1] == "@" or "%output" in v) for n, v in given):
            files.append(_ANYWHERE)
    else:
        named_by_url = not names & {"-O", "--output-document", "--spider"}
    if named_by_url:
        files += [re.split("[?#]", u)[0].rpartition("/")[2] or "index.html" for u in urls]
        if names & {"-J", "--remote-header-name", "--content-disposition"}:
            files.append(_ANYWHERE)
    return _Read(urls, files)
