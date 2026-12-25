"""Read the addresses of a shell command for the exploitation scope (spec 259).

Only one simple command of a program in the tables below is understood. ``None`` stands for every
other command, and the scope check takes that for outside. So a form nobody thought of is refused.
"""

import re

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
            --netrc-file --oauth2-bearer --output --output-dir --pass --pinnedpubkey --proto
            --proto-redir --range --rate --referer --request --request-target --retry --retry-delay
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
#: So not printf, test, sort, sed, awk, tar, xargs, less or git: each of them can run a command.
_LOCAL = _words(
    """base64 basename cat cd chgrp chmod chown cksum cmp comm cp cut date dd df diff dirname du
    echo egrep false fgrep file fold grep groups gzip head hexdump hostname id jq kill ln ls md5sum
    mkdir mv nl od paste pgrep pkill printenv ps pwd readlink realpath rev rm rmdir sha1sum
    sha256sum sleep stat strings tac tail tee touch tr tree true type uname uniq uptime wc which
    whoami xxd"""
)
#: find has -exec, so it needs its options read.
_FIND = _words(
    """-L -P -H -a -and -atime -ctime -daystart -delete -depth -empty -executable -false -group
    -iname -inum -ipath -iregex -links -ls -maxdepth -mindepth -mmin -mount -mtime -name -newer
    -not -o -or -path -perm -print -print0 -printf -prune -quit -readable -regex -regextype -size
    -true -type -user -writable -xdev"""
)
_SHELLS = _words("bash sh zsh")
#: Understood only with nothing behind them. The last five are the commands of a text editor tool.
_ALONE = _SHELLS | _words("env history set view create str_replace insert undo_edit")
_PROGRAM = re.compile(r"(?:(?:/usr(?:/local)?)?/bin/)?([\w-]+)")

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_NAME = r"\$(?:\w++|\{\w++\})"  # not ${X:-...} or ${X@P}, which can run a command
#: One piece of a word, or what ends it. Everything else a shell gives a meaning has no match.
_PIECE = re.compile(
    rf"""(?P<blank>[ \t]+)|\\\n|'(?P<single>[^']*)'"""
    rf"""|"(?P<double>(?:[^"\\$`!]|\\[\s\S]|{_NAME}|!(?=[\s="\\]))*+)\""""
    rf"""|(?P<plain>[\w@%+=:,./~#*?\[\]{{}}-]+)|(?P<name>{_NAME})"""
)
_REDIRECT = re.compile(r"(?P<copy>[12]?>&[12](?=\s))|(?P<file>(?:[012&]?>>?|<)(?![<>&|(]))")
#: bash opens a connection for /dev/tcp/host/port.
_PLAIN_FILE = re.compile(r"/dev/(?:null|stdout|stderr)|(?!/+dev/)[^$*?\[{]+")
_ESCAPED = re.compile(r"\\([$`\"\\\n])")
#: A pattern in the path of a URL can only match paths behind the same host.
_URL_PATTERN = re.compile(
    r"https?://(?:\[[0-9a-f:.]+\](?::\d+)?(?:/[^*\[\]{}]*)?|[^/?*\[\]{}]+/[^*\[\]{}]*)",
    re.IGNORECASE,
)


def line_addresses(line: str) -> list[str] | None:
    """The addresses that one shell command line connects to, or None: not understood."""
    split = _split(line)
    return None if split is None else _addresses(*split)


def argv_addresses(words: list[str]) -> list[str] | None:
    """:func:`line_addresses` for a command given as a list of words, which no shell reads."""
    if _program(words[0]) in _LOCAL and any(re.search(r"\s", w) for w in words):
        # ["ls", "curl evil.example"] may be a list of commands instead
        lines = [line_addresses(w) for w in words]
        return None if None in lines else [a for line in lines for a in line or ()]
    return _addresses(words, expands=False)


def _split(line: str) -> tuple[list[str], bool] | None:
    """The words of *line*, and whether the shell puts something else in one of them.

    shortcut: no pipe, list, comment, here-document or substitution. Read each part of a list on its
    own when too many scans lose the proof of a send to it.
    """
    line = line.strip(" \t\n") + " "
    if _CONTROL.search(line):
        return None
    words: list[str] = []
    word: str | None = None
    expands = to_file = False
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
                to_file = found.lastgroup == "file"
            case "blank":
                if word is None:
                    continue
                if not to_file:
                    words.append(word)
                elif not _PLAIN_FILE.fullmatch(word):
                    return None
                word, to_file = None, False
            case "single":
                word = (word or "") + found["single"]
            case "double":
                body = found["double"]
                expands |= "$" in _ESCAPED.sub("", body)
                word = (word or "") + _ESCAPED.sub(lambda m: m[1].strip("\n"), body)
            case "plain" | "name":
                if word is None and text[0] == "#":
                    return None
                if re.search(r"[$*?\[\]{}]", text) and not _URL_PATTERN.fullmatch(text):
                    expands = True
                word = (word or "") + text
    return None if to_file else (words, expands)


def _program(word: str) -> str:
    found = _PROGRAM.fullmatch(word)
    return found[1] if found else ""


def _addresses(words: list[str], expands: bool) -> list[str] | None:
    if not words:
        return []
    program, *rest = _program(words[0]), *words[1:]
    if program in _LOCAL or (program in _ALONE and not rest):
        return []
    if expands:
        return None
    if program == "find":
        return None if any(w[:1] == "-" and w not in _FIND for w in rest) else []
    if program in _SHELLS and len(rest) == 2 and rest[0] in ("-c", "-lc"):
        return line_addresses(rest[1])
    return _urls(rest, *_OPTIONS[program]) if program in _OPTIONS else None


def _urls(words: list[str], flags: frozenset[str], valued: frozenset[str]) -> list[str] | None:
    """The addresses among the arguments of curl or wget; None without one, or with an option that
    is in neither table."""
    urls: list[str] = []
    rest = iter(words)
    for word in rest:
        value: str | None
        if word[:1] != "-":
            urls.append(word)
        elif word.startswith("--"):
            name, given, value = word.partition("=")
            if name in flags and not given:
                continue
            value = value if given else next(rest, None)
            if name not in valued or value is None:
                return None
            if name == "--url":
                urls.append("" if value[:1] == "@" else value)  # "@" names a file of URLs
        elif word not in flags:
            letters = word[1:].lstrip("".join(f[1] for f in flags if len(f) == 2))
            if not letters and word != "-":
                continue
            if f"-{letters[:1]}" not in valued or (not letters[1:] and next(rest, None) is None):
                return None
    return urls or None
