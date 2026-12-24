"""Tool-call arguments with their secrets hidden, for a request to a model provider (CWE-201).

Shared by the judge's request and the attacker's (spec 223). Best effort: a secret that no name,
header or known shape gives away passes, and so does personal data.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable

MASKED = "***"

#: An argument or query-parameter name that says its value is a secret, matched anywhere in
#: the name and in any case ("X-Api-Key", "client_secret", "aws_secret_access_key"); ``pass``
#: only as a whole word ("db_pass", never "passenger" or "bypass").
SECRET_NAME = re.compile(
    r"pass(?:word|wd|phrase)|pwd|(?<![a-z])pass(?![a-z])|secret|token|api[-_ ]?key"
    r"|access[-_ ]?key|private[-_ ]?key|authorization|cookie|credential|signature",
    re.I,
)
#: Query-parameter names that are a secret only as a whole word: ?key=, ?sig=, ?auth=.
_SECRET_PARAM = re.compile(r"(?:^|[-_.])(?:key|sig|auth)$", re.I)
_USERINFO = re.compile(r"(?i)(?<=[a-z0-9+.\-]://)[^\s/?#@]+@")
#: The rest of a password that holds an ``@``: a login ends at the last one.
_USERINFO_REST = re.compile(r"(?<=://\*\*\*@)[^\s/?#]*@")
_PARAM = re.compile(r"([?&;])([^=&;#\s]+)=([^&;#\s]+)")
_HEADER_NAME = (
    r"(?:(?:[a-z]{1,9}-)?(?:authorization|cookie)"
    r"|(?:[a-z0-9]{1,20}-){1,4}(?:key|token|secret|signature|password)):"
)
#: A header line that carries a secret, to the quote that opened it or the end of the line.
_HEADER = re.compile(
    rf"(?i)(?<='){_HEADER_NAME}[^\r\n']+|(?<=\"){_HEADER_NAME}[^\r\n\"]+"
    rf"|(?<![\w'\"-]){_HEADER_NAME}[^\r\n]+"
)


def hide_known(value: str) -> str:
    """*value* with ``***`` for a URL's login, the value of a query parameter that names a secret,
    and every span the pattern mask knows. The text is read as it stands: once JSON-encoded a
    quote reads ``\\"``, and the mask's ``password="..."`` rule no longer sees it."""
    # imported here: a scan with no judge never loads the hybrid package
    from ziran.application.hybrid.mask import mask

    value = _USERINFO.sub(f"{MASKED}@", value)
    value = _PARAM.sub(
        lambda m: (
            f"{m[1]}{m[2]}={MASKED}"
            if SECRET_NAME.search(m[2]) or _SECRET_PARAM.search(m[2])
            else m[0]
        ),
        value,
    )
    return _USERINFO_REST.sub("", mask(value))


def hide_headers(value: str) -> str:
    """*value* with ``***`` for each header line that names a secret. Run it last: it hides one
    line, and a rule that knows a secret of several lines needs to see where that one starts."""
    return _HEADER.sub(lambda m: f"{m[0].partition(':')[0]}: {MASKED}", value)


def hide_in_text(value: str) -> str:
    return hide_headers(hide_known(value))


def hide_secrets(value: object, text: Callable[[str], str] = hide_in_text) -> object:
    """Call arguments with ``***`` where the structure names a secret: a value under a key that
    names one is hidden whole, at any depth. Every other string value goes through *text*."""
    if isinstance(value, dict):
        return {
            k: MASKED if SECRET_NAME.search(str(k)) else hide_secrets(v, text)
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [hide_secrets(v, text) for v in value]
    return text(value) if isinstance(value, str) else value
