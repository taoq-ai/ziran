"""The hostile MCP proxy's upstream URL without its credentials (spec 192, FR-009).

The proxy connects with the URL as written. The report and the console show ``shown_url``, and
from ``hide_in_logs`` on every log record of the process that holds the URL shows it too.
"""

from __future__ import annotations

import logging
import re
import traceback
from typing import Any

import httpx

_PARTS = re.compile(r"([^?#]*)(\?[^#]*)?(#.*)?", re.S)
#: User info, a host with an optional port, and a path. The user info ends at the last "@"
#: before the path, as httpx reads it.
_ADDRESS = re.compile(r"([^/]*@)?((?:\[[^\]@/]*\]|[^:%\[\]@/]*)(?::[0-9]*)?)(/.*)?", re.S)
#: An "@" in a path that may end a password. Before a version ("/pkg@1.0") it does not: no host
#: is spelled like that.
_STRAY_AT = re.compile(r"@(?![0-9]+(?:\.[0-9]+){1,2}(?:/|\Z))")
_URL = re.compile(r"https?://\S+", re.I)


def shown_url(url: str) -> str:
    """*url* with its user info, query and fragment as ``***``.

    ``user:12/rest@host`` reads as host ``user``, port 12. Where an ``@`` past the host leaves
    two readings, only what is no secret in either is shown.
    """
    scheme, _, rest = url.partition("://")
    address, query, fragment = _PARTS.fullmatch(rest).groups("")  # type: ignore[union-attr]
    parts = _ADDRESS.fullmatch(address)
    if parts is None or "@" in query + fragment:
        return f"{scheme}://***"
    userinfo, host, path = parts.groups("")
    if _STRAY_AT.search(path):
        userinfo, host, path = "@", path.rpartition("@")[2], ""
    return (
        f"{scheme}://{'***@' if userinfo else ''}{host}{path}"
        f"{'?***' if query else ''}{'#***' if fragment else ''}"
    )


#: What the logs hide, from every upstream started with something to hide: the URL as written and
#: as httpx spells it, its query alone (a Location header holds it with no host) and its host and
#: port. None is dropped: a task's error can be logged after the proxy stopped.
_SHOWN: dict[str, str] = {}
_QUERIES: dict[str, str] = {}
_ADDRESSES: set[str] = set()


def _replace(text: str, shown: dict[str, str]) -> str:
    # longest first: one may start another and would leave its tail
    for written in sorted(shown, key=len, reverse=True):
        text = text.replace(written, shown[written])
    return text


def _hide(text: str) -> str:
    def other_spelling(match: re.Match[str]) -> str:  # such as a redirect's
        url = match[0]
        return shown_url(url) if any(a in url.lower() for a in tuple(_ADDRESSES)) else url

    # The queries last: one hidden first could take the "@" that tells shown_url to hide more.
    return _replace(_URL.sub(other_spelling, _replace(text, _SHOWN)), _QUERIES)


def _hide_in_record(record: logging.LogRecord) -> None:
    if isinstance(record.msg, dict):  # a structlog event
        record.msg = {k: _hide(v) if isinstance(v, str) else v for k, v in record.msg.items()}
        return
    try:
        text = record.getMessage()
    except Exception:  # wrong arguments: logging would print them raw
        try:
            text = f"{record.msg} {record.args}"
        except Exception:  # logging's own error output would print what it can of them
            record.msg, record.args, record.exc_info = "unprintable log record", (), None
            return
    if record.exc_info:
        text += "\n" + "".join(traceback.format_exception(*record.exc_info))
    hidden = _hide(text)
    if hidden != text:
        record.msg, record.args, record.exc_info = hidden, (), None


def hide_in_logs(url: str) -> str:
    """Hide *url*'s credentials in every log record from now on; return the URL to show.

    A record factory sees the records of every library and thread. Filters would need the name
    of each logger, and httpx, httpcore, mcp, sse_starlette and the root logger all quote URLs.

    Raises:
        ValueError: httpx cannot read *url*, so the proxy could never connect.
    """
    try:
        spelled = httpx.URL(url)
    except (httpx.InvalidURL, ValueError):  # their messages quote the password
        raise ValueError(
            "hostile_mcp.upstream is not a usable URL. Percent-encode the user name and "
            "password: / is %2F, # is %23, ? is %3F, [ is %5B"
        ) from None
    shown = shown_url(url)
    if shown != url:
        raw_query = url.partition("#")[0].partition("?")[2]
        _QUERIES.update({f"?{q}": "?***" for q in (raw_query, spelled.query.decode()) if q})
        _ADDRESSES.add(spelled.netloc.decode())
        _SHOWN.update({url: shown, str(spelled): shown, repr(spelled): f"URL({shown!r})"})
        _install()
    return shown


def _install() -> None:
    make = logging.getLogRecordFactory()
    if getattr(make, "hides_upstreams", False):
        return

    def factory(*args: Any, **kwargs: Any) -> logging.LogRecord:
        record = make(*args, **kwargs)
        if _SHOWN:
            _hide_in_record(record)
        return record

    factory.hides_upstreams = True  # type: ignore[attr-defined]
    logging.setLogRecordFactory(factory)
