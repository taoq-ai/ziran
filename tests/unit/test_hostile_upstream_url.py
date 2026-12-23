"""The upstream URL of the hostile MCP proxy, as it is shown and logged (spec 192, FR-009)."""

from __future__ import annotations

import io
import json
import logging
import os
import random
from typing import TYPE_CHECKING, Any

import httpx
import pytest
import structlog

from ziran.domain.entities.target import TargetConfigError, load_target_config
from ziran.infrastructure.mcp_hostile import upstream_url
from ziran.infrastructure.mcp_hostile.upstream_url import (
    hide_in_logs,
    keep_logs_to_one_line,
    shown_url,
)

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


def _forget() -> None:
    for known in (upstream_url._SHOWN, upstream_url._QUERIES, upstream_url._ADDRESSES):
        known.clear()
    upstream_url._LIBRARIES.clear()


@pytest.fixture(autouse=True)
def _forget_upstreams() -> Iterator[None]:
    _forget()  # a CLI scan in the same process leaves its upstream
    yield
    _forget()


@pytest.mark.parametrize(
    ("url", "shown"),
    [
        # nothing to hide: shown as written
        ("http://127.0.0.1:9000/mcp", "http://127.0.0.1:9000/mcp"),
        ("http://mcp:9000/pkg@1.0", "http://mcp:9000/pkg@1.0"),
        ("http://mcp:9000/pkg@1.0.3/mcp", "http://mcp:9000/pkg@1.0.3/mcp"),
        ("HTTPS://[::1]:9000/mcp", "HTTPS://[::1]:9000/mcp"),
        ("http://[fe80::1%25eth0]/mcp", "http://[fe80::1%25eth0]/mcp"),
        ("http://host:/a:b%40c", "http://host:/a:b%40c"),
        # user info
        ("http://alice:pwAA&key=BB@host/mcp", "http://***@host/mcp"),
        ("http://alice@host/mcp", "http://***@host/mcp"),
        ("http://alice:p%40w%2F@[::1]:9000/mcp", "http://***@[::1]:9000/mcp"),
        ("http://alice:p@w@host:9/pkg@1.0", "http://***@host:9/pkg@1.0"),
        ("http://alice:p w@host", "http://***@host"),
        # query and fragment, names included
        ("http://host/mcp?token=x", "http://host/mcp?***"),
        ("http://host?a=1&token=x&token=y&%74oken=z;w", "http://host?***"),
        ("http://alice:pw@host/mcp?token=x#frag", "http://***@host/mcp?***#***"),
        ("http://host/mcp#token=x", "http://host/mcp#***"),
        # an "@" past the host may end a password: hidden up to the last one
        ("http://alice:9071/pw@host:9/mcp?key=x", "http://***@host:9/mcp?***"),
        ("http://alice/pw@host/mcp", "http://***@host/mcp"),
        ("http://alice:12/@host/mcp", "http://***@host/mcp"),
        ("http://alice:12/pw@1.2.3.4/mcp", "http://***@1.2.3.4/mcp"),
        ("http://alice:12/pw@1.0:9/mcp", "http://***@1.0:9/mcp"),
        ("http://alice:12/p@w@host/pkg@1.0", "http://***@1.0"),
        ("http://alice:p@ss.example/TAIL@host/mcp", "http://***@host/mcp"),
        # ... and one past a "?" or "#" may end a query value too, so nothing is certain
        ("http://alice:12?pw@host/mcp", "http://***"),
        ("http://alice:12#pw@host/mcp", "http://***"),
        ("http://host/mcp?token=pa@TAIL", "http://***"),
        # a port or host that cannot be read
        ("http://alice:pw/mcp", "http://***"),
        ("http://alice%3Apw%40host/mcp", "http://***"),
        ("http://alice:pw@host:x/mcp", "http://***"),
        ("http://alice:[pw/mcp", "http://***"),
    ],
)
def test_shown_url(url: str, shown: str) -> None:
    assert shown_url(url) == shown
    assert shown_url(shown) == shown  # a log line may pass through twice


def _logged(name: str, *args: Any, **kwargs: Any) -> str:
    """What a handler prints for one record of logger *name*, which no root handler sees."""
    out, logger = io.StringIO(), logging.getLogger(name)
    handler = logging.StreamHandler(out)
    logger.addHandler(handler)
    try:
        logger.error(*args, **kwargs)
    finally:
        logger.removeHandler(handler)
    return out.getvalue()


_USERS = ["alice", "al.ice", "al%40ice", ""]
_PIECES = ["pwAA", "BB", "12", "&key=", "&token=", ";", "%2F", "%40", "@", "/", "?", "#", ":", " "]
_PIECES += ["=", "[", "]", "\\", "'", '"', "../", "@1.0/", "é", "\u00a0", "127.0.0.1", "%"]
_HOSTS = ["mcp", "mcp.example", "127.0.0.1", "[::1]", "localhost"]
_PATHS = ["", "/", "/mcp", "/pkg@1.0", "/@scope/pkg", "/a/../mcp", "/a:b"]
_SECRETS = ("alice", "al.ice", "al%40ice", "pwAA", "BB", "qsA", "qsB")


def test_random_urls_show_no_part_of_a_secret() -> None:
    rng = random.Random(192)
    connectable = 0
    for _ in range(2500):
        password = "pwAA" + "".join(rng.choices(_PIECES, k=rng.randint(0, 5)))
        port = rng.choice(["", ":", ":9000", ":80"])
        url = f"http://{rng.choice(_USERS)}:{password}@{rng.choice(_HOSTS)}{port}"
        url += rng.choice(_PATHS)
        if rng.random() < 0.6:
            value = "qsA" + "".join(rng.choices(_PIECES, k=rng.randint(0, 3))) + "qsB"
            url += f"?{rng.choice(['token', 't%6Fken', 'a=1&token', 'x'])}={value}"
        texts = [shown_url(url)]
        try:
            spelled = httpx.URL(url)
            hide_in_logs(url)
        except httpx.InvalidURL:
            with pytest.raises(ValueError, match="not a usable URL") as refused:
                hide_in_logs(url)
            texts.append(str(refused.value))
        except ValueError as exc:
            pytest.fail(f"refused a URL httpx takes: {url!r}: {exc}")
        else:
            connectable += 1
            request = httpx.Request("POST", spelled)
            error = httpx.HTTPStatusError(
                f"Client error for url '{spelled}'", request=request, response=httpx.Response(401)
            )
            texts += [
                _logged("t.mcp", f"Connecting to StreamableHTTP endpoint: {url}"),
                _logged("t.httpx", 'HTTP Request: %s %s "%s"', "POST", spelled, "HTTP/1.1 200 OK"),
                _logged("t.repr", "%r", spelled),
                _logged("t.crash", "Session crashed", exc_info=error),
            ]
            assert "Session crashed" in texts[-1]
        _forget()
        for text in texts:
            for secret in _SECRETS:
                assert secret not in text, (url, text)
    assert connectable > 500


_URL = "http://alice:pwAA@mcp.example:9000/mcp?token=qsA"
_SHOWN = "http://***@mcp.example:9000/mcp?***"


@pytest.mark.parametrize(
    ("args", "logged"),
    [
        (("to %s", _URL), f"to {_SHOWN}"),
        # spellings the scan was never given: a redirect, another case, a reordered query
        (("to %s", _URL.replace("/mcp?", "/mcp/?")), "to http://***@mcp.example:9000/mcp/?***"),
        (("to HTTP://MCP.example:9000/?a=1&token=qsA",), "to HTTP://MCP.example:9000/?***"),
        (("Location: /mcp/?token=qsA",), "Location: /mcp/?***"),
        (("100%% of %s", _URL), f"100% of {_SHOWN}"),
        # wrong arguments: the record is kept, and logging has nothing left to complain about
        (("%d", _URL), f"%d ('{_SHOWN}"),
        # other servers' URLs stay as they are
        (("to http://other.example/x?a=1",), "to http://other.example/x?a=1"),
    ],
)
def test_a_log_line_shows_the_masked_url(args: tuple[Any, ...], logged: str) -> None:
    hide_in_logs(_URL)
    assert _logged("t.line", *args).startswith(logged)


@pytest.mark.parametrize(
    ("url", "logged", "shown"),
    [
        # httpx drops the "/../" and with it the "@" that says "alice:12" may be a login
        ("http://alice:12/pwAA@BB/../mcp", "http://alice:12/mcp", "http://***@BB/../mcp"),
        # the whole URL is read before its query is hidden, "@" included
        ("http://alice:12/pwAA?BB@host/mcp", "http://alice:12/pwAA/?BB@host/mcp", "http://***"),
    ],
)
def test_a_doubtful_url_stays_hidden_in_another_spelling(url: str, logged: str, shown: str) -> None:
    hide_in_logs(url)
    assert _logged("t.line", "to %s", logged) == f"to {shown}\n"


def test_an_upstream_that_starts_another_leaves_no_tail() -> None:
    for url in (_URL, f"{_URL} b;TAIL"):
        hide_in_logs(url)
    assert _logged("t.line", f"to {_URL} b;TAIL at ?token=qsA b;TAIL") == (f"to {_SHOWN} at ?***\n")


def _library_record(*args: Any, logger: str = "any.new.logger", folder: str = "mcp") -> str:
    """The text of a record made in a module of the installed *folder*, by any logger."""
    site = os.path.dirname(pytest.importorskip("mcp").__path__[0])
    path = os.path.join(site, folder, "some", "module.py")
    exc_info = args[2] if len(args) > 2 else None
    record = logging.getLogger(logger).makeRecord(logger, 40, path, 1, *args[:2], exc_info)
    return logging.Formatter().format(record)


@pytest.mark.parametrize("masking_first", [True, False])
def test_the_url_is_masked_before_a_log_line_is_cut(masking_first: bool) -> None:
    pytest.importorskip("mcp")
    install = [lambda: hide_in_logs(_URL), keep_logs_to_one_line]
    make = logging.getLogRecordFactory()
    logging.setLogRecordFactory(logging.LogRecord)
    try:
        for step in install if masking_first else reversed(install):
            step()
        text = _library_record("x" * 985 + _URL + "\n" + "y" * 5000, ())  # cut in the password
    finally:
        logging.setLogRecordFactory(make)
    assert "\n" not in text
    assert " characters cut] y" in text
    for secret in _SECRETS:
        assert secret not in text


@pytest.mark.parametrize("logger", ["any.new.logger", "root", "client"])
@pytest.mark.parametrize("folder", ["mcp", "sse_starlette"])
def test_a_library_record_is_one_line_whatever_its_logger(logger: str, folder: str) -> None:
    pytest.importorskip("mcp")
    keep_logs_to_one_line()
    error = (ValueError, ValueError("b\nc"), None)
    text = _library_record("failed %s", ("a\x1b",), error, logger=logger, folder=folder)
    assert text == r"failed a\x1b\nValueError: b\nc\n"
    assert _library_record("%d", ("a\x1b",)) == "unprintable log record"


def test_the_application_s_own_records_stay_whole() -> None:
    pytest.importorskip("mcp")
    keep_logs_to_one_line()
    text = "two\nlines" + "x" * 5000
    assert _logged("client", "%s", text) == _logged("", "%s", text) == text + "\n"
    assert _library_record("%s", (text,), folder="mcp_app") == text
    out = io.StringIO()
    handler = logging.StreamHandler(out)
    handler.setFormatter(
        structlog.stdlib.ProcessorFormatter(processor=structlog.processors.JSONRenderer())
    )
    root = logging.getLogger()
    root.addHandler(handler)
    try:
        structlog.wrap_logger(
            root,
            processors=[structlog.stdlib.ProcessorFormatter.wrap_for_formatter],
            wrapper_class=structlog.stdlib.BoundLogger,
        ).error("failed", value=text)
    finally:
        root.removeHandler(handler)
    assert json.loads(out.getvalue()) == {"value": text, "event": "failed"}


def test_a_log_record_that_cannot_be_printed_shows_nothing(
    capsys: pytest.CaptureFixture[str],
) -> None:
    class Unprintable:
        def __str__(self) -> str:
            raise RuntimeError(_URL)

        def __repr__(self) -> str:  # logging prints this on stderr when str() fails
            return _URL

    hide_in_logs(_URL)
    assert _logged("t.line", Unprintable()) == "unprintable log record\n"
    assert capsys.readouterr().err == ""


def test_the_traceback_of_an_unrelated_error_is_left_to_the_handler() -> None:
    hide_in_logs(_URL)
    record = logging.getLogger("t").makeRecord(
        "t", 40, "f", 1, "failed %s", ("x",), (ValueError, ValueError("no"), None)
    )
    assert (record.msg, record.args) == ("failed %s", ("x",))
    assert record.exc_info is not None


def test_a_structlog_event_keeps_its_fields() -> None:
    hide_in_logs(_URL)
    out = io.StringIO()
    handler = logging.StreamHandler(out)
    handler.setFormatter(
        structlog.stdlib.ProcessorFormatter(processor=structlog.processors.JSONRenderer())
    )
    logging.getLogger("t.event").addHandler(handler)
    structlog.wrap_logger(
        logging.getLogger("t.event"),
        processors=[structlog.stdlib.ProcessorFormatter.wrap_for_formatter],
        wrapper_class=structlog.stdlib.BoundLogger,
    ).error("failed", error=f"at {_URL}", attempt=1)
    logging.getLogger("t.event").removeHandler(handler)
    assert out.getvalue() == f'{{"error": "at {_SHOWN}", "attempt": 1, "event": "failed"}}\n'


def test_an_upstream_with_nothing_to_hide_leaves_logging_alone() -> None:
    assert hide_in_logs("http://mcp.example/mcp") == "http://mcp.example/mcp"
    assert not upstream_url._SHOWN


@pytest.mark.parametrize(
    "block",
    [
        "{upstream: 'ftp://alice:pwAA@host/mcp'}",
        "{upstrem: 'http://alice:pwAA@host/mcp'}",
        "{upstream: http://alice:pwAA: BB@host/mcp",
    ],
)
def test_a_target_file_error_does_not_quote_the_url(tmp_path: Path, block: str) -> None:
    path = tmp_path / "target.yaml"
    path.write_text(f"url: http://agent\nhostile_mcp: {block}\n")
    with pytest.raises(TargetConfigError) as error:
        load_target_config(path)
    assert "upstream" in str(error.value) or "line 2" in str(error.value)
    for secret in ("alice", "pwAA", "BB"):
        assert secret not in str(error.value)
