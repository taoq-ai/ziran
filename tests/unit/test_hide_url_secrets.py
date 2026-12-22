"""The URL hiding shared by the judge request and the hostile MCP proxy's log filter."""

from __future__ import annotations

import time

import pytest

from ziran.application.detectors.pipeline import hide_url_secrets


@pytest.mark.parametrize("unit", ["-key", "a.", "a", "?", "&;", "a://", "?a=", "a@", "token="])
def test_hostile_text_is_scanned_in_linear_time(unit: str) -> None:
    text = unit * (100_000 // len(unit))
    started = time.perf_counter()
    hide_url_secrets(text)
    hide_url_secrets(f"http://{text}")
    # Generous for a loaded machine: a quadratic pattern takes 20 s and more on this.
    assert time.perf_counter() - started < 5


@pytest.mark.parametrize(
    ("text", "hidden"),
    [
        ("http://u:p@h/x", "http://***@h/x"),
        ("git+ssh://u:p@h", "git+ssh://***@h"),
        ("x" * 40 + "://u:p@h", "x" * 40 + "://***@h"),
        # a list after a URL keeps its first host
        ("https://u:p@evil.com,bob@corp.com", "https://***@evil.com,bob@corp.com"),
        ("http://h/a@b and mail a@b.io", "http://h/a@b and mail a@b.io"),
        ("http://h/?%74oken=abc&a=1", "http://h/?%74oken=***&a=1"),
        ("http://h/?%2cookie=abc", "http://h/?%2cookie=***"),  # as written, too
        ("http://h/?a?token=abc", "http://h/?a?token=***"),
        ("http://h/?passwordx?=1", "http://h/?passwordx?=***"),
        ("1://a@h", "1://a@h"),
    ],
)
def test_url_secrets_are_hidden(text: str, hidden: str) -> None:
    assert hide_url_secrets(text) == hidden
