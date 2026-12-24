"""Each alert sink shows hostile text as text, within the limits of its service (spec 225)."""

from __future__ import annotations

import html
import re
from typing import Any

import pytest
from markdown_it import MarkdownIt

from tests.fixtures.alerting import make_finding
from ziran.domain.entities.alerting import AlertLink
from ziran.domain.text import fitted, printable, printable_lines
from ziran.infrastructure.alert_sinks.github_issue_sink import GitHubIssueSink, _inert, marker
from ziran.infrastructure.alert_sinks.slack_sink import SlackWebhookSink

pytestmark = pytest.mark.unit

HOSTILE = [
    "@octocat and @octo-org/team",
    "#1 GH-1 octo-org/repo#1 a5c3785ed8d6a35868bc169f07e40e889087fd2e",
    "https://evil.example www.evil.example a@evil.example",
    "[x](https://evil.example) ![x](https://evil.example/x.png) [x][y]",
    "<img src=x> <details> &lt; <!-- open",
    "`` ` ``` x ``",
    "`",
    "`" * 80 + "@octocat" + "`" * 300,
    " @octocat ",
    "",
    "# heading",
    "| a | b |\n|---|---|\n| @octocat | b |",
    "a\n```\n@octocat\n~~~\n\n- item\n\n# heading\n\n[y]: https://evil.example",
    "`" * 300 + "\n@octocat\n" + "~" * 300,
    "\u202egnp.exe\u200b\u2066x\ufeff\x1b[2J\r\x85\u2028\x00\x7f",
    "<!channel> <!here> <@U123> <#C123> <https://evil.example|bank> @here",
    "*b* _i_ ~s~ > quote &amp; &",
    marker("0123456789abcdef"),
    f"a\n\n{marker('0123456789abcdef')}\n",
]


def _finding(text: str) -> Any:
    finding = make_finding(remediation=text)
    finding.title = finding.summary = text
    finding.fields = dict.fromkeys(["A", "B", "C", "D", "E", "F", "G"], text)
    finding.links = [AlertLink(label=text, url=text)]
    return finding


def _title(text: str) -> str:
    return GitHubIssueSink("o/r", "t")._title(_finding(text))


def _units(text: str) -> int:
    return len(text.encode("utf-16-le")) // 2


@pytest.mark.parametrize("text", HOSTILE)
def test_github_text_is_all_code(text: str) -> None:
    tokens = MarkdownIt("commonmark").parse(f"- **Tool:** {_inert(text)}\n- **Next:** x")
    parts = [p for t in tokens for p in (t.children or [t])]
    code = [p.content for p in parts if p.type in ("code_inline", "fence")]
    other = [p.content for p in parts if p.type not in ("code_inline", "fence") and p.content]
    assert " ".join(other).split() == ["Tool:", "Next:", "x"]
    shown = printable_lines(re.sub("`{80,}", "`" * 79 + "...", text))
    assert "".join(code).strip() == shown.strip()


@pytest.mark.parametrize("text", HOSTILE)
def test_only_the_last_line_of_an_issue_is_a_marker(text: str) -> None:
    lines = GitHubIssueSink("o/r", "t")._body(_finding(text)).splitlines()
    assert lines[-1] == marker("abcdef0123456789")
    assert [line for line in lines[:-1] if line.startswith("<!--")] == []


@pytest.mark.parametrize("text", HOSTILE)
def test_slack_text_is_plain(text: str) -> None:
    payload = SlackWebhookSink("https://hooks.slack.test")._build_payload(_finding(text))
    header, section, context = payload["blocks"]
    objects = [header["text"], *section["fields"], *context["elements"]]
    assert {o["type"] for o in objects} == {"plain_text"}
    assert header["text"]["text"].startswith(f":red_circle: {printable(text)[:20]}")
    assert section["fields"][0]["text"] == "A:\n" + re.sub(
        "\n(?!- )", "\n> ", printable_lines(text)
    )
    assert not re.search(r"[<>]|&(?!amp;|lt;|gt;)", payload["text"])
    assert html.unescape(payload["text"]) == f":red_circle: [registry_drift] {printable(text)}"


@pytest.mark.parametrize("text", [*HOSTILE, "&", "\n", "\\", "\U0001f600", "\u202e", "a`"])
@pytest.mark.parametrize("times", [1000, 100_000])
def test_limits_hold_after_escaping(text: str, times: int) -> None:
    finding = _finding(text * times)
    github = GitHubIssueSink("o/r", "t")
    assert _units(github._body(finding)) <= 65_536
    assert github._body(finding).endswith(f"\n{marker('abcdef0123456789')}")
    payload = SlackWebhookSink("https://hooks.slack.test")._build_payload(finding)
    header, section, context = payload["blocks"]
    assert _units(header["text"]["text"]) <= 150
    assert max(_units(o["text"]) for o in section["fields"] + context["elements"]) <= 2000
    assert _units(payload["text"]) <= 3000
    assert not re.search(r"&(?!amp;|lt;|gt;)", payload["text"])


def test_fitted_uses_the_room_and_cuts_no_escape() -> None:
    assert fitted("ab", 2, printable) == "ab"
    assert fitted("abcdefg", 6, printable) == "abc..."
    assert fitted("\x00" * 9, 14, printable) == "\\x00\\x00..."
    assert fitted("\U0001f600" * 9, 9, printable) == "\U0001f600" * 3 + "..."
    assert fitted("a\r\n\tb\rc", 99, printable_lines) == "a\n    b\\rc"


def test_a_long_text_gets_the_room_the_others_leave() -> None:
    github = GitHubIssueSink("o/r", "t")

    def body(length: int, other: str = "short") -> str:
        finding = _finding("short")
        finding.fields |= {"B": "x" * length, "C": other}
        return github._body(finding)

    most = 65_536 - len(body(0)) + 1  # an empty code span holds a space
    assert len(body(most)) == 65_536
    assert "x" * most in body(most)
    assert len(body(most + 1)) == 65_536 and "xxx...`" in body(most + 1)
    both = body(99_999, "y" * 99_999)
    assert 65_500 < len(both) <= 65_536
    assert abs(both.count("x") - both.count("y")) < 5


def test_a_title_of_backticks_is_code() -> None:
    (_, inline, _) = MarkdownIt("commonmark").parse(_title("`" * 90 + "@octocat"))
    assert [t.type for t in inline.children or []] == ["text", "code_inline"]
