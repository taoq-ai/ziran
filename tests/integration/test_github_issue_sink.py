"""Integration test: GitHub issue sink create + marker-search dedup (respx)."""

from __future__ import annotations

from typing import Any

import httpx
import pytest
import respx

from tests.fixtures.alerting import file_issue, make_finding, wire_github
from ziran.infrastructure.alert_sinks.github_issue_sink import GitHubIssueSink, marker

pytestmark = pytest.mark.integration

REPO = "myorg/ai-agent-infra"
SEARCH = "https://api.github.com/search/issues"
CREATE = f"https://api.github.com/repos/{REPO}/issues"


@respx.mock
async def test_create_then_dedup_on_rerun() -> None:
    created: list[dict[str, Any]] = []
    wire_github(created)
    sink = GitHubIssueSink(repo=REPO, token="tok", labels=["mcp-drift"])
    finding = make_finding()

    first = await sink.emit(finding)
    assert first.status == "sent"
    assert first.detail and first.detail.endswith("/issues/1")
    assert len(created) == 1

    # Re-run on the same finding: search finds the marker → no new POST.
    second = await sink.emit(finding)
    assert second.status == "deduped"
    assert second.detail == first.detail
    assert len(created) == 1  # zero duplicate issues


@respx.mock
async def test_missing_token_fails_cleanly() -> None:
    sink = GitHubIssueSink(repo=REPO, token=None)
    result = await sink.emit(make_finding())
    assert result.status == "failed"
    assert "token" in (result.detail or "").lower()


@respx.mock
async def test_create_sends_labels_and_marker() -> None:
    created: list[dict[str, Any]] = []
    wire_github(created)
    route = respx.post(CREATE)
    sink = GitHubIssueSink(repo=REPO, token="tok", labels=["mcp-drift", "security"])

    await sink.emit(make_finding(fingerprint="0123456789abcdef"))

    body = route.calls.last.request.read().decode()
    assert "ziran-fingerprint: 0123456789abcdef" in body
    assert "mcp-drift" in body


@pytest.mark.parametrize(
    ("status_code", "label"),
    [
        (403, "rate limited"),
        (422, "malformed query"),
        (500, "server error"),
        (503, "search outage"),
    ],
)
@respx.mock
async def test_dedup_lookup_failure_does_not_create_issue(status_code: int, label: str) -> None:
    """A failed search must not be read as proof that no issue exists.

    Without this, a transient 403/5xx during a re-run files a duplicate issue
    for a fingerprint that was already reported.
    """
    respx.get(SEARCH).mock(return_value=httpx.Response(status_code, json={"message": label}))
    create_route = respx.post(CREATE).mock(
        return_value=httpx.Response(201, json={"html_url": "should-never-happen"})
    )
    sink = GitHubIssueSink(repo=REPO, token="tok")

    result = await sink.emit(make_finding())

    assert result.status == "failed", f"{label} must not be reported as a successful delivery"
    assert not create_route.called, f"{label} must not fall through to issue creation"
    assert "dedup" in (result.detail or "").lower()


@respx.mock
async def test_dedup_lookup_non_json_does_not_create_issue() -> None:
    """A 200 carrying a non-JSON body is also an unproven absence."""
    respx.get(SEARCH).mock(return_value=httpx.Response(200, text="<html>gateway</html>"))
    create_route = respx.post(CREATE)
    sink = GitHubIssueSink(repo=REPO, token="tok")

    result = await sink.emit(make_finding())

    assert result.status == "failed"
    assert not create_route.called


@pytest.mark.parametrize("answer", [{"items": {"unexpected": True}}, {}])
@respx.mock
async def test_dedup_lookup_unexpected_items_type_does_not_create_issue(
    answer: dict[str, Any],
) -> None:
    """A 200 whose 'items' is not a list must not be treated as empty."""
    respx.get(SEARCH).mock(return_value=httpx.Response(200, json=answer))
    create_route = respx.post(CREATE)
    sink = GitHubIssueSink(repo=REPO, token="tok")

    result = await sink.emit(make_finding())

    assert result.status == "failed"
    assert not create_route.called


@respx.mock
async def test_recovered_search_still_dedups_after_a_failure() -> None:
    """Once search recovers, the prior issue is found — no duplicate is filed."""
    created: list[dict[str, Any]] = []
    wire_github(created)
    sink = GitHubIssueSink(repo=REPO, token="tok")
    finding = make_finding()

    assert (await sink.emit(finding)).status == "sent"
    assert len(created) == 1

    # Search degrades: the finding is held back rather than duplicated.
    respx.get(SEARCH).mock(return_value=httpx.Response(403, json={"message": "rate limited"}))
    assert (await sink.emit(finding)).status == "failed"
    assert len(created) == 1

    # Search recovers: the original issue is found again.
    wire_github(created)
    recovered = await sink.emit(finding)
    assert recovered.status == "deduped"
    assert len(created) == 1


STRANGER = {"user": {"login": "zoe", "type": "User"}, "author_association": "NONE"}
MINE = f"Text\n\n{marker('abcdef0123456789')}"


async def _emit(issues: list[dict[str, Any]], account: httpx.Response | None = None) -> str:
    """Send the finding of :data:`MINE`, with *account* as the answer to "who am I"."""
    wire_github(issues)
    respx.get("https://api.github.com/user").mock(return_value=account or httpx.Response(403))
    return (await GitHubIssueSink(repo=REPO, token="tok").emit(make_finding())).status


@pytest.mark.parametrize("role", ["OWNER", "MEMBER", "COLLABORATOR"])
@pytest.mark.parametrize("body", [MINE, MINE.replace("\n", "\r\n") + "\r\n", f"{MINE}\n\n{MINE}"])
@respx.mock
async def test_an_issue_of_an_insider_counts(role: str, body: str) -> None:
    issues: list[dict[str, Any]] = []
    file_issue(issues, body, user={"login": "ann", "type": "User"}, author_association=role)
    assert await _emit(issues) == "deduped"


@pytest.mark.parametrize("login", ["", "ann"])
@pytest.mark.parametrize(
    "role", ["NONE", "CONTRIBUTOR", "FIRST_TIMER", "FIRST_TIME_CONTRIBUTOR", "MANNEQUIN"]
)
@respx.mock
async def test_a_stranger_cannot_file_the_marker(role: str, login: str) -> None:
    """*login*: the account of ziran's token, if it has one."""
    issues: list[dict[str, Any]] = []
    file_issue(issues, MINE, user=STRANGER["user"], author_association=role)
    account = httpx.Response(200, json={"login": login}) if login else None
    assert await _emit(issues, account) == "sent"
    assert await _emit(issues, account) == "deduped"


@respx.mock
async def test_the_tokens_own_account_needs_no_role() -> None:
    issues: list[dict[str, Any]] = []
    file_issue(issues, MINE, **STRANGER)
    assert await _emit(issues, httpx.Response(200, json={"login": "zoe"})) == "deduped"


@pytest.mark.parametrize(
    "answer",
    [
        httpx.Response(502),
        httpx.Response(403, headers={"retry-after": "60"}),
        httpx.Response(403, headers={"x-ratelimit-remaining": "0"}),
        httpx.Response(403, json={"message": "You have exceeded a secondary rate limit."}),
        httpx.Response(200, text="<html>gateway</html>"),
        httpx.Response(200, json={}),
        httpx.Response(200, json=[]),
    ],
)
@respx.mock
async def test_an_unknown_account_does_not_create_issue(answer: httpx.Response) -> None:
    issues: list[dict[str, Any]] = []
    file_issue(issues, MINE, **STRANGER)
    assert await _emit(issues, answer) == "failed"
    assert len(issues) == 1


@pytest.mark.parametrize("missing", ["user", "body", "author_association", "html_url", ""])
@respx.mock
async def test_a_malformed_hit_is_a_failed_alert(missing: str) -> None:
    issues: list[dict[str, Any]] = []
    wire_github(issues)
    hit: Any = file_issue(
        [], MINE, user={"login": "ann", "type": "User"}, author_association="OWNER"
    )
    hit = {k: v for k, v in hit.items() if k != missing} if missing else "text"
    respx.get(SEARCH).mock(return_value=httpx.Response(200, json={"items": [hit]}))
    result = await GitHubIssueSink(repo=REPO, token="tok").emit(make_finding())
    assert (result.status, issues) == ("failed", [])


@respx.mock
async def test_a_created_issue_counts_as_sent_whatever_the_answer_says() -> None:
    wire_github([])
    respx.post(CREATE).mock(return_value=httpx.Response(201, text="<html>gateway</html>"))
    result = await GitHubIssueSink(repo=REPO, token="tok").emit(make_finding())
    assert (result.status, result.detail) == ("sent", None)


@pytest.mark.parametrize(
    "body", [f"{MINE}\n\nwritten below", f"> {marker('abcdef0123456789')}", MINE.lower() + "x"]
)
@respx.mock
async def test_a_marker_elsewhere_does_not_count(body: str) -> None:
    issues: list[dict[str, Any]] = []
    file_issue(issues, body)
    file_issue(issues, MINE, user=None)
    assert await _emit(issues) == "sent"
    assert await _emit(issues) == "deduped"


@pytest.mark.parametrize(("newer", "first"), [(99, "deduped"), (100, "sent")])
@respx.mock
async def test_the_issue_is_found_among_other_hits(newer: int, first: str) -> None:
    issues: list[dict[str, Any]] = []
    for _ in range(150):
        file_issue(issues, MINE + " copied")
    file_issue(issues, MINE)
    for _ in range(newer):
        file_issue(issues, MINE + " copied")
    assert [await _emit(issues), await _emit(issues)] == [first, "deduped"]


@pytest.mark.parametrize(("body", "status"), [(None, "failed"), (MINE, "deduped")])
@respx.mock
async def test_an_incomplete_search_proves_no_absence(body: str | None, status: str) -> None:
    issues: list[dict[str, Any]] = []
    hit = file_issue([], body)
    wire_github(issues)
    answer = {"incomplete_results": True, "items": [hit]}
    respx.get(SEARCH).mock(return_value=httpx.Response(200, json=answer))
    result = await GitHubIssueSink(repo=REPO, token="tok").emit(make_finding())
    assert (result.status, issues) == (status, [])
