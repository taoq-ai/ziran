"""Shared builders for alerting tests, and a GitHub whose search behaves like the real one."""

from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING, Any

import httpx
import respx

from ziran.domain.entities.alerting import AlertableFinding, AlertLink

if TYPE_CHECKING:
    from ziran.domain.entities.attack import Severity

APP = {"user": {"login": "github-actions[bot]", "type": "Bot"}, "author_association": "NONE"}


def make_finding(
    *,
    fingerprint: str = "abcdef0123456789",
    severity: Severity = "high",
    kind: str = "registry_drift",
    remediation: str | None = None,
) -> AlertableFinding:
    """Build a representative finding for sink/dispatch tests."""
    return AlertableFinding(
        fingerprint=fingerprint,
        kind=kind,  # type: ignore[arg-type]
        severity=severity,
        title="Permission escalation on tool write_file (prod-mcp-server)",
        summary="Tool 'write_file' permissions changed on server 'prod-mcp-server'",
        fields={"Server": "prod-mcp-server", "Tool": "write_file", "Drift": "permission_changed"},
        links=[AlertLink(label="Snapshot diff", url="https://ci.example.com/snap/123")],
        remediation=remediation,
    )


def search_issues(issues: list[dict[str, Any]], params: Any) -> dict[str, Any]:
    """The answer of GitHub's issue search over *issues*, which are oldest first.

    A hit has the words of the quoted phrase in a row anywhere in its body. Case and
    punctuation do not count.
    """

    def words(text: str) -> str:
        return f" {' '.join(re.findall(r'[a-z0-9_]+', text.lower()))} "

    phrase = words(re.findall(r'"(.*?)"', params["q"])[0])
    hits = [i for i in issues if phrase in words(i["body"] or "")]
    if params.get("sort") == "created":
        hits.reverse()
    page = hits[: int(params.get("per_page", 30))]
    return {"total_count": len(hits), "incomplete_results": False, "items": page}


def file_issue(
    issues: list[dict[str, Any]], body: str | None, title: str = "t", **author: Any
) -> dict[str, Any]:
    """Add an issue to *issues*, from a GitHub App unless *author* says otherwise."""
    number = len(issues) + 1
    url = f"https://github.com/myorg/ai-agent-infra/issues/{number}"
    issue = {"number": number, "html_url": url, "title": title, "body": body, **APP, **author}
    issues.append(issue)
    return issue


def wire_github(issues: list[dict[str, Any]]) -> None:
    """Route GitHub's search and issue creation to *issues* with respx."""

    def create(request: httpx.Request) -> httpx.Response:
        sent = json.loads(request.read())
        return httpx.Response(201, json=file_issue(issues, sent["body"], sent["title"]))

    respx.get("https://api.github.com/search/issues").mock(
        side_effect=lambda r: httpx.Response(200, json=search_issues(issues, r.url.params))
    )
    respx.post("https://api.github.com/repos/myorg/ai-agent-infra/issues").mock(side_effect=create)
