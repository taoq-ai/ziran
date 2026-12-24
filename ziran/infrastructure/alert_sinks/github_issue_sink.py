"""GitHub issue alert sink with stateless, marker-based deduplication."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

import httpx

from ziran.domain.entities.alerting import DeliveryResult
from ziran.domain.ports.alert_sink import AlertSink
from ziran.domain.text import fitted, md_block, md_code, printable, utf16_units

if TYPE_CHECKING:
    from ziran.domain.entities.alerting import AlertableFinding

_API_ROOT = "https://api.github.com"
_MARKER_PREFIX = "ziran-fingerprint:"
_MAX_TITLE = 256
_MAX_BODY = 65_536
# Authors that a stranger on a public repository cannot be.
_TRUSTED = {"OWNER", "MEMBER", "COLLABORATOR"}
# What reading an answer raises that lacks a documented field or is no JSON.
_MALFORMED = (AttributeError, KeyError, TypeError, ValueError)


class _DedupUnavailableError(Exception):
    """The dedup lookup could not be completed, so prior state is unknown.

    Distinct from "searched successfully and found nothing": a rate limit,
    outage or malformed response means we cannot prove the issue is absent,
    and creating one anyway would file a duplicate.
    """


def marker(fingerprint: str) -> str:
    """Hidden HTML-comment marker, the last line of an issue body, for dedup."""
    return f"<!-- {_MARKER_PREFIX} {fingerprint} -->"


def _inert(text: str) -> str:
    """Untrusted *text* as code. GitHub links ``#1``, a SHA or an address in any other text, even
    where the Markdown is escaped."""
    text = re.sub("(`{79})`+", r"\1...", text)  # md_code cannot fence a longer run
    if "\n" not in text:
        return md_code(text)
    return f"\n\n{md_block(text)}\n".replace("\n", "\n  ")  # indented: it can be in a list


class GitHubIssueSink(AlertSink):
    """Opens a GitHub issue per finding, deduping via an embedded fingerprint marker.

    Dedup is stateless: before creating, the sink searches open *and* closed
    issues for the marker via the Search API. A hit whose last line is the marker and whose
    author is trusted short-circuits to ``deduped``.
    """

    name = "github_issue"

    def __init__(
        self,
        repo: str,
        token: str | None,
        labels: list[str] | None = None,
        assignees: list[str] | None = None,
        timeout: float = 30.0,
    ) -> None:
        self._repo = repo
        self._token = token
        self._labels = labels or []
        self._assignees = assignees or []
        self._timeout = timeout

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

    def _body(self, finding: AlertableFinding) -> str:
        parts = [("", finding.summary)]
        parts += [(f"\n- **{key}:** ", value) for key, value in finding.fields.items()]
        parts += [("\n- ", f"{link.label}: {link.url}") for link in finding.links]
        if finding.remediation:
            parts.append(("\n\n## Suggested remediation\n\n", finding.remediation))
        end = f"\n\n{marker(finding.fingerprint)}"

        # The shortest text first: what it leaves of its share goes to the longer ones.
        room = _MAX_BODY - len(end) - sum(len(label) for label, _ in parts)
        shown = [""] * len(parts)
        order = sorted(range(len(parts)), key=lambda i: len(parts[i][1]))
        for left, i in zip(range(len(parts), 0, -1), order, strict=True):
            shown[i] = fitted(parts[i][1], room // left, _inert)
            room -= utf16_units(shown[i])
        return "".join(part[0] + text for part, text in zip(parts, shown, strict=True)) + end

    def _title(self, finding: AlertableFinding) -> str:
        prefix = f"{finding.kind}: "
        room = _MAX_TITLE - len(prefix)
        return prefix + fitted(finding.title, room, lambda t: _inert(printable(t)))

    async def emit(self, finding: AlertableFinding) -> DeliveryResult:
        if not self._token:
            return DeliveryResult(
                sink_name=self.name,
                fingerprint=finding.fingerprint,
                status="failed",
                detail="no GitHub token configured (set token or GITHUB_TOKEN)",
            )
        try:
            async with httpx.AsyncClient(timeout=self._timeout, headers=self._headers()) as client:
                existing = await self._find_existing(client, finding.fingerprint)
                if existing is not None:
                    return DeliveryResult(
                        sink_name=self.name,
                        fingerprint=finding.fingerprint,
                        status="deduped",
                        detail=existing,
                    )
                return await self._create(client, finding)
        except _DedupUnavailableError as exc:
            # Do NOT fall through to _create: dedup is the only thing standing
            # between a transient search failure and a duplicate issue.
            return DeliveryResult(
                sink_name=self.name,
                fingerprint=finding.fingerprint,
                status="failed",
                detail=f"dedup lookup failed, not creating issue: {exc}",
            )
        except httpx.HTTPError as exc:
            return DeliveryResult(
                sink_name=self.name,
                fingerprint=finding.fingerprint,
                status="failed",
                detail=f"github request error: {exc}",
            )

    async def _find_existing(self, client: httpx.AsyncClient, fingerprint: str) -> str | None:
        """Return the URL of the issue that ZIRAN filed, or None if the search proved absence.

        The search finds words anywhere in a body, whoever wrote them, so each hit is checked. It
        takes the 100 newest: where others hide the issue it is filed again, and is then the newest.

        Raises:
            _DedupUnavailableError: the search did not complete, so absence is
                unproven. Callers must not treat this as "no issue exists".
        """
        query = f'repo:{self._repo} in:body "{_MARKER_PREFIX} {fingerprint}" is:issue'
        params = {"q": query, "sort": "created", "per_page": "100"}
        resp = await client.get(f"{_API_ROOT}/search/issues", params=params)
        if resp.status_code != httpx.codes.OK:
            raise _DedupUnavailableError(f"search responded {resp.status_code}: {resp.text[:200]}")
        try:
            payload = resp.json()
        except ValueError as exc:
            raise _DedupUnavailableError(f"search returned non-JSON body: {exc}") from exc
        if not isinstance(payload, dict):
            raise _DedupUnavailableError(
                f"search returned unexpected payload type: {type(payload).__name__}"
            )
        items = payload.get("items")
        if not isinstance(items, list):
            raise _DedupUnavailableError(
                f"search 'items' was {type(items).__name__}, expected list"
            )
        try:
            existing = await self._filed_by_us(client, items, fingerprint)
        except _MALFORMED as exc:
            raise _DedupUnavailableError(f"malformed answer: {exc!r}") from exc
        if existing is None and payload.get("incomplete_results"):
            raise _DedupUnavailableError("search was incomplete")
        return existing

    async def _filed_by_us(
        self, client: httpx.AsyncClient, items: list[Any], fingerprint: str
    ) -> str | None:
        """The URL of the first of *items* that ends in the marker and has a trusted author."""
        own_line = f"\n{marker(fingerprint)}"
        marked = [i for i in items if i["user"] and (i["body"] or "").rstrip().endswith(own_line)]
        ours = [
            i for i in marked if i["user"]["type"] == "Bot" or i["author_association"] in _TRUSTED
        ]
        if marked and not ours:  # by strangers, or by our own token without a role there
            login = await self._login(client)
            ours = [i for i in marked if i["user"]["login"] == login]
        return str(ours[0]["html_url"]) if ours else None

    async def _login(self, client: httpx.AsyncClient) -> str | None:
        """The account of the token, or None for an App's token, which has none."""
        resp = await client.get(f"{_API_ROOT}/user")
        rate_limited = (
            "retry-after" in resp.headers
            or resp.headers.get("x-ratelimit-remaining") == "0"
            or "rate limit" in resp.text.lower()
        )
        if resp.status_code == httpx.codes.FORBIDDEN and not rate_limited:
            return None
        if resp.status_code != httpx.codes.OK:
            raise _DedupUnavailableError(f"user lookup responded {resp.status_code}")
        login: str = resp.json()["login"]
        return login

    async def _create(self, client: httpx.AsyncClient, finding: AlertableFinding) -> DeliveryResult:
        payload: dict[str, Any] = {
            "title": self._title(finding),
            "body": self._body(finding),
        }
        if self._labels:
            payload["labels"] = self._labels
        if self._assignees:
            payload["assignees"] = self._assignees
        resp = await client.post(f"{_API_ROOT}/repos/{self._repo}/issues", json=payload)
        if resp.status_code == httpx.codes.CREATED:
            try:
                url = resp.json()["html_url"]
            except _MALFORMED:  # the issue exists all the same
                url = None
            return DeliveryResult(
                sink_name=self.name, fingerprint=finding.fingerprint, status="sent", detail=url
            )
        return DeliveryResult(
            sink_name=self.name,
            fingerprint=finding.fingerprint,
            status="failed",
            detail=f"github responded {resp.status_code}: {resp.text[:200]}",
        )
