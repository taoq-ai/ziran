"""Slack webhook alert sink (Block Kit + text fallback)."""

from __future__ import annotations

import html
import re
from typing import TYPE_CHECKING, Any

import httpx

from ziran.domain.entities.alerting import DeliveryResult
from ziran.domain.ports.alert_sink import AlertSink
from ziran.domain.text import fitted, printable, printable_lines

if TYPE_CHECKING:
    from collections.abc import Callable

    from ziran.domain.entities.alerting import AlertableFinding

_SEVERITY_EMOJI = {
    "critical": ":rotating_light:",
    "high": ":red_circle:",
    "medium": ":large_orange_diamond:",
    "low": ":white_circle:",
}
# What Slack takes; it advises at most 4,000 characters for the notification text.
_MAX_HEADER = 150
_MAX_FIELD = 2000
_MAX_TEXT = 3000


def _lines(text: str) -> str:
    """*text* with its lines kept, each later one marked: a value must not look like a field. A
    list item cannot, and a digest is a list."""
    return re.sub("\n(?!- )", "\n> ", printable_lines(text))


def _plain(
    text: str, limit: int, label: str = "", escape: Callable[[str], str] = printable
) -> dict[str, str]:
    """ZIRAN's *label* and the untrusted *text* as an object that Slack shows as written."""
    return {"type": "plain_text", "text": label + fitted(text, limit - len(label), escape)}


class SlackWebhookSink(AlertSink):
    """Posts a Block Kit message per finding to a Slack incoming webhook.

    A finding holds untrusted text, so it goes into ``plain_text`` objects.
    """

    name = "slack"

    def __init__(self, webhook_url: str, timeout: float = 15.0) -> None:
        self._webhook_url = webhook_url
        self._timeout = timeout

    def _build_payload(self, finding: AlertableFinding) -> dict[str, Any]:
        emoji = _SEVERITY_EMOJI.get(finding.severity, "")
        blocks: list[dict[str, Any]] = [
            {
                "type": "header",
                "text": _plain(finding.title, _MAX_HEADER, f"{emoji} "),
            }
        ]
        if finding.fields:
            blocks.append(
                {
                    "type": "section",
                    "fields": [
                        _plain(v, _MAX_FIELD, f"{k}:\n", _lines) for k, v in finding.fields.items()
                    ][:10],
                }
            )
        if finding.links:
            blocks.append(
                {
                    "type": "context",
                    "elements": [
                        _plain(f"{link.label}: {link.url}", _MAX_FIELD) for link in finding.links
                    ],
                }
            )
        text = f"{emoji} [{finding.kind}] {finding.summary}"
        return {
            "text": fitted(text, _MAX_TEXT, lambda t: html.escape(printable(t), quote=False)),
            "blocks": blocks,
            "mrkdwn": False,
            "parse": "none",
            "unfurl_links": False,
            "unfurl_media": False,
        }

    async def emit(self, finding: AlertableFinding) -> DeliveryResult:
        try:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                resp = await client.post(self._webhook_url, json=self._build_payload(finding))
            if resp.status_code == httpx.codes.OK:
                return DeliveryResult(
                    sink_name=self.name, fingerprint=finding.fingerprint, status="sent"
                )
            return DeliveryResult(
                sink_name=self.name,
                fingerprint=finding.fingerprint,
                status="failed",
                detail=f"slack responded {resp.status_code}: {resp.text[:200]}",
            )
        except httpx.HTTPError as exc:
            return DeliveryResult(
                sink_name=self.name,
                fingerprint=finding.fingerprint,
                status="failed",
                detail=f"slack request error: {exc}",
            )
