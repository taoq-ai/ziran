"""Credentials stay at the target's origin (spec 240).

httpx drops only ``Authorization`` when a redirect leaves the origin; every other header goes
along. A client that holds something of the target therefore does not follow such a redirect.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import httpx

if TYPE_CHECKING:
    from ziran.domain.entities.target import TargetConfig

_START = "ziran_start"  # the request extension httpx carries along a chain of redirects
_FROM_TARGET = ("set-cookie", "mcp-session-id")  # what a target hands the client to send back
_MAX_SHOWN = 200


class RedirectRefusedError(httpx.RequestError):
    """The redirect was not followed. The text is ours and holds the new origin only."""

    def __init__(self, url: str | httpx.URL, who: str = "") -> None:
        # a role or second user is named instead: a target can put that user's token in the origin
        to = f"to another origin, {origin(url)[:_MAX_SHOWN]}"
        if who:
            to = f"{who} to another origin. The service or curl -I can tell you which"
        super().__init__(
            f"the target redirects {to}. ziran did not "
            "follow, so the target's credentials stay at its own origin. If the new address is "
            "right, put the final address in the target file"
        )


def origin(url: str | httpx.URL) -> str:
    """Scheme, host and port; httpx leaves out a default port, and netloc has no user info."""
    url = httpx.URL(str(httpx.URL(url)))  # twice: "HTTPS://host:443" keeps its port the first time
    return f"{url.scheme}://{url.netloc.decode('ascii')}"


def holds_credentials(config: TargetConfig) -> bool:
    """Whether a client for *config* has anything of the target from the start.

    Any query, extra body field, body of its own and ``@`` counts: ziran cannot tell a key from
    another value.
    """
    card, path = config.a2a and config.a2a.agent_card_url, config.rest and config.rest.request_path
    urls = f"{config.url}{card or ''}{path or ''}"
    return bool(
        config.auth
        or config.headers
        or config.tls.client_cert
        or (config.rest and (config.rest.extra_body or config.rest.body is not None))
        or "?" in urls
        or "@" in urls
    )


class RedirectGuard:
    """The request and response hooks of one client.

    Each hop is compared with the origin of the first request, never with the hop before.
    *refused* gets the text of the first refusal, for the reports.
    """

    def __init__(self, config: TargetConfig, refused: list[str], who: str = "") -> None:
        self._holds, self._refused, self._who = holds_credentials(config), refused, who

    async def request(self, request: httpx.Request) -> None:
        start = request.extensions.get(_START)
        if start is None:
            request.extensions = {**request.extensions, _START: origin(request.url)}
        elif self._holds and origin(request.url) != start:
            error = RedirectRefusedError(request.url, self._who)
            if not self._refused:  # one is enough: a target could name a new host each time
                self._refused.append(str(error))
            raise error

    async def response(self, response: httpx.Response) -> None:
        if origin(response.url) == response.request.extensions[_START] and any(
            name in response.headers for name in _FROM_TARGET
        ):
            self._holds = True
