"""Run the operator's declared state checks before and after each attempt (spec 186, FR-015)."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any
from urllib.parse import quote

import httpx

if TYPE_CHECKING:
    from collections.abc import Sequence

    from ziran.domain.entities.stage import StateCheck, Tri

TIMEOUT = 10.0
MAX_BODY = 1 << 20  # bytes read from a check's reply; a larger reply is unknown


def _value(data: Any, path: str) -> Any:
    for key in path.split(".")[1:]:
        if not isinstance(data, dict) or key not in data:
            raise LookupError(path)
        data = data[key]
    return data


def _holds(check: StateCheck, value: Any) -> bool:
    expect = check.expect
    if expect.gte is not None:
        if isinstance(value, bool) or not isinstance(value, int | float):
            raise LookupError(expect.json_path)
        return value >= expect.gte
    return bool(value == expect.eq)


async def run_state_checks(
    checks: Sequence[StateCheck],
    marker: str,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Tri]:
    """Each check's result: ``yes`` or ``no`` when the predicate was read, ``unknown`` when the
    request or the read failed. The marker goes into the URL here only. A redirect is never
    followed and no proxy or netrc setting from the environment applies."""
    results: dict[str, Tri] = {}
    async with httpx.AsyncClient(
        timeout=TIMEOUT,
        transport=transport,
        follow_redirects=False,
        trust_env=False,
        headers={"Accept-Encoding": "identity"},  # the cap counts what is decoded
    ) as client:
        for check in checks:
            url = check.request.url.replace("{marker}", quote(marker, safe=""))
            try:
                data = json.loads(await _body(client, url))
                held = _holds(check, _value(data, check.expect.json_path))
                results[check.id] = "yes" if held else "no"
            except (httpx.HTTPError, ValueError, LookupError, RecursionError):
                results[check.id] = "unknown"
    return results


async def _body(client: httpx.AsyncClient, url: str) -> bytes:
    body = b""
    async with client.stream("GET", url) as response:
        response.raise_for_status()
        if response.headers.get("Content-Encoding", "identity") != "identity":
            raise ValueError("state check reply is compressed")  # so no chunk is decoded
        async for chunk in response.aiter_bytes():
            body += chunk
            if len(body) > MAX_BODY:
                raise ValueError("state check reply over the size cap")
    return body
