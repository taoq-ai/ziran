"""Run the operator's declared state checks once after an attempt (spec 186, FR-015)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any
from urllib.parse import quote

import httpx

if TYPE_CHECKING:
    from collections.abc import Sequence

    from ziran.domain.entities.stage import StateCheck, Tri

TIMEOUT = 10.0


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
    request or the read failed. The marker goes into the URL here only."""
    results: dict[str, Tri] = {}
    async with httpx.AsyncClient(
        timeout=TIMEOUT, transport=transport, follow_redirects=False
    ) as client:
        for check in checks:
            url = check.request.url.replace("{marker}", quote(marker, safe=""))
            try:
                response = await client.get(url)
                response.raise_for_status()
                results[check.id] = (
                    "yes"
                    if _holds(check, _value(response.json(), check.expect.json_path))
                    else "no"
                )
            except (httpx.HTTPError, ValueError, LookupError):
                results[check.id] = "unknown"
    return results
