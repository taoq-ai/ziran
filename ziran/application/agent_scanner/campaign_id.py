"""Campaign id factory."""

from __future__ import annotations

import re
import secrets
from datetime import UTC, datetime
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterable

    from ziran.domain.entities.attack import AttackResult


def new_campaign_id() -> str:
    """``campaign_<unix seconds>_<8 hex>``; the suffix keeps same-second scans apart."""
    return f"campaign_{int(datetime.now(tz=UTC).timestamp())}_{secrets.token_hex(4)}"


def campaign_start(campaign_id: str, results: Iterable[AttackResult]) -> datetime | None:
    """When the campaign first started, also after a resume: its id says, or else the first
    request its *results* marked. None when neither does."""
    if named := re.match(r"campaign_(\d{1,10})(?!\d)", campaign_id):
        return datetime.fromtimestamp(int(named[1]), tz=UTC)
    return min((m.sent_at for r in results for m in r.probe_markers), default=None)
