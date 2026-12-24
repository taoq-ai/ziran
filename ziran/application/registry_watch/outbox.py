"""The alerts of ``watch-registry`` that a sink still has to take (spec 234).

An alert is stored before the snapshot that makes its drift old news, and removed once its sink has
taken it. What is left, because a sink failed or the run was stopped, goes out with the next run.
"""

from __future__ import annotations

import asyncio
from collections import Counter
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Protocol

from ziran.application.alerting.dispatch import dispatch
from ziran.application.registry_watch.watcher_service import MAX_SHOWN, alerts_for
from ziran.domain.entities.alerting import AlertOutcome, OwedAlert, severity_rank
from ziran.domain.text import printable
from ziran.infrastructure.logging.logger import get_logger

if TYPE_CHECKING:
    from collections.abc import Iterator

    from ziran.application.alerting.dispatch import SinkBinding
    from ziran.domain.entities.alerting import AlertableFinding, DeliveryResult
    from ziran.domain.entities.registry import DriftFinding

logger = get_logger(__name__)

# What is kept of one server for one sink: the alerts of one run.
MAX_OWED = MAX_SHOWN + 1
MAX_AGE = timedelta(days=30)
_MAX_TEXT = 4000  # characters of each text of a kept alert


class OwedAlertStore(Protocol):
    """Keeps the owed alerts of each server apart, so that no server can crowd out another's."""

    def load_owed(self, server_name: str) -> list[OwedAlert]:
        """Raise ``OSError`` or ``ValueError`` if they cannot be read."""
        raise NotImplementedError

    def save_owed(self, server_name: str, owed: list[OwedAlert]) -> None:
        """Replace the owed alerts of the server."""
        raise NotImplementedError


def _cut(owed: OwedAlert) -> OwedAlert:
    def short(text: str) -> str:
        return text if len(text) <= _MAX_TEXT else text[:_MAX_TEXT] + "..."

    alert = owed.alert
    texts = {
        "title": short(alert.title),
        "summary": short(alert.summary),
        "fields": {label: short(text) for label, text in alert.fields.items()},
    }
    return owed.model_copy(update={"alert": alert.model_copy(update=texts)})


def _key(owed: OwedAlert) -> tuple[str, str]:
    """What two alerts share if the sink needs only one. GitHub has one issue for a fingerprint."""
    if owed.sink.startswith("github_issue:"):
        return owed.sink, owed.alert.fingerprint
    return owed.sink, _cut(owed).alert.model_dump_json()


def _most_severe(owed: list[OwedAlert]) -> tuple[list[OwedAlert], list[OwedAlert]]:
    """Split into at most ``MAX_OWED`` for each sink, the older first among equals, and the rest."""
    kept: list[OwedAlert] = []
    rest: list[OwedAlert] = []
    count: Counter[str] = Counter()
    for entry in sorted(owed, key=lambda o: severity_rank(o.alert.severity), reverse=True):
        count[entry.sink] += 1
        (kept if count[entry.sink] <= MAX_OWED else rest).append(entry)
    return kept, rest


class Outbox:
    """The alerts of this run and those that earlier runs left, for the *sinks* by name.

    A dry run reads what is owed and changes nothing.
    """

    def __init__(
        self,
        servers: list[str],
        sinks: dict[str, SinkBinding],
        store: OwedAlertStore,
        *,
        dry_run: bool = False,
    ) -> None:
        self._sinks = sinks
        self._store = store
        self._dry_run = dry_run
        self._now = datetime.now(tz=UTC)
        self.kept = 0  # alerts left for the next run
        self.problems: list[str] = []  # what was lost, for the user
        self._earlier = {name: self._load(name) for name in dict.fromkeys(servers)}
        self._fresh: dict[str, list[AlertableFinding]] = {name: [] for name in self._earlier}

    @contextmanager
    def owing(self, server: str, findings: list[DriftFinding]) -> Iterator[None]:
        """Owe the alerts of *findings* while the server's snapshot is stored, and from then on.

        A run that is stopped in between finds the drift again, and the alert goes out once.
        """
        if not findings:
            yield
            return
        fresh = self._fresh[server]
        before = len(fresh)
        fresh += alerts_for(findings)
        self._save(server, self._pending(server))
        try:
            yield
        except Exception:  # no snapshot: the next run finds this drift itself
            del fresh[before:]
            self._save(server, self._pending(server))
            raise

    async def deliver(self) -> AlertOutcome:
        """Send every alert to its sink and keep what a sink did not take."""
        pending = {server: self._pending(server) for server in self._earlier}
        results = iter(await asyncio.gather(*(self._send(o) for p in pending.values() for o in p)))
        delivered: list[DeliveryResult] = []
        for server, entries in pending.items():
            left: list[OwedAlert] = []
            for entry in entries:
                result = next(results)
                if result is not None:
                    delivered.append(result)
                if result is None or result.status == "failed":
                    left.append(entry)
            if not self._dry_run:
                self._keep(server, left)
        return AlertOutcome(results=delivered)

    async def _send(self, owed: OwedAlert) -> DeliveryResult | None:
        """``None`` if the config has no sink of this kind now."""
        if owed.sink not in self._sinks:
            return None
        alert = owed.alert
        if owed.since != self._now:  # so that nobody looks for it in the report of today
            found = {"Found on": f"{owed.since:%Y-%m-%d %H:%M %Z}"}
            alert = alert.model_copy(update={"fields": alert.fields | found})
        return (await dispatch([alert], [self._sinks[owed.sink]])).results[0]

    def _pending(self, server: str) -> list[OwedAlert]:
        """What is owed, and the alerts of this run that are not among it."""
        earlier = self._earlier[server]
        known = {_key(o) for o in earlier}
        fresh = [
            OwedAlert(sink=sink, since=self._now, alert=alert)
            for alert in self._fresh[server]
            for sink in self._sinks
        ]
        return earlier + [o for o in fresh if _key(o) not in known]

    def _load(self, server: str) -> list[OwedAlert]:
        try:
            stored = self._store.load_owed(server)
        except (OSError, ValueError) as exc:
            self.problems.append(
                f"The unsent alerts of server '{printable(server)}' cannot be read "
                f"({type(exc).__name__}) and will not be sent."
            )
            return []
        owed: dict[tuple[str, str], OwedAlert] = {}
        for entry in stored:
            sinks = [entry.sink]
            if entry.sink not in self._sinks:  # a new webhook or repository takes over
                kind = entry.sink.partition(":")[0]
                sinks = [s for s in self._sinks if s.partition(":")[0] == kind] or sinks
            for sink in sinks:
                moved = entry.model_copy(update={"sink": sink})
                owed.setdefault(_key(moved), moved)
        kept, rest = _most_severe(list(owed.values()))
        self._drop(server, rest, f"more than {MAX_OWED} for one sink")
        return kept

    def _keep(self, server: str, left: list[OwedAlert]) -> None:
        old = [o for o in left if self._now - o.since > MAX_AGE]
        kept, rest = _most_severe([o for o in left if self._now - o.since <= MAX_AGE])
        self._drop(server, old, f"older than {MAX_AGE.days} days")
        self._drop(server, rest, f"more than {MAX_OWED} for one sink")
        self.kept += len(kept)
        if not self._save(server, kept):
            self.problems.append(
                f"The file of unsent alerts of server '{printable(server)}' cannot be written: "
                "the next run can miss an alert or send one again."
            )

    def _drop(self, server: str, dropped: list[OwedAlert], reason: str) -> None:
        if dropped:
            titles = [printable(o.alert.title[:100]) for o in dropped[:3]]
            more = ["..."] if len(dropped) > len(titles) else []
            self.problems.append(
                f"Dropped {len(dropped)} unsent alert(s) of server '{printable(server)}' "
                f"({reason}): {', '.join(titles + more)}"
            )

    def _save(self, server: str, owed: list[OwedAlert]) -> bool:
        if self._dry_run:
            return True
        try:
            self._store.save_owed(server, [_cut(o) for o in _most_severe(owed)[0]])
        except (OSError, ValueError) as exc:
            logger.warning("owed_alerts_not_stored", server=server, error=type(exc).__name__)
            return False
        return True
