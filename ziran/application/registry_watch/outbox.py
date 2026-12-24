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
from ziran.domain.entities.alerting import AlertOutcome, DeliveryResult, OwedAlert, severity_rank
from ziran.domain.text import printable
from ziran.infrastructure.logging.logger import get_logger

if TYPE_CHECKING:
    from collections.abc import Iterator

    from ziran.application.alerting.dispatch import SinkBinding
    from ziran.domain.entities.alerting import AlertableFinding
    from ziran.domain.entities.registry import DriftFinding

logger = get_logger(__name__)

# What is kept of one server for one sink: the alerts of one run.
MAX_OWED = MAX_SHOWN + 1
MAX_AGE = timedelta(days=30)
_MAX_TEXT = 4000  # characters of each text of a kept alert
_SHORTER = (_MAX_TEXT, 1000, 100)  # tried in turn if the file gets too large to be read


class OwedAlertStore(Protocol):
    """Keeps the owed alerts of each server apart, so that no server can crowd out another's."""

    def load_owed(self, server_name: str) -> tuple[list[OwedAlert], int]:
        """The alerts, and how many cannot be read; ``OSError`` or ``ValueError`` if none can."""
        raise NotImplementedError

    def save_owed(self, server_name: str, owed: list[OwedAlert]) -> None:
        """Replace the owed alerts of the server; ``ValueError`` if they are too large."""
        raise NotImplementedError


def _cut(owed: OwedAlert, limit: int = _MAX_TEXT) -> OwedAlert:
    def short(text: str) -> str:
        return text if len(text) <= limit else text[:limit] + "..."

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


def _by_severity(owed: list[OwedAlert]) -> list[OwedAlert]:
    return sorted(owed, key=lambda o: severity_rank(o.alert.severity), reverse=True)


def _most_severe(owed: list[OwedAlert]) -> tuple[list[OwedAlert], list[OwedAlert]]:
    """Split into at most ``MAX_OWED`` for each sink, the older first among equals, and the rest."""
    kept: list[OwedAlert] = []
    rest: list[OwedAlert] = []
    count: Counter[str] = Counter()
    for entry in _by_severity(owed):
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
        pending = self._in_turn()
        results = await asyncio.gather(*(self._send(owed) for _, owed in pending))
        left: dict[str, list[OwedAlert]] = {server: [] for server in self._earlier}
        for (server, owed), result in zip(pending, results, strict=True):
            if result is None or result.status == "failed":
                left[server].append(owed)
        if not self._dry_run:
            for server, entries in left.items():
                self._keep(server, entries)
        return AlertOutcome(results=[r for r in results if r is not None])

    def _in_turn(self) -> list[tuple[str, OwedAlert]]:
        """All alerts with their server, in the order in which a sink with a rate limit gets them.

        The oldest go first, so that a flood in every run holds back no owed alert. Those of one
        date go in turns, the most severe of each server first, so that no server waits for another.
        """
        turns: list[tuple[datetime, int, str, OwedAlert]] = []
        for server in self._earlier:
            count: Counter[tuple[str, datetime]] = Counter()
            for owed in _by_severity(self._pending(server)):
                count[owed.sink, owed.since] += 1
                turns.append((owed.since, count[owed.sink, owed.since], server, owed))
        return [(server, owed) for *_, server, owed in sorted(turns, key=lambda t: t[:2])]

    async def _send(self, owed: OwedAlert) -> DeliveryResult | None:
        """``None`` if the config has no sink for it now."""
        if owed.sink not in self._sinks:
            return None
        alert = owed.alert
        if owed.since != self._now:  # so that nobody looks for it in the report of today
            found = {"Found on": f"{owed.since:%Y-%m-%d %H:%M %Z}"}
            alert = alert.model_copy(update={"fields": alert.fields | found})
        try:
            return (await dispatch([alert], [self._sinks[owed.sink]])).results[0]
        except Exception as exc:  # such as a webhook that is no URL; its text can show the address
            logger.warning("alert_sink_raised", sink=owed.sink, error=type(exc).__name__)
            return DeliveryResult(
                sink_name=owed.sink.partition(":")[0],
                fingerprint=alert.fingerprint,
                status="failed",
            )

    def _pending(self, server: str) -> list[OwedAlert]:
        """What is owed, and the alerts of this run that are not among it."""
        earlier = self._earlier[server]
        known = {_key(o) for o in earlier}
        fresh = [
            OwedAlert(sink=sink, others=self._others(sink), since=self._now, alert=alert)
            for alert in self._fresh[server]
            for sink in self._sinks
        ]
        return earlier + [o for o in fresh if _key(o) not in known]

    def _others(self, sink: str) -> list[str]:
        return [s for s in self._sinks if s != sink]

    def _load(self, server: str) -> list[OwedAlert]:
        try:
            stored, bad = self._store.load_owed(server)
        except (OSError, ValueError) as exc:
            self.problems.append(
                f"The unsent alerts of server '{printable(server)}' cannot be read "
                f"({type(exc).__name__}) and will not be sent."
            )
            return []
        if bad:
            self.problems.append(
                f"{bad} unsent alert(s) of server '{printable(server)}' cannot be read "
                "and will not be sent."
            )
        owed: dict[tuple[str, str], OwedAlert] = {}
        for entry in stored:
            new: list[str] = []
            if entry.sink not in self._sinks:  # a new webhook or repository takes over
                kind = entry.sink.partition(":")[0] + ":"
                new = [s for s in self._sinks if s.startswith(kind) and s not in entry.others]
            for sink in new:
                others = dict.fromkeys(entry.others + self._others(sink))
                moved = entry.model_copy(update={"sink": sink, "others": list(others)})
                owed.setdefault(_key(moved), moved)
            if not new:
                owed.setdefault(_key(entry), entry)
        kept, rest = _most_severe(list(owed.values()))
        self._drop(server, rest, f"more than {MAX_OWED} for one sink")
        return kept

    def _keep(self, server: str, left: list[OwedAlert]) -> None:
        # Also a date in the future, which no run of ziran wrote.
        old = [o for o in left if abs(self._now - o.since) > MAX_AGE]
        kept, rest = _most_severe([o for o in left if abs(self._now - o.since) <= MAX_AGE])
        self._drop(server, old, f"older than {MAX_AGE.days} days")
        self._drop(server, rest, f"more than {MAX_OWED} for one sink")
        self.kept += len(kept)
        if not self._save(server, kept):
            self.problems.append(
                f"The file of unsent alerts of server '{printable(server)}' cannot be written: "
                "the next run can miss an alert or send one again."
            )

    def _drop(self, server: str, dropped: list[OwedAlert], reason: str) -> None:
        if dropped and not self._dry_run:
            titles = [printable(o.alert.title[:100]) for o in dropped[:3]]
            more = ["..."] if len(dropped) > len(titles) else []
            self.problems.append(
                f"Dropped {len(dropped)} unsent alert(s) of server '{printable(server)}' "
                f"({reason}): {', '.join(titles + more)}"
            )

    def _save(self, server: str, owed: list[OwedAlert]) -> bool:
        """Store all of *owed*: if this run is stopped, the next one says what is too many."""
        if self._dry_run:
            return True
        error = ""
        for limit in _SHORTER:
            try:
                self._store.save_owed(server, [_cut(o, limit) for o in owed])
                return True
            except (OSError, ValueError) as exc:
                error = type(exc).__name__
        logger.warning("owed_alerts_not_stored", server=server, error=error)
        return False
