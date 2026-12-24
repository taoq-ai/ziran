"""JSON file-based snapshot store.

Persists ``ManifestSnapshot`` objects as JSON files in a local
directory (default: ``.ziran/snapshots/``).  Writes are atomic
(temp file + rename) so a crash mid-write never corrupts the
stored snapshot.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from ziran.domain.entities.alerting import OwedAlert
from ziran.domain.entities.registry import ManifestSnapshot
from ziran.domain.ports.snapshot_store import SnapshotStore
from ziran.infrastructure.logging.logger import get_logger

logger = get_logger(__name__)

_INDENT_LIMIT = 1024 * 1024
_OWED_LIMIT = 64 * 1024 * 1024  # no larger file is written or read
_OWED_LINE_LIMIT = 1024 * 1024  # what one line, however bad, can cost to check
_MAX_BAD_LINES = 100


class JsonFileStore(SnapshotStore):
    """Store snapshots as JSON files on the local filesystem."""

    def __init__(self, base_dir: Path | str) -> None:
        self._base_dir = Path(base_dir)
        self._base_dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def filename(server_name: str) -> str:
        """Return the registry snapshot filename for a server."""
        safe_name = server_name.replace("%", "%25").replace("/", "%2F").replace("\\", "%5C")
        return f"{safe_name}.json"

    @classmethod
    def read_path(cls, directory: Path, server_name: str) -> Path:
        """Prefer the escaped filename and fall back to the legacy spelling."""
        path = directory / cls.filename(server_name)
        if path.is_file():
            return path
        legacy = server_name.replace("/", "_").replace("\\", "_")
        return directory / f"{legacy}.json"

    def load(self, server_name: str) -> ManifestSnapshot | None:
        """Load a snapshot from disk, or return ``None`` if absent."""
        path = self.read_path(self._base_dir, server_name)
        if not path.exists():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            snapshot = ManifestSnapshot.model_validate(data)
            return snapshot if snapshot.server_name == server_name else None
        except (json.JSONDecodeError, ValueError):
            logger.warning("corrupt_snapshot_treated_as_missing", path=str(path))
            return None

    def save(self, server_name: str, snapshot: ManifestSnapshot) -> None:
        """Atomically write a snapshot to disk."""
        path = self._base_dir / self.filename(server_name)
        content = snapshot.model_dump_json()
        # On a deeply nested schema the indentation takes hundreds of times the room of the text.
        if len(content) <= _INDENT_LIMIT:
            indented = snapshot.model_dump_json(indent=2)
            if len(indented) <= 8 * len(content):
                content = indented

        self._write(path, content)

    def _owed_path(self, server_name: str) -> Path:
        # Every snapshot ends in .json, so no server's snapshot can have this name.
        return self._base_dir / f"{self.filename(server_name).removesuffix('.json')}.owed"

    def load_owed(self, server_name: str) -> tuple[list[OwedAlert], int]:
        """Load the alerts of a server that a sink still has to take, one from each line.

        Returns:
            The alerts, and the number of lines that hold none.

        Raises:
            OSError, ValueError: the file cannot be read, or :meth:`save_owed` did not write it.
        """
        path = self._owed_path(server_name)
        if not path.exists():
            return [], 0
        if not 0 < path.stat().st_size <= _OWED_LIMIT:  # a pipe or a device has size 0
            raise ValueError("not a file of owed alerts")
        owed: list[OwedAlert] = []
        bad = 0
        with path.open("rb") as f:
            while line := f.readline(_OWED_LINE_LIMIT):
                try:
                    owed.append(OwedAlert.model_validate_json(line))
                except ValueError:
                    bad += 1
                    if bad > _MAX_BAD_LINES:
                        raise
        return owed, bad

    def save_owed(self, server_name: str, owed: list[OwedAlert]) -> None:
        """Atomically replace the owed alerts of a server; without any there is no file.

        Raises:
            OSError: the file cannot be written.
            ValueError: it would be too large for :meth:`load_owed`.
        """
        path = self._owed_path(server_name)
        if not owed:
            path.unlink(missing_ok=True)
            return
        content = "".join(o.model_dump_json() + "\n" for o in owed)
        if len(content.encode()) > _OWED_LIMIT:
            raise ValueError("too many owed alerts")
        self._write(path, content)

    def _write(self, path: Path, content: str) -> None:
        # Write to temp file in the same directory, then rename for atomicity
        fd, tmp_path = tempfile.mkstemp(dir=self._base_dir, suffix=".tmp", prefix=".snapshot-")
        try:
            with open(fd, "w", encoding="utf-8") as f:
                f.write(content)
            Path(tmp_path).replace(path)
        except BaseException:
            # Clean up temp file on failure
            Path(tmp_path).unlink(missing_ok=True)
            raise
