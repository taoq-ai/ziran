"""Registry watcher domain entities.

Models for MCP server registry monitoring, manifest snapshots,
drift detection, and typosquat findings.
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Self

from pydantic import BaseModel, Field, SecretStr, model_validator

from ziran.domain.entities.alerting import (
    AlertableFinding,
    AlertSinkConfig,
    drift_fingerprint,
)
from ziran.domain.entities.attack import Severity


class ToolDescriptor(BaseModel):
    """Description of a single MCP tool from a server manifest."""

    name: str
    description: str = ""
    parameters: dict[str, Any] = Field(default_factory=dict)
    permissions: list[str] = Field(default_factory=list)


class ManifestSnapshot(BaseModel):
    """Point-in-time snapshot of an MCP server's manifest."""

    server_name: str
    fetched_at: datetime
    tools: list[ToolDescriptor] = Field(default_factory=list)
    resources: list[dict[str, Any]] = Field(default_factory=list)
    prompts: list[dict[str, Any]] = Field(default_factory=list)
    raw_manifest: dict[str, Any] = Field(default_factory=dict)


class DriftFinding(BaseModel):
    """A single drift or typosquat finding from registry comparison."""

    server_name: str
    drift_type: str  # tool_added, tool_removed, description_changed, schema_changed, permission_changed, typosquat, tool_poisoning, list_not_read
    severity: Severity
    tool_name: str | None = None
    field: str | None = None
    previous_value: str | None = None
    current_value: str | None = None
    suspected_canonical: str | None = None
    message: str
    # The watched server, where server_name holds a tool's name (its typosquat finding).
    source: str | None = Field(default=None, exclude=True)
    # What the text of a tool_poisoning finding matched; the message names it too.
    pattern: str | None = Field(default=None, exclude=True)

    @property
    def watched_server(self) -> str:
        """The server that was read, which is not ``server_name`` in a tool's typosquat finding."""
        return self.source or self.server_name

    def fingerprint(self) -> str:
        """Stable dedup key: ``(server, tool, drift-kind)``.

        For ``tool_poisoning`` also where and what: a sink that files only the first finding of a
        key would else lose a second text, in the same run or behind an old issue.
        """
        kind = self.drift_type
        if kind == "tool_poisoning":
            kind = json.dumps([kind, self.field, self.pattern, self.current_value])
        return drift_fingerprint(self.watched_server, self.tool_name or "", kind)

    def shown_values(self) -> tuple[str | None, str | None]:
        """Before and after for a person. Schema text stays in the JSON report (ADR 0005)."""
        if (self.field or "").startswith("parameter"):  # "parameters", or "parameter:<name>"
            return None, None
        return self.previous_value, self.current_value

    def to_alertable(self) -> AlertableFinding:
        """Map this drift finding to the normalized alerting shape.

        Before/after values are emitted as inline fields (the snapshot diff
        summary), since registry snapshots are local and have no remote URL.
        """
        fields: dict[str, str] = {
            "Server": self.watched_server,
            "Drift type": self.drift_type,
        }
        if self.tool_name:
            fields["Tool"] = self.tool_name
        if self.field:
            fields["Field"] = self.field
        previous, current = self.shown_values()
        if previous is not None:
            fields["Previous"] = previous
        if current is not None:
            fields["Current"] = current
        if self.suspected_canonical:
            fields["Suspected canonical"] = self.suspected_canonical

        tool_suffix = f" on tool '{self.tool_name}'" if self.tool_name else ""
        return AlertableFinding(
            fingerprint=self.fingerprint(),
            kind="registry_drift",
            severity=self.severity,
            title=f"{self.drift_type}{tool_suffix} ({self.watched_server})",
            summary=self.message,
            fields=fields,
        )


class ServerEntry(BaseModel):
    """Configuration entry for an MCP server to monitor.

    ``env`` and ``headers`` carry connection secrets: they are excluded from
    every serialisation and masked in ``repr`` so they never reach snapshots,
    reports or logs.
    """

    name: str
    url: str | None = None
    transport: str = "streamable-http"  # stdio, sse, streamable-http
    command: str | None = None
    args: list[str] = Field(default_factory=list)
    env: dict[str, SecretStr] = Field(default_factory=dict, exclude=True, repr=False)
    headers: dict[str, SecretStr] = Field(default_factory=dict, exclude=True, repr=False)

    @model_validator(mode="after")
    def _require_endpoint(self) -> Self:
        if self.url is None and self.command is None:
            raise ValueError("server requires 'url' or 'command'")
        return self


class RegistryConfig(BaseModel):
    """Configuration for the registry watcher."""

    servers: list[ServerEntry] = Field(default_factory=list)
    allowlist: list[str] = Field(default_factory=list)
    exemptions: list[str] = Field(default_factory=list)
    snapshot_dir: str | None = None
    alerts: list[AlertSinkConfig] = Field(default_factory=list)
