"""Registry watcher application service.

Fetches MCP server manifests, diffs against stored snapshots,
and runs typosquat detection.  The ``ManifestFetcher`` protocol
allows dependency injection for testing.
"""

from __future__ import annotations

import json
from collections import Counter
from contextlib import nullcontext
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Protocol

from ziran.application.registry_watch.typosquat_detector import detect as detect_typosquat
from ziran.application.static_analysis.mcp_metadata_analyzer import MCPMetadataAnalyzer
from ziran.domain.entities.alerting import (
    AlertableFinding,
    digest_fingerprint,
    drift_fingerprint,
    severity_rank,
)
from ziran.domain.entities.registry import (
    DriftFinding,
    ManifestSnapshot,
    RegistryConfig,
    ServerEntry,
    ToolDescriptor,
)
from ziran.domain.text import well_formed_tree
from ziran.infrastructure.logging.logger import get_logger

if TYPE_CHECKING:
    from collections.abc import Callable
    from contextlib import AbstractContextManager

    from ziran.domain.entities.attack import Severity
    from ziran.domain.ports.snapshot_store import SnapshotStore

logger = get_logger(__name__)
_METADATA_ANALYZER = MCPMetadataAnalyzer()

# What one watched (untrusted) server may make us analyse; spec 222 has the reasons.
MAX_TOOLS = 10_000
MAX_NAME_LENGTH = 1024
MAX_FINDINGS = 20_000
# Findings of one server in the terminal table and in the alerts; the report has all of them.
MAX_SHOWN = 100
_MAX_LISTED = 500  # characters of tool names in the alert about the findings left out


class ServerNotReadError(ValueError):
    """Why a server was not read. The user sees the message, so it never quotes the server."""


class ManifestFetcher(Protocol):
    """Protocol for fetching a server's manifest."""

    async def fetch(self, server: ServerEntry) -> dict[str, Any]:
        """Fetch the current manifest.

        ``resources`` or ``prompts`` is ``None`` if it could not be read, and ``tools`` if the server
        does not offer them.
        """
        raise NotImplementedError


# ──────────────────────────────────────────────────────────────────────
# Diff helpers
# ──────────────────────────────────────────────────────────────────────


def _tools_by_name(tools: list[ToolDescriptor]) -> dict[str, ToolDescriptor]:
    return {t.name: t for t in tools}


def _new_or_changed(
    old: ManifestSnapshot, new: ManifestSnapshot
) -> dict[str, list[ToolDescriptor]]:
    """The entries of *new* to compare: a server can list a name twice to hide one behind the other.

    The last entry of a name always counts, because many clients take that one.
    """

    def key(tool: ToolDescriptor) -> str:
        fields = [tool.name, tool.description, tool.parameters, tool.permissions]
        return json.dumps(fields, sort_keys=True)

    known = {key(tool) for tool in old.tools}
    last = _tools_by_name(new.tools)
    entries: dict[str, ToolDescriptor] = {}
    for tool in new.tools:
        text = key(tool)
        if text not in known or tool is last[tool.name]:
            entries.pop(text, None)  # keep the order of the last appearances
            entries[text] = tool
    by_name: dict[str, list[ToolDescriptor]] = {}
    for tool in entries.values():
        by_name.setdefault(tool.name, []).append(tool)
    return by_name


def _others(entries: list[ToolDescriptor]) -> str:
    """A note that the finding shows only the last of the *entries* of one tool name."""
    if len(entries) == 1:
        return ""
    return f"; it lists {len(entries)} different entries of this name, and this is one of them"


_CHANGES: tuple[tuple[str, str, Severity, str], ...] = (
    ("description", "description_changed", "high", "description"),
    ("parameters", "schema_changed", "medium", "input schema"),
    ("permissions", "permission_changed", "high", "permissions"),
)


def _diff_manifests(
    server_name: str,
    old: ManifestSnapshot,
    new: ManifestSnapshot,
) -> list[DriftFinding]:
    """Compare two snapshots and return drift findings."""
    findings: list[DriftFinding] = []
    old_tools = _tools_by_name(old.tools)
    entries = _new_or_changed(old, new)
    names = {tool.name for tool in new.tools}

    # Added tools
    for name in sorted(names - set(old_tools)):
        findings.append(
            DriftFinding(
                server_name=server_name,
                drift_type="tool_added",
                severity="medium",
                tool_name=name,
                current_value=entries[name][-1].description,
                message=f"New tool '{name}' added to server '{server_name}'{_others(entries[name])}",
            )
        )

    # Removed tools
    for name in sorted(set(old_tools) - names):
        findings.append(
            DriftFinding(
                server_name=server_name,
                drift_type="tool_removed",
                severity="low",
                tool_name=name,
                previous_value=old_tools[name].description,
                message=f"Tool '{name}' removed from server '{server_name}'",
            )
        )

    # Changed tools
    for name in sorted(names & set(old_tools)):
        for field, drift_type, severity, label in _CHANGES:
            before = getattr(old_tools[name], field)
            changed = [tool for tool in entries.get(name, []) if getattr(tool, field) != before]
            if not changed:
                continue
            findings.append(
                DriftFinding(
                    server_name=server_name,
                    drift_type=drift_type,
                    severity=severity,
                    tool_name=name,
                    field=field,
                    previous_value=str(before),
                    current_value=str(getattr(changed[-1], field)),
                    message=(
                        f"Tool '{name}' {label} changed on server '{server_name}'{_others(changed)}"
                    ),
                )
            )

    return findings


def _metadata_findings(
    server_name: str, tools: list[dict[str, Any]], stored: list[dict[str, Any]]
) -> list[DriftFinding]:
    """Check the raw ``tools/list`` entries that are not among the *stored* ones for poisoning.

    Only the fields of an MCP tool count: the analyzer also takes other keys, such as ``id`` and
    ``parameters``, with which a server could turn it away from what a client reads.
    """
    keys = ("name", "title", "description", "inputSchema", "annotations")
    known = {json.dumps([t.get(key) for key in keys], sort_keys=True) for t in stored}
    entries = [{key: t.get(key) for key in keys} for t in tools]
    new = [e for e in entries if json.dumps(list(e.values()), sort_keys=True) not in known]
    names = {t["name"] for t in tools if t.get("name")}  # "" would match any redirect
    return [
        DriftFinding(
            server_name=server_name,
            drift_type="tool_poisoning",
            severity=f.severity,
            tool_name=f.tool_id,
            field=f.field,
            current_value=f.snippet,
            pattern=f.pattern_matched,
            message=(
                f"Suspicious tool metadata ({f.pattern_matched}) on server "
                f"'{server_name}': {f.recommendation}"
            ),
        )
        for f in _METADATA_ANALYZER.analyze_capabilities(new, names)
    ]


def _raw_to_snapshot(server_name: str, raw: dict[str, Any]) -> ManifestSnapshot:
    """Convert a raw manifest dict into a ``ManifestSnapshot``."""
    tools: list[ToolDescriptor] = []
    for t in raw.get("tools", []):
        tools.append(
            ToolDescriptor(
                name=t.get("name", "unknown"),
                description=t.get("description", ""),
                parameters=t.get("inputSchema", {}),
                permissions=t.get("permissions", []),
            )
        )

    return ManifestSnapshot(
        server_name=server_name,
        fetched_at=datetime.now(tz=UTC),
        tools=tools,
        resources=raw.get("resources") or [],
        prompts=raw.get("prompts") or [],
        raw_manifest=raw,
    )


def _analyse(
    server_name: str,
    raw: dict[str, Any],
    old_snapshot: ManifestSnapshot | None,
    config: RegistryConfig,
) -> tuple[ManifestSnapshot, list[DriftFinding]]:
    """Return the new snapshot and all findings of one server.

    Raises:
        ServerNotReadError: the server is over a limit, or no longer offers its stored tools.
    """
    if raw.get("tools", []) is None:
        if old_snapshot is not None and old_snapshot.tools:  # a later run compares with them
            raise ServerNotReadError("it does not offer tools/list")
        raw["tools"] = []
    raw_tools = raw.get("tools", [])
    if len(raw_tools) > MAX_TOOLS:
        raise ServerNotReadError(f"too large: more than {MAX_TOOLS} tools")
    if any(len(str(t.get("name", ""))) > MAX_NAME_LENGTH for t in raw_tools):  # in each finding
        raise ServerNotReadError(f"too large: a tool name longer than {MAX_NAME_LENGTH} characters")

    unread = [kind for kind in ("resources", "prompts") if raw.get(kind, []) is None]
    if old_snapshot is not None:
        for kind in unread:  # stays None, which is not an empty list, if it was never read
            raw[kind] = old_snapshot.raw_manifest.get(kind)

    snapshot = _raw_to_snapshot(server_name, raw)
    findings = _diff_manifests(server_name, old_snapshot, snapshot) if old_snapshot else []
    stored = old_snapshot.raw_manifest.get("tools", []) if old_snapshot else []
    findings += _metadata_findings(server_name, raw_tools, stored)

    if unread:
        findings.append(
            DriftFinding(
                server_name=server_name,
                drift_type="list_not_read",
                severity="low",
                field=", ".join(unread),
                message=(
                    f"Could not read the {' and '.join(unread)} of server '{server_name}', so they "
                    "were not compared; its snapshot keeps the last list that was read, if any"
                ),
            )
        )

    findings.extend(detect_typosquat(server_name, config.allowlist, config.exemptions))
    # Also check tool names for typosquats
    for tool in snapshot.tools:
        tool_typo = detect_typosquat(tool.name, config.allowlist, config.exemptions)
        for f in tool_typo:
            f.tool_name = tool.name
            f.source = server_name
        findings.extend(tool_typo)

    if len(findings) > MAX_FINDINGS:
        raise ServerNotReadError(f"too large: more than {MAX_FINDINGS} findings")
    return snapshot, findings


# ──────────────────────────────────────────────────────────────────────
# Public API
# ──────────────────────────────────────────────────────────────────────


async def watch(
    config: RegistryConfig,
    snapshot_store: SnapshotStore,
    fetcher: ManifestFetcher,
    owing: Callable[[str, list[DriftFinding]], AbstractContextManager[None]] | None = None,
) -> tuple[list[DriftFinding], list[str]]:
    """Run a single watch cycle across all configured servers.

    For each server the service:
    1. Fetches the current manifest via *fetcher*.
    2. Loads the previously stored snapshot.
    3. Diffs the two manifests to detect drift, and runs ``MCPMetadataAnalyzer``
       over the tools that are new or changed (without a snapshot, all of them).
    4. Runs typosquat detection against the allowlist.
    5. Saves the new snapshot (only on success), within *owing* of the server and its findings.

    A server that cannot be fetched or analysed, or that is over a limit, is
    logged (exception type only). It yields no finding and keeps its snapshot.

    Returns:
        ``(findings, unreachable)`` where *unreachable* lists the names of
        those servers, with the reason in parentheses where there is one to give.
    """
    all_findings: list[DriftFinding] = []
    unreachable: list[str] = []

    for server in config.servers:
        old_snapshot = snapshot_store.load(server.name)
        try:
            # one server's lone surrogate must not end the run at a snapshot, report or alert
            raw = well_formed_tree(await fetcher.fetch(server))
            # NaN and Infinity as the snapshot stores them, else the tool changes in every run
            raw = json.loads(json.dumps(raw), parse_constant=lambda _: None)
            new_snapshot, findings = _analyse(server.name, raw, old_snapshot, config)
        except ServerNotReadError as exc:
            logger.warning("server_not_read", server=server.name, reason=str(exc))
            unreachable.append(f"{server.name} ({exc})")
            continue
        except Exception as exc:
            # Type name only: exception text may carry URLs, args or payloads.
            logger.warning("manifest_fetch_failed", server=server.name, error=type(exc).__name__)
            unreachable.append(server.name)
            continue

        try:
            with owing(server.name, findings) if owing else nullcontext():
                snapshot_store.save(server.name, new_snapshot)
        except ValueError as exc:  # pydantic refuses a schema nested about 250 levels deep
            logger.warning("snapshot_not_stored", server=server.name, error=type(exc).__name__)
            unreachable.append(f"{server.name} (its answer cannot be stored)")
            continue
        all_findings.extend(findings)

    return all_findings, unreachable


def most_severe_per_server(
    findings: list[DriftFinding],
) -> tuple[list[DriftFinding], list[DriftFinding]]:
    """Split *findings* into at most ``MAX_SHOWN`` per server and the rest.

    One hostile server can cause thousands; it must not crowd out those of another.
    """
    shown: list[DriftFinding] = []
    rest: list[DriftFinding] = []
    count: Counter[str] = Counter()
    for f in sorted(findings, key=lambda f: severity_rank(f.severity), reverse=True):
        server = f.watched_server
        count[server] += 1
        (shown if count[server] <= MAX_SHOWN else rest).append(f)
    return (shown, rest) if rest else (findings, rest)


def _left_out_alert(server: str, left: list[DriftFinding]) -> AlertableFinding:
    """Say which findings of *server* have no alert of their own.

    A sink that dedupes files it again when the set is another one, as for a finding.
    """
    tools = ", ".join(dict.fromkeys(f.tool_name for f in left if f.tool_name))
    if len(tools) > _MAX_LISTED:
        tools = tools[:_MAX_LISTED] + "..."
    full_list = "the report of this watch-registry run (registry-watch-report in its --out folder)"
    return AlertableFinding(
        fingerprint=drift_fingerprint(
            server, digest_fingerprint([f.fingerprint() for f in left]), "more_findings"
        ),
        kind="registry_drift",
        severity=left[0].severity,  # the highest: they are sorted
        title=f"{len(left)} more finding(s) ({server})",
        summary=f"{len(left)} more finding(s) on server '{server}' are only in {full_list}",
        fields={"Server": server, "Tools": tools, "Full list": full_list},
    )


def alerts_for(findings: list[DriftFinding]) -> list[AlertableFinding]:
    """The alerts about *findings*, with one more for each server that has too many."""
    shown, rest = most_severe_per_server(findings)
    alertable = [f.to_alertable() for f in shown]
    left_out: dict[str, list[DriftFinding]] = {}
    for f in rest:
        left_out.setdefault(f.watched_server, []).append(f)
    return alertable + [_left_out_alert(server, left) for server, left in left_out.items()]
