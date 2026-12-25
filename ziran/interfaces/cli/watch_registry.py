"""CLI subcommand for MCP registry drift watching.

Monitors MCP server registries for manifest drift, tool changes,
and typosquat attacks.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import signal
import sys
import threading
import time
import zlib
from itertools import count
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import click
import yaml
from pydantic import ValidationError
from rich.console import Console
from rich.table import Table

from ziran import __version__
from ziran.application.registry_watch.outbox import Outbox
from ziran.application.registry_watch.watcher_service import (
    ServerNotReadError,
    most_severe_per_server,
    watch,
)
from ziran.domain.entities.alerting import AlertConfig
from ziran.domain.entities.registry import DriftFinding, RegistryConfig, ServerEntry
from ziran.domain.text import md_code, md_text
from ziran.infrastructure.alert_sinks.factory import build_sinks
from ziran.infrastructure.config.claude_mcp_config import ClaudeConfigError, load_claude_mcp_config
from ziran.infrastructure.config.env_yaml import EnvVarError, load_yaml_with_env
from ziran.infrastructure.snapshot_stores.json_file_store import JsonFileStore
from ziran.interfaces.cli._text import term

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Iterator, Sequence

    import httpx

logger = logging.getLogger(__name__)
console = Console()

# What one server may answer: all pages of its lists together, and any one stdio line. asyncio's
# default of 64 KiB for a line is too small for a tools/list.
_ANSWER_LIMIT = 16 * 1024 * 1024
_ANSWER_TOO_LARGE = f"too large: an answer over {_ANSWER_LIMIT // 1024**2} MiB"
_MAX_PAGES = 1000  # of all lists of one server together
_MAX_CURSOR_LENGTH = 8192
_METHOD_NOT_FOUND = -32601
_PROTOCOL_VERSION = "2025-06-18"
# Seconds a server may take to end: after SIGTERM, after SIGKILL, and for the last wait.
_TERM_SECONDS = 2.0
_KILL_SECONDS = 1.0
_WAIT_SECONDS = 1.0
# All a watched (untrusted) server inherits; the rest of our environment may hold secrets.
# Same names as the `mcp` package's stdio client, which is an optional extra here.
_INHERITED_ENV_VARS = (
    [
        "APPDATA",
        "HOMEDRIVE",
        "HOMEPATH",
        "LOCALAPPDATA",
        "PATH",
        "PATHEXT",
        "PROCESSOR_ARCHITECTURE",
        "SYSTEMDRIVE",
        "SYSTEMROOT",
        "TEMP",
        "USERNAME",
        "USERPROFILE",
    ]
    if sys.platform == "win32"
    else ["HOME", "LOGNAME", "PATH", "SHELL", "TERM", "USER"]
)

# ──────────────────────────────────────────────────────────────────────
# Default manifest fetcher (stdio + HTTP)
# ──────────────────────────────────────────────────────────────────────


class _ListNotReadError(ServerNotReadError):
    """One list cannot be read to its end; the server's other lists still can."""


class _NotOfferedError(_ListNotReadError):
    """The server does not have the method."""


def _result(method: str, answer: dict[str, Any]) -> dict[str, Any]:
    """Return the ``result`` of a JSON-RPC answer.

    Errors never echo the server's payload (it may reflect env or args).
    """
    error, result = answer.get("error"), answer.get("result")
    if isinstance(error, dict) and error.get("code") == _METHOD_NOT_FOUND:
        raise _NotOfferedError(f"it does not offer {method}")
    if error is not None or not isinstance(result, dict):
        raise _ListNotReadError(f"{method} failed")
    return result


async def _read_list(
    kind: str,
    ask: Callable[[int, str, dict[str, Any]], Awaitable[dict[str, Any]]],
    request_ids: Iterator[int],
) -> list[dict[str, Any]] | None:
    """Read every page of ``<kind>/list``, or raise: part of a list is never returned.

    *ask* sends one request and limits the bytes; the ids are shared by all lists of a server and
    so count its pages. A server without the method has an empty list. For tools it is ``None``,
    because ``watch()`` takes that for an error if there are stored tools.
    """
    method = f"{kind}/list"
    items: list[dict[str, Any]] = []
    params: dict[str, Any] = {}
    seen: set[str] = set()
    for request_id in request_ids:
        if request_id > _MAX_PAGES:
            break
        try:
            result = _result(method, await ask(request_id, method, params))
        except _NotOfferedError:
            if params:
                raise
            return None if kind == "tools" else []
        page = result.get(kind)
        if not isinstance(page, list) or not all(isinstance(item, dict) for item in page):
            raise _ListNotReadError(f"{method} returned no list of objects")
        items += page
        cursor = result.get("nextCursor")
        if cursor is None:
            return items
        # The cursor is the server's text: sent back as it came, never shown.
        if not isinstance(cursor, str) or len(cursor) > _MAX_CURSOR_LENGTH:
            raise _ListNotReadError("its list has an invalid page cursor")
        if cursor in seen:
            raise _ListNotReadError("its list repeats a page cursor")
        seen.add(cursor)
        params = {"cursor": cursor}
    raise _ListNotReadError(f"too large: more than {_MAX_PAGES} pages")


async def _rpc(
    proc: asyncio.subprocess.Process, req_id: int, method: str, params: dict[str, Any]
) -> tuple[dict[str, Any], int]:
    """Send one JSON-RPC request over stdio and return the answer and its size in bytes."""
    assert proc.stdin is not None and proc.stdout is not None
    request = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}
    proc.stdin.write((json.dumps(request) + "\n").encode())
    await proc.stdin.drain()
    while True:
        try:
            line = await proc.stdout.readline()
        except ValueError as exc:  # the line is over the stream's limit
            raise ServerNotReadError(_ANSWER_TOO_LARGE) from exc
        if not line:
            raise ConnectionError(f"{method}: server closed stdout")
        try:
            msg = json.loads(line)
        except ValueError:
            continue  # server log noise on stdout
        if not isinstance(msg, dict) or msg.get("id") != req_id:
            continue  # notification or unrelated message
        return msg, len(line)


async def _stdio_session(proc: asyncio.subprocess.Process) -> dict[str, Any]:
    assert proc.stdin is not None
    answer, _ = await _rpc(
        proc,
        0,
        "initialize",
        {
            "protocolVersion": _PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "ziran", "version": __version__},
        },
    )
    _result("initialize", answer)
    proc.stdin.write(b'{"jsonrpc": "2.0", "method": "notifications/initialized"}\n')
    left = _ANSWER_LIMIT

    async def ask(req_id: int, method: str, params: dict[str, Any]) -> dict[str, Any]:
        nonlocal left
        answer, size = await _rpc(proc, req_id, method, params)
        left -= size
        if left < 0:
            raise ServerNotReadError(_ANSWER_TOO_LARGE)
        return answer

    return {"tools": await _read_list("tools", ask, count(1)), "resources": [], "prompts": []}


async def _read_body(resp: httpx.Response, limit: int) -> bytes:
    """Read a body up to *limit* bytes, counted as it arrives and after decompression.

    httpx decompresses each chunk in full, and once per listed encoding, so a few bytes could
    fill the memory before we could count them. Like httpx, this takes any other encoding for
    plain bytes: servers do send "utf-8", "none" or an empty value.
    """
    listed = resp.headers.get_list("content-encoding", split_commas=True)
    packed = [e for e in (e.strip().lower() for e in listed) if e in ("gzip", "deflate")]
    if len(packed) > 1:
        raise ServerNotReadError("its answer is compressed more than once")
    inflate = zlib.decompressobj(zlib.MAX_WBITS | (16 if packed == ["gzip"] else 0))
    received, body = 0, bytearray()
    async for chunk in cast("httpx.AsyncByteStream", resp.stream):
        received += len(chunk)
        if packed:
            room = limit + 1 - len(body)  # one byte more than fits, so that an excess shows
            try:
                chunk = inflate.decompress(chunk, room)
            except zlib.error:
                if packed == ["gzip"] or received > len(chunk):
                    raise
                inflate = zlib.decompressobj(-zlib.MAX_WBITS)  # deflate without the zlib header
                chunk = inflate.decompress(chunk, room)
        body += chunk
        if max(received, len(body)) > limit:
            raise ServerNotReadError(_ANSWER_TOO_LARGE)
    return bytes(body)


async def _signal_group(pgid: int, signum: int, seconds: float) -> bool:
    """Signal a process group and wait for it to empty; ``False`` if it has not in time."""
    deadline = time.monotonic() + seconds
    while True:
        try:
            os.killpg(pgid, signum)
        except ProcessLookupError:
            return True
        except PermissionError:
            pass  # macOS, on a group whose processes have all exited but are not reaped yet
        if time.monotonic() >= deadline:
            return False
        await asyncio.sleep(0.02)
        if signum == signal.SIGTERM:
            signum = 0  # ask once, then only look: a second SIGTERM can cut a clean exit short


async def _stop_server(proc: asyncio.subprocess.Process) -> None:
    """End a server and the children in its process group, in bounded time.

    A launcher (``npx``, ``uvx``) may be gone while the server it started lives on, so the group
    is signalled whether or not *proc* has exited.
    """
    if sys.platform != "win32":
        ended = False
        try:
            ended = await _signal_group(proc.pid, signal.SIGTERM, _TERM_SECONDS)
        finally:  # a second Ctrl-C cancels the wait above, never the kill
            if not ended:
                await _signal_group(proc.pid, signal.SIGKILL, _KILL_SECONDS)
    # shortcut: on Windows only the started process is killed; a job object would end its children.
    # asyncio reports an exit only once the pipes are closed, and a child outside the group can hold
    # them open, so close our ends. Process has no public call for that; this also kills proc.
    proc._transport.close()  # type: ignore[attr-defined]
    with contextlib.suppress(TimeoutError):
        async with asyncio.timeout(_WAIT_SECONDS):
            await proc.wait()


@contextlib.contextmanager
def _server_ends_first() -> Iterator[None]:
    """Let a signal that stops ziran end the running server first, then take its usual effect.

    The server has its own session, so no terminal signal reaches it. ``asyncio.run`` handles
    Ctrl-C. ``loop.add_signal_handler`` would lose a signal that lands just before the removal.
    """
    task, loop = asyncio.current_task(), asyncio.get_running_loop()
    assert task is not None
    received: list[int] = []

    def stop(signum: int, _frame: object) -> None:
        received.append(signum)
        loop.call_soon_threadsafe(task.cancel)

    handled: list[int] = []
    if sys.platform != "win32" and threading.current_thread() is threading.main_thread():
        # One that is ignored (nohup) or that the caller handles stays as it is.
        stopping = (signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT)
        handled = [s for s in stopping if signal.getsignal(s) == signal.SIG_DFL]
    for signum in handled:
        signal.signal(signum, stop)
    try:
        yield
    finally:
        for signum in handled:
            signal.signal(signum, signal.SIG_DFL)
        if received:
            signal.raise_signal(received[0])


class MCPManifestFetcher:
    """Fetch MCP manifests via JSON-RPC 2.0 over stdio (``command``) or HTTP (``url``)."""

    def __init__(self, timeout: float = 30.0) -> None:
        self._timeout = timeout

    async def fetch(self, server: ServerEntry) -> dict[str, Any]:
        if server.command is not None:
            with _server_ends_first():
                return await self._fetch_stdio(server.command, server)
        return await self._fetch_http(server)

    async def _fetch_stdio(self, command: str, server: ServerEntry) -> dict[str, Any]:
        env = {k: os.environ[k] for k in _INHERITED_ENV_VARS if k in os.environ}
        env |= {k: v.get_secret_value() for k, v in server.env.items()}
        starting = asyncio.ensure_future(
            asyncio.create_subprocess_exec(
                command,
                *server.args,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,  # server diagnostics never reach our output
                env=env,
                limit=_ANSWER_LIMIT,
                start_new_session=True,  # its own process group, for _stop_server
            )
        )
        try:
            proc = await asyncio.shield(starting)  # cancelled here, the process would be lost
            async with asyncio.timeout(self._timeout):
                return await _stdio_session(proc)
        finally:
            await _stop_server(await starting)

    async def _fetch_http(self, server: ServerEntry) -> dict[str, Any]:
        import httpx

        url = server.url
        if url is None:
            raise ValueError("server has neither 'url' nor 'command'")
        headers = httpx.Headers({k: v.get_secret_value() for k, v in server.headers.items()})
        headers["Accept-Encoding"] = "gzip"  # _read_body reads no brotli or zstd
        headers.setdefault("Content-Type", "application/json")
        manifest: dict[str, Any] = {}
        left = _ANSWER_LIMIT
        async with httpx.AsyncClient(timeout=self._timeout, headers=headers) as client:

            async def ask(req_id: int, method: str, params: dict[str, Any]) -> Any:
                nonlocal left
                payload = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}
                # json.dumps escapes a lone surrogate in a cursor; httpx's own encoder fails on it.
                async with client.stream("POST", url, content=json.dumps(payload)) as resp:
                    if resp.status_code != 404:
                        resp.raise_for_status()  # the body of any other error is never read
                    body = await _read_body(resp, left)
                left -= len(body)
                if resp.status_code == 404:  # MCP's status for an unknown method, or a wrong URL
                    with contextlib.suppress(json.JSONDecodeError, UnicodeDecodeError):
                        _result(method, json.loads(body))
                    resp.raise_for_status()
                return json.loads(body)

            request_ids = count(1)
            for kind in ("tools", "resources", "prompts"):
                try:
                    # httpx limits each read, so a server that trickles its answer never trips it.
                    async with asyncio.timeout(self._timeout):
                        manifest[kind] = await _read_list(kind, ask, request_ids)
                except Exception as exc:
                    over_limit = isinstance(exc, ServerNotReadError)
                    if kind != "tools" and (isinstance(exc, _ListNotReadError) or not over_limit):
                        manifest[kind] = None  # watch() keeps the stored list
                    elif isinstance(exc, json.JSONDecodeError | UnicodeDecodeError):
                        raise ServerNotReadError("its answer is not JSON") from exc
                    else:
                        raise
        return manifest


# ──────────────────────────────────────────────────────────────────────
# Report helpers
# ──────────────────────────────────────────────────────────────────────

_SEVERITY_COLORS = {
    "critical": "bold red",
    "high": "red",
    "medium": "yellow",
    "low": "cyan",
}


def _write_json_report(findings: list[DriftFinding], path: Path) -> None:
    data = [f.model_dump(mode="json") for f in findings]
    path.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")


def _write_markdown_report(
    findings: list[DriftFinding], path: Path, unreachable: Sequence[str] = ()
) -> None:
    lines = ["# Registry Watch Report\n"]
    if unreachable:
        lines.append(f"**Could not reach server(s):** {', '.join(map(md_code, unreachable))}\n")
    if not findings:
        where = " on the servers that could be read" if unreachable else ""
        lines.append(f"No drift detected{where}.\n")
    else:
        lines.append(f"**{len(findings)} finding(s) detected.**\n")
        for f in findings:
            lines.append(f"## {f.drift_type} — {md_text(f.server_name)}\n")
            lines.append(f"- **Severity:** {f.severity}")
            if f.tool_name:
                lines.append(f"- **Tool:** {md_code(f.tool_name)}")
            lines.append(f"- **Message:** {md_text(f.message)}")
            previous, current = f.shown_values()
            if previous:
                lines.append(f"- **Previous:** {md_text(previous)}")
            if current:
                lines.append(f"- **Current:** {md_text(current)}")
            if f.suspected_canonical:
                lines.append(f"- **Suspected canonical:** {md_code(f.suspected_canonical)}")
            lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


def _print_summary(findings: list[DriftFinding], unreachable: Sequence[str] = ()) -> None:
    where = " on the servers that could be read" if unreachable else ""
    if not findings:
        console.print(f"[green]No drift detected{where}.[/green]")
        return

    table = Table(title="Registry Watch Findings")
    table.add_column("Server", style="bold")
    table.add_column("Type")
    table.add_column("Severity")
    table.add_column("Tool")
    table.add_column("Message")

    shown, rest = most_severe_per_server(findings)
    for f in shown:
        severity_style = _SEVERITY_COLORS.get(f.severity, "")
        table.add_row(
            term(f.server_name),
            f.drift_type,
            f"[{severity_style}]{f.severity}[/{severity_style}]",
            term(f.tool_name or "-"),
            term(f.message),
        )

    console.print(table)
    console.print(f"\n[bold]{len(findings)} finding(s) total.[/bold]")
    if rest:
        console.print(f"{len(rest)} more finding(s) only in the report.")


# ──────────────────────────────────────────────────────────────────────
# Click command
# ──────────────────────────────────────────────────────────────────────


def _safe_validation_detail(exc: ValidationError) -> str:
    """Render a pydantic error without input values (``str(exc)`` would include them)."""
    return "; ".join(
        f"{'.'.join(map(str, e['loc']))}: {e['msg']}"
        for e in exc.errors(include_input=False, include_url=False)
    )


def _load_registry_config(
    config_path: Path | None, claude_config_path: Path | None
) -> RegistryConfig:
    """Load the registry config from exactly one source; exit 2 with a safe message on failure."""
    path = claude_config_path or config_path
    assert path is not None
    try:
        if claude_config_path is not None:
            return RegistryConfig(servers=load_claude_mcp_config(claude_config_path))
        # Resolve !env / ${VAR} references for alert secrets.
        raw_config = load_yaml_with_env(path.read_text(encoding="utf-8"))
        return RegistryConfig.model_validate(raw_config)
    except yaml.YAMLError as exc:
        detail = type(exc).__name__  # its text quotes the offending line
    except ValidationError as exc:
        detail = _safe_validation_detail(exc)
    except (OSError, ClaudeConfigError, EnvVarError) as exc:
        detail = str(exc)
    click.echo(f"Error: could not read config {path}: {detail}", err=True)
    raise SystemExit(2)


@click.command("watch-registry")
@click.option(
    "--config",
    "config_path",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help="Path to registry config YAML file.",
)
@click.option(
    "--from-claude-config",
    "claude_config_path",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help=(
        "Build the registry from a Claude Code MCP config: a project or plugin "
        ".mcp.json, or user settings JSON with mcpServers. Mutually exclusive with --config."
    ),
)
@click.option(
    "--snapshot-dir",
    type=click.Path(path_type=Path),
    default=Path(".ziran/snapshots"),
    show_default=True,
    help="Directory for storing manifest snapshots.",
)
@click.option(
    "--out",
    "output_dir",
    type=click.Path(path_type=Path),
    default=Path("./reports"),
    show_default=True,
    help="Output directory for findings reports.",
)
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["json", "markdown"]),
    default="json",
    show_default=True,
    help="Report output format.",
)
@click.option(
    "--dry-run-alerts",
    is_flag=True,
    help="Preview alert payloads without contacting Slack/GitHub.",
)
@click.option("--verbose", "-v", is_flag=True, help="Enable verbose logging.")
def watch_registry(
    config_path: Path | None,
    claude_config_path: Path | None,
    snapshot_dir: Path,
    output_dir: Path,
    output_format: str,
    dry_run_alerts: bool,
    verbose: bool,
) -> None:
    """Monitor MCP server registries for drift and typosquatting.

    Pass exactly one of --config or --from-claude-config.

    A stdio server has 30 seconds to answer, an HTTP server 30 seconds per list.
    A server that is over a size limit (see the CLI reference) counts as unreachable.

    \b
    Exit codes (precedence 2 > 1 > 0):
      0  every server processed, no high/critical finding
      1  every server processed, at least one high/critical finding
      2  could not run completely: usage error, unreadable or invalid
         config, unreachable server or timeout, alert delivery failure

    An alert that a sink did not take is sent again by the next run.
    """
    if verbose:
        logging.basicConfig(level=logging.DEBUG)

    if (config_path is None) == (claude_config_path is None):
        raise click.UsageError("pass exactly one of --config or --from-claude-config")
    registry_config = _load_registry_config(config_path, claude_config_path)

    # Override snapshot dir if specified in config
    if registry_config.snapshot_dir:
        snapshot_dir = Path(registry_config.snapshot_dir)

    store = JsonFileStore(snapshot_dir)
    outbox = None
    if registry_config.alerts:
        alerts = AlertConfig(alerts=registry_config.alerts)
        sinks = zip(alerts.sink_names(), build_sinks(alerts, dry_run=dry_run_alerts), strict=True)
        servers = [server.name for server in registry_config.servers]
        outbox = Outbox(servers, dict(sinks), store, dry_run=dry_run_alerts)
    findings, unreachable = asyncio.run(
        watch(registry_config, store, MCPManifestFetcher(), outbox.owing if outbox else None)
    )

    # Write report
    output_dir.mkdir(parents=True, exist_ok=True)
    ext = "json" if output_format == "json" else "md"
    report_path = output_dir / f"registry-watch-report.{ext}"

    if output_format == "json":
        _write_json_report(findings, report_path)
    else:
        _write_markdown_report(findings, report_path, unreachable)

    console.print(f"Report written to [bold]{report_path}[/bold]")
    _print_summary(findings, unreachable)
    if unreachable:
        click.echo(f"Could not reach server(s): {', '.join(unreachable)}", err=True)
        if any(s.command is not None for s in registry_config.servers if s.name in unreachable):
            click.echo(
                "A stdio server gets only basic variables such as PATH and HOME; "
                "name any other it needs in its entry's env.",
                err=True,
            )

    # Deliver the alerts of this run, and those that an earlier run could not
    delivery_failed = False
    if outbox:
        outcome = asyncio.run(outbox.deliver())
        if outcome.results:
            console.print(
                f"Alerts: {outcome.sent} sent, {outcome.deduped} deduped, {outcome.failed} failed."
            )
        if outbox.kept:
            console.print(f"{outbox.kept} alert(s) kept for the next run.")
        for problem in outbox.problems:
            click.echo(problem, err=True)
        delivery_failed = outcome.any_failed or bool(outbox.problems)

    # Exit-code contract: could-not-run (2) > severity-gate (1) > success (0).
    if delivery_failed or unreachable:
        raise SystemExit(2)
    high_or_critical = [f for f in findings if f.severity in ("critical", "high")]
    if high_or_critical:
        raise SystemExit(1)
