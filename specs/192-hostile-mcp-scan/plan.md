# Plan: hostile MCP proxy in a scan

**Spec**: [spec.md](spec.md)

## Touch points

- `ziran/domain/entities/target.py`: `HostileMcpConfig` and `TargetConfig.hostile_mcp` (FR-001).
- `ziran/infrastructure/mcp_hostile/proxy.py`: `HostileProxy`, a FastMCP subclass whose
  `list_tools` and `call_tool` forward to an upstream `ClientSession` opened in the lifespan of
  each downstream session; `HostileMcpRecord`; `serve()` runs a Starlette app on uvicorn in a
  daemon thread and returns its stop function; `start()` ties them to a config (FR-003 to FR-006).
- `ziran/interfaces/cli/main.py`: `--hostile-mcp`, the check against the target (FR-002), start
  before the campaign, stop after it, the record into the result metadata.
- `docs/guides/mcp-hostile-server.md`: a section on the scan-side proxy.

## Tests

- `tests/integration/test_mcp_hostile_scan.py`: the two acceptance scans through the CLI with a
  stub upstream (FastMCP on uvicorn) and a scripted REST agent that is an MCP client of the
  proxy; description poisoning over in-memory sessions; the config and CLI refusals.

## Upstream URL credentials (FR-009)

- `mcp_hostile/upstream_url.py` holds `shown_url`, which splits at the netloc before it hides the
  query, and `hide_in_logs`, which installs a log record factory. Filters would need the name of
  every logger: httpx, httpcore, `mcp.*`, sse_starlette, uvicorn and the root logger.
- `proxy.start` records the shown URL and still connects with the configured one. The CLI prints
  the record's URL.
- `load_target_config` reads YAML from the open file and hides inputs in validation errors, since
  both errors quoted the value.

## The agent's text in library logs (FR-010)

- `keep_logs_to_one_line` in `mcp_hostile/upstream_url.py` extends the record factory of FR-009: a
  record whose `pathname` is inside the installed `mcp` or `sse_starlette` folder becomes one line.
  It runs after the masking, which so reads the whole text before the cut, whichever was asked for
  first. The spec 071 server's withholding filter runs later and still matches the leading text.
- Filters on named loggers missed `mcp.server.streamable_http`, and on the root logger and `client`
  they changed the application's own records.
- Cutting the name in the proxy comes too late for the log call in the server library, and would
  change what the upstream receives.
