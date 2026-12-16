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
