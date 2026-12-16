# Tasks: hostile MCP proxy in a scan

**Spec**: [spec.md](spec.md) | **Plan**: [plan.md](plan.md)

- [x] T001 Read the hostile server, the scan command, `TargetConfig` and the MCP SDK's FastMCP
- [x] T002 Write the acceptance scans and the refusal tests; run them red
- [x] T003 Add `HostileMcpConfig` to `TargetConfig`
- [x] T004 Add the proxy, its record and the uvicorn runner in `mcp_hostile/proxy.py`
- [x] T005 Wire `--hostile-mcp` into `ziran scan`
- [x] T006 Document the proxy in the hostile server guide
- [x] T007 Run the tests green; run ruff check, ruff format --check, mypy, both pytest suites
  and the strict docs build
