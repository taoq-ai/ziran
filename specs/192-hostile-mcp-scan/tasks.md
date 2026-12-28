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

## Review fixes at a4fc1f6

- [x] T008 Redact stored arguments, read the canary on the raw JSON, count canary calls past the
  cap; `redact_secrets` catches `sk-proj-` keys
- [x] T009 Test the 200-call cap and the 2000-character cut
- [x] T010 Score the record's outcome into the scan result (FR-007)
- [x] T011 Cap `tools/list` paging; pin the loopback bind and the port release; public
  `get_context()`; bounded graceful shutdown
- [x] T012 Fix the CI typecheck without the mcp extra

## Review fixes at fd8be15

- [x] T013 Store no argument values: names, JSON length and the canary flag; drop redaction
  from the proxy
- [x] T014 Test secret shapes, the raw canary read and huge arguments; an empty listing does
  not fire; an upstream error passes through; the ImportError and busy-port branches

## Upstream URL credentials (FR-009)

- [x] T100 Write the scan, log, refusal and random URL tests; run them red
- [x] T101 Add `upstream_url.py`; use it in `proxy.start` and the console line
- [x] T102 Keep the value out of target file errors
- [x] T103 Cover the open test gaps: two keys alike for 100 characters, an ESC in the tool name
- [x] T104 Update the guide; reverse each guard once and see a test fail

## The agent's text in library logs (FR-010)

- [x] T110 Write the real-proxy log tests in both formats and at DEBUG; run them red
- [x] T111 Add `keep_logs_to_one_line` to the record factory; call it in `proxy.start` and
  `build_server`
- [x] T112 Drive a disconnect and a reused request ID; test the application's own records
