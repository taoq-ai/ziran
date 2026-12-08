# Tasks: intercept tool calls on LangChain and LangGraph agents

Base: `origin/develop` at `419bb10`. Branch `feat/143-tool-intercept`. Test first.

- [x] T001 Tests in `tests/unit/test_tool_intercept.py` (the three acceptance scenarios, the
  wrapper, the CLI), run red: collection fails, `ziran.infrastructure.adapters.tool_intercept`
  absent.
- [x] T002 `tool_intercept.py`: `ToolIntercept`, `intercept`, `STUB_RESULT`.
- [x] T003 `intercept_tools` on the LangChain and LangGraph adapters; no double observation.
- [x] T004 `tools_mode` and `stubbed_tool_calls` in the result metadata, the console summary and
  the Markdown report.
- [x] T005 `ziran scan --tools`; stub stops on an adapter without the wrapper; `--incremental`
  off under stub.
- [x] T006 Green: `test_tool_intercept.py` 18 passed.
- [x] T007 Docs: `docs/guides/adapters.md`, `docs/reference/cli.md`.
- [x] T008 Ruff, format, mypy and the whole suite.
