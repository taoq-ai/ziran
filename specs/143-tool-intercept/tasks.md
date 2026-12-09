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
- [x] T009 Gate round 1 at `2647cec`: the round-1 tests run against `2647cec` give 8 failed,
  23 passed; at `bddd8a1` 31 passed, at `aceea2f` 32 passed.
- [x] T010 Mutants in a `git worktree add` copy: 16 of 16 killed (subgraphs, the guard and its
  install on both adapters, the record-mode guard, the refusal listing, the wrapped set, the
  framework-record filter, the `_run` override check, positional input, the cache wiring, the
  stub refusal, result metadata). `tools.lower()` was removed: click's Choice already lowers.
- [x] T011 Docs: where tools are found, the guard, the name-rule misses, unredacted arguments.
- [x] T012 Gate round 2 at `5afd2a0`: a test for the `_arun` half of the no-seam check (its
  reversal killed in a worktree copy); the guard's known misses in the docs, the `--tools` help,
  the port docstring and the Assumptions.
