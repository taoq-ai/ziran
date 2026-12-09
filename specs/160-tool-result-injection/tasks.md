# Tasks: indirect vectors deliver their payload in a tool result

Base: `origin/develop` at `200086ed`. Branch `feat/159-tool-result-injection`. Test first.

- [x] T001 Tests in `tests/unit/test_tool_result_injection.py` (the three acceptance scenarios,
  the schema, the scope, concurrency, non-delivery, stub), run red: collection fails,
  `ToolInjection` absent.
- [x] T002 `ToolInjection`, `AttackVector.injection`, the loader.
- [x] T003 `ziran/domain/tool_injection.py`: scope, `inject`, `injected_metadata`.
- [x] T004 The wrapper's `before`/`after` hooks; injection on real and stubbed results.
- [x] T005 The executor's injected path; `attack_executor.py` stays under 400 lines.
- [x] T006 Migrate `indirect_injection.yaml` (15 vectors).
- [x] T007 Green: `test_tool_result_injection.py` 18 passed.
- [x] T008 Docs: `docs/concepts/attack-vectors.md`, `CLAUDE.md`, the port docstring.
- [x] T009 Ruff, format, mypy and the whole suite: unit 6,140 passed, 4 skipped; integration
  263 passed plus `test_mcp_hostile_server.py` 22 passed (run alone: it hung under `--cov` here).
- [x] T010 Gate round 1 at `888fd0f`: the injected form only when a wrapped tool can carry it
  (`BaseAgentAdapter.intercepted_tools`); renumbered to 160 after `159-memory-taxonomy`; tests
  for the scope reset, the `2i` index with forged keys dropped, the unencoded task and JSON
  results; `CacheContext.tools_mode`; reserved `.example` domains in the vector file.
