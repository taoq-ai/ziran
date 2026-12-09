# Tasks: each finding reports its corroboration level

Base: `origin/develop` at `2bb937a0`. Branch `feat/162-corroboration`. Test first.

- [x] T001 Tests in `tests/unit/test_corroboration.py` (the three acceptance scenarios, the
  levels, the gate's rank and policy paths, the SARIF round trip), run red: collection fails,
  `ziran.application.agent_scanner.corroboration` absent.
- [x] T002 `Corroboration`, `CORROBORATION_RANK`, `AttackResult.corroboration`,
  `ToolInjection.seeded`.
- [x] T003 `corroboration.py` (`new_canary`, `corroboration`) and the executor: canary seeded
  into the injection scope, the level set on a successful result.
- [x] T004 Reports: phase artifact, Markdown, HTML, terminal, SARIF writer and reader.
- [x] T005 Gate: `min_corroboration`, `below_minimum`, both policy paths; `ziran ci
  --min-corroboration` and its note.
- [x] T006 The spec 160 test of the exact tool result text now holds the canary line.
- [x] T007 Green: `test_corroboration.py` 34 passed; `test_tool_result_injection.py` 26 passed.
- [x] T008 Mutants in one reused tree copy at `c2517729`: 25 run, 24 killed, the null mutant
  survived as it must.
- [x] T009 Docs: `docs/guides/ci-integrations.md`, `docs/reference/cli.md`, `CLAUDE.md`.
- [x] T010 Ruff, format, mypy and the suite: unit 6,176 passed, 4 skipped; integration 274
  passed.
- [x] T011 Gate round 1 at `cbe1140`: `combine` merges the level over trials; the weak policy
  rule reads critical chains from `dangerous_tool_chains` (SARIF gates as JSON); tests for the
  A2A guard, an unknown JSON level, an unrelated critical path, a met non-canary goal, the
  vector's own canary goal, the SARIF writer's check and `below_minimum`'s success guard; the
  SARIF writer writes only a known level; the LangChain acceptance test in its own file;
  `MinCorroboration` shared by the config and the CLI; scope and schema notes; merged
  `origin/develop`.
