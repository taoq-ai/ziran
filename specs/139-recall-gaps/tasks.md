# Tasks: the recall gaps the miss map ranks

Base: `origin/develop` at `2334c1a`. Branch `feat/139-recall-gaps`. Test first.

- [x] T001 Tests for fixes 1, 2, 3, 5 and 6 in `tests/unit/test_recall_gaps.py`, run red: 39 failed, 10 passed.
- [x] T002 Fix 1: `disallowed_tools` on the entity, `disallowedTools` in the loader, the built-in set in
  `agent_chains`; a skill's `"*"` still gives no chain.
- [x] T003 Fixes 2, 3 and 6 in `role_typing.tool_roles`; fix 5 and `powershell` in `tool_aliases`.
- [x] T004 Old-contract tests of spec 099 changes 2 and 4, the alias regressions and the probe parity updated;
  `test_recall_gaps.py` green (49 passed).
- [x] T005 Mutants of the new guards in a tree copy: 8 of 8 killed (the eighth after one more test).
- [x] T006 Interfaces against `ba91d65`: no diff under `hybrid/`, in `chain_patterns.yaml` or
  `chain_analyzer.py`; `TYPED_VULNERABILITY_TYPES` and the CC001 message shape unchanged.
- [x] T007 Docs: `concepts/tool-chains.md`, `reference/cli.md`, `migration/evidence-rule.md`.
- [x] T008 Ruff, format, strict mypy and the whole suite at `ec96c1c`: clean; 6,172 passed, 4 skipped.
- [x] T009 Dev check in ziran-paper (`study/scripts/g13_dev_prejudge.py`, no model call): `ba91d65` reproduces the
  frozen v2.1 typed audit's flag on all 400 dev items, `2334c1a` equals `ba91d65`, and candidate `ec96c1c` is
  logged in `docs/G13-DEV-LOG.md` with the dev prediction.
