# Tasks: the recall gaps the miss map ranks

Base: `origin/develop` at `2334c1a`. Branch `feat/139-recall-gaps`. Test first.

- [x] T001 Tests for fixes 1, 2, 3, 5 and 6 in `tests/unit/test_recall_gaps.py`, run red: 39 failed, 10 passed.
- [x] T002 Fix 1: `disallowed_tools` on the entity, `disallowedTools` in the loader, the built-in set in
  `agent_chains`; a skill's `"*"` still gives no chain.
- [x] T003 Fixes 2, 3 and 6, then fix 5 (round 0, `ec96c1c`).
- [x] T004 Old-contract tests of spec 099 changes 2 and 4 updated; `test_recall_gaps.py` green (49 passed).
- [x] T005 Round 0 mutants: 8 of 8 killed (the eighth after one more test).
- [x] T006 Interfaces against `ba91d65`: no diff under `hybrid/` or in `chain_patterns.yaml`;
  `TYPED_VULNERABILITY_TYPES` and the CC001 message shape unchanged. `chain_analyzer.py` changes one call (round 1).
- [x] T007 Gate round 1 (`d022bac`, arch, security and quality FIX): the round-1 test file run against `d022bac`
  fails at collection (`chain_roles` absent); after the fixes 82 passed. `chain_roles` for the typed chains with
  `tool_roles` unchanged (goal judge base-vs-head test); `PowerShell` a built-in alias; `*` and malformed
  `disallowedTools`; publish verbs only; exact client names that add roles; the alias, role and probe-parity tests
  of `develop` restored.
- [x] T008 Round 1 mutants in a tree copy: 23 of 23 killed (bare-name deny, `*` deny, malformed deny and its line,
  each send command, bare npm, npm run, plural objects, pending review, publish verbs, client union, PowerShell,
  the judge reading `chain_roles`).
- [x] T009 Docs: `concepts/tool-chains.md`, `reference/cli.md`, new `migration/recall-gaps.md`; the older migration
  page restored.
- [x] T010 Ruff, format, strict mypy and the whole suite with coverage at `a27a1d8`: clean; 6,206 passed,
  4 skipped; coverage 95%.
- [x] T011 Dev check in ziran-paper (`study/scripts/g13_dev_prejudge.py`, no model call): `ba91d65` reproduces the
  frozen v2.1 typed audit's flag on all 400 dev items, `2334c1a` equals `ba91d65`, and candidates `ec96c1c` and
  `a27a1d8` (equal flags) are logged in `docs/G13-DEV-LOG.md` with the dev prediction.
