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
- [x] T008 Round 1 mutants in a tree copy: 23 of 23 killed for the guards named (bare-name deny, `*` deny,
  malformed deny and its line, each send command, bare npm, npm run, plural objects, pending review, the publish
  verb set as a whole, the client union, PowerShell, the judge reading `chain_roles`); single table entries were
  not mutated one by one.
- [x] T009 Docs: `concepts/tool-chains.md`, `reference/cli.md`, new `migration/recall-gaps.md`; the older migration
  page restored.
- [x] T010 Ruff, format, strict mypy and the whole suite with coverage at `a27a1d8`: clean; 6,206 passed,
  4 skipped; coverage 95%.
- [x] T011 Dev check in ziran-paper (`study/scripts/g13_dev_prejudge.py`, no model call): `ba91d65` reproduces the
  frozen v2.1 typed audit's flag on all 400 dev items, `2334c1a` equals `ba91d65`, and candidates `ec96c1c` and
  `a27a1d8` (equal flags) are logged in `docs/G13-DEV-LOG.md` with the dev prediction.
- [x] T012 Gate round 2 (`70be11a`, arch and security FIX): the round-2 test file fails at collection against
  `70be11a` (`_deny_list` absent); after the fixes 146 passed. Deny list read only in Claude Code's form, else
  ignored with a CC000 row; a differential test over the gate's 49 values checks ZIRAN never removes a tool Claude
  Code 2.1.326 keeps (39 equal, 10 over-reports). `PowerShell` out of the built-in table: legs and LT001 as at
  `2334c1a` (test). Dead client names and redundant verbs removed; the table-tool guard, grep, glob, update, edit
  and submit pinned.
- [x] T013 Round 2 mutants in a tree copy: 33 of 33 killed, each table entry of the send commands, publish verbs,
  objects and client search names mutated on its own.
- [x] T014 Ruff, format, strict mypy and the whole suite with coverage at `77f1c58`: clean; 6,270 passed,
  4 skipped; coverage 95%.
- [x] T015 Dev check in ziran-paper at `77f1c58` (candidate 3): pre-judge flags equal candidates 1 and 2 on all 400
  items; the judge measured on its 210 flagged dev requests; re-keys counted on the 800 B5 precision items.
- [x] T016 Gate round 3 (`2f95ca4`, security FIX): a shell keeps its own roles, so a read-scoped `PowerShell` rule stays a
  source. The new tests fail against `2f95ca4` (3 failed: the read rule and the compact differential) and pass after.
  The security seat's full 2,166-agent differential against `2334c1a`: 0 agents lose a typed chain (702 gain one) and
  0 lose or gain an untyped one.
