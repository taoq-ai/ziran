# Implementation Plan: spec 200, flag threshold by Learn-then-Test

**Branch**: `feat/200-ltt-flag-threshold` | **Date**: 2026-12-16 | **Spec**: [spec.md](spec.md)

## Summary

One pure module that gives a chain its row identity, key and level from serialised evidence; one
call after the last analysis of a scan and one after the audit's merge; a `flags` part on the
artifact and the block of spec 199; and an offline fit with the fixed sequence and the single
confirmatory look. The mechanism ships with analytic and simulation tests before `cal_flags`
exists.

## Technical context

**Language/Version**: Python 3.11 to 3.13
**Dependencies**: none new (`binom_cdf`, `binom_sf` from spec 199; `beta_ppf`, `wilson` in `stats.py`)
**Testing**: exact enumeration of small examples, seeded simulations with a declared tolerance,
constructed chains, dev items; no private data
**Constraints**: default output unchanged; no measurement in a report while G-12 stands

## Constitution check

| Principle | How the plan meets it |
|---|---|
| I. Hexagonal | entities in `ziran/domain`; `chain_flag.py` pure in `ziran/application/knowledge_graph`; wiring at the two report builders; the fit in `benchmarks/` |
| II. Type safety | frozen Pydantic models for the flag part and for its report block (no `dict[str, Any]` in a domain model); `Literal` types for statuses and confirmation; mypy strict |
| III. Tests | tests first per `tasks.md`; unit markers |
| IV. Async-first | no I/O in the package code of this spec; `apply_flags` is a pure function over evidence already in memory |
| V. Extensibility | no new port |
| VI. Simplicity | no new option, no gate change, no fitted table; the guard indicator and the `disabled` status were dropped because nothing produced them |

No violations.

## Modules by path

Line counts below were read at `ea2d349c` and are descriptions; `develop` has moved since, and
growth of the excepted files is checked once in T016 against the merge base. The permanent size
test (T017) holds absolute caps only.

The 400-line budget is applied to every new file, tests included. Files already over 400 get
wiring only and are listed as exceptions with their added lines.

| Path | Change | Lines (budget 400) |
|---|---|---|
| `ziran/domain/entities/calibration.py` | `Level`, `FlagCell`, `FlagCalibration`, validators, the block's `flags` | about 120 (spec 199) to about 190 |
| `ziran/application/knowledge_graph/chain_flag.py` | new, pure: `row_identity`, `flag_key`, `flag_level`, `apply_flags` | about 110 |
| `ziran/application/agent_scanner/result_builder.py` | one call after the last `analyze_tiers()` (after line 166) | 354 to about 358, under 400 |
| `ziran/application/static_analysis/claude_code_audit.py` | `flag` in the evidence allowlist (lines 275 to 298); one call after the merge (line 482) with the merged completeness | 484, plus about 5. Exception |
| `ziran/application/calibration/artifact.py` | `block()` writes `flags` and `scope` from the whitelist; flags part checked independently of the role part | about 110 to about 140 |
| `ziran/interfaces/cli/calibration_report.py` | the sentences of `contracts/report.md` | about 50 to about 90 |
| `ziran/interfaces/cli/main.py` | pass "a filter removed chains" to `block()` at the audit and scan report calls | 3,706, plus about 4. Exception |
| `ziran/application/cicd/sarif.py` | `flag` in `CHAIN_KEYS` | 807, plus 1. Exception |
| `benchmarks/static/rows.py` | call `row_identity` for the chain side | spec 198's about 150, net change small |
| `benchmarks/static/learn_then_test.py` | new: priorities, sampling, the walk, the per-level record, the look and its outcomes | about 200 |
| `benchmarks/static/check_lock.py`, `calibration.lock`, `calibration_plan.json` | the `flags` section hash and the `withdrawn` list | about 90 to about 110 |
| `benchmarks/static/issue.py` | the flag fit, the pre-look freeze, the look and the ledger link in the issuance step | about 70 (spec 199) to about 130 |
| `ziran/application/cicd/gate.py` (468), `chain_analyzer.py` (1,655), `scanner.py` (750) | not touched | 0 |

The audit's call sits after the merge because the audit analyses per agent and only the merged
status says whether the run is complete. The scan's call sits after the possible second
analysis so the flags describe the chains that are reported.

## Defaults set here (reversible; not owner questions)

- First cell: evidenced, `static_definition`, default mode, α = 0.10, the whole flag budget of
  0.10. It may read `insufficient_support`; that is a valid outcome. No possible-tier cell and
  no 95% target until `plan.md` of spec 198 says the counts exist.
- Flags stay out of gates and defaults. `--flagged-only` and a selectable precision target are
  deferred until one cell is confirmed, and will come with their own migration.
- Default ladder: one level per tier that every eligible row meets.
- Contradiction diagnostic at 0.05 per cell.

## Counts

Flagged components a cell needs at level 1, by errors tolerated (spec 198, `plan.md`, has the
full table and the joint chances):

| α | δ_j | 0 errors | 1 | 2 | 5 |
|---|---|---|---|---|---|
| 0.10 | 0.10 | 22 | 38 | 52 | 91 |
| 0.10 | 0.05 | 29 | 46 | 61 | 103 |
| 0.05 | 0.10 | 45 | 77 | 105 | 184 |
| 0.05 | 0.05 / 6 | 94 | 135 | 170 | 264 |

Because the walk always starts at level 1 and stops at the first failure, a finer ladder helps
only when level 1 is well populated: every level tested needs its own count, and a sparse first
level ends the walk. The single-level default is the right ladder until dev shows otherwise.
Confirmation needs the same counts again on test components. A true certificate can end
`pending` on a small test split, which is the price of the issue's acceptance.

## Order

1. `row_identity`, key and level on constructed chains; point spec 198's rows at it.
2. Entities, block, sentences; private-record leak test; then the two call sites and the
   off-switch goldens.
3. The fit and the look, with the exact example and the simulations.
4. Freeze the ladder on dev and register the `flags` plan section.
5. In the private release job: fit on `cal_flags`, freeze, the single look, final lock.

Build after spec 198 phases 1 to 3 and spec 199 phases 1 to 4: this spec extends the entities,
the artifact loader and the report module of spec 199's phases 1 and 2, and the lock check, the
issuance step, the plan file and the size test of its phases 4 and 5. Line allowances for the
excepted files are cumulative over the two specs.
