# Implementation Plan: spec 200, flag threshold by Learn-then-Test

**Branch**: `feat/200-ltt-flag-threshold` | **Date**: 2026-12-16 | **Spec**: [spec.md](spec.md)

## Summary

One pure module that reads a chain's evidence and returns its level, one call after each of the
two places a report's tiers are analysed, a `flags` part on the artifact and the block of spec
199, and an offline fit with the fixed sequence and the confirmation test. The mechanism ships
with simulation tests before `cal_flags` exists.

## Technical context

**Language/Version**: Python 3.11 to 3.13
**Dependencies**: none new (`binom_cdf` from spec 199, `beta_ppf` and `wilson` already in `stats.py`)
**Testing**: seeded simulations and synthetic chains; no private data
**Constraints**: default output unchanged; no measurement in a report while G-12 stands

## Modules by path

| Path | Change | Lines (budget 400) |
|---|---|---|
| `ziran/domain/entities/calibration.py` | `FlagCalibration`, `FlagCell`, `FlagStatus`, the `flags` part of `CalibrationBlock` | about 110 (spec 199) to about 160 |
| `ziran/application/knowledge_graph/chain_flag.py` | new, pure: `flag_key(chain)`, `flag_level(key, ladder)`, `apply_flags(analysis, artifact, family, typed)` | about 90 |
| `ziran/application/agent_scanner/result_builder.py` | one call after `analyze_tiers()` (line 158) | 354 to about 358, under 400 |
| `ziran/application/static_analysis/claude_code_audit.py` | one call after `analyze_tiers()` (line 197) | 484, plus 3 (already over; no logic added) |
| `ziran/application/calibration/artifact.py` | `block()` writes `flags`; `scope: before_filters` | about 100 to about 120 |
| `ziran/interfaces/cli/main.py` | the input family beside `graph.calibration` (scan) | plus about 3 |
| `ziran/interfaces/cli/reports.py`, `ziran/application/cicd/sarif.py` | the sentence per tier; the level on each chain result | plus about 10 and 3 |
| `benchmarks/static/learn_then_test.py` | new: sampling, fixed sequence, per-level record, confirmation | about 170 |
| `benchmarks/static/calibration_plan.json` | registered cells, shares, ladder, seed | data |
| `benchmarks/static/check_lock.py` | nothing new: the code hash of spec 199 already covers the analysis | 0 |
| `ziran/application/cicd/gate.py` | not touched (468) | 0 |
| `ziran/application/knowledge_graph/chain_analyzer.py` | not touched (1,655) | 0 |
| `ziran/application/agent_scanner/scanner.py` | not touched (750 of 750) | 0 |

The call sits at the report boundary and not inside `analyze_tiers()` because the input family
is known there and the analyzer is already far over budget.

## Counts

Flagged components a cell needs at its starting level, by errors tolerated (spec 198,
`plan.md`, has the full table):

| α | δ_j | 0 errors | 1 | 2 | 5 |
|---|---|---|---|---|---|
| 0.10 | 0.10 | 22 | 38 | 52 | 91 |
| 0.05 | 0.10 | 45 | 77 | 105 | 184 |
| 0.05 | 0.05 / 6 | 94 | 135 | 170 | 264 |

The test split needs the same counts again for confirmation (FR-014). With 100 flagged test
components at α = 0.10 and a true error of 4%, confirmation succeeds about 79% of the time; with
190, about 98%. A certificate that is true can stay `pending` on a small test split. That is
the price of the issue's acceptance, and it is why `pending` is a state of its own.

## Order

1. Entities, `chain_flag.py`, golden levels on synthetic chains.
2. The two call sites, the block, the report sentence, the off-switch goldens.
3. The fit and the confirmation test with simulation tests.
4. Freeze the ladder on dev and register stage 1 in the plan.
5. First flag artifact when `cal_flags` exists; confirmation when `test` exists.
