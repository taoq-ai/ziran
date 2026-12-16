# Implementation Plan: spec 199, calibrated role typing

**Branch**: `feat/199-calibrated-role-typing` | **Date**: 2026-12-16 | **Spec**: [spec.md](spec.md)

## Summary

A frozen artifact model, a pure scoring and set function, one branch in `resolve_roles` and one
in `_reason`, an option that loads the artifact, and a block in the reports. The fit and the
labelling queue live in `benchmarks/`. The mechanism ships with simulation tests before real
labels exist, as spec 180 did for the per-tier harness.

## Technical context

**Language/Version**: Python 3.11 to 3.13
**Dependencies**: none new (`hashlib`, `math`; Pydantic)
**Testing**: seeded simulations, golden parity suites, no private data
**Constraints**: default output unchanged; no measurement in a report while G-12 stands

## Modules by path

| Path | Change | Lines (budget 400) |
|---|---|---|
| `ziran/domain/entities/calibration.py` | new: `CalibrationArtifact`, `RoleCalibration`, `RoleEntry`, `CalibrationBlock`, statuses; frozen, `extra="forbid"`, versioned | about 110 |
| `ziran/domain/role_calibration.py` | new, pure: `role_scores(summary, table, votes)`, `role_set(scores, thresholds, today)` | about 70 |
| `ziran/application/calibration/__init__.py`, `artifact.py` | new: `code_hash()`, `load_artifact(path, scanned_root)`, `applies(artifact)`, `block(artifact)` | about 100 |
| `ziran/application/stats.py` | `binom_cdf(k, n, p)`, exact sum with `math.comb` | 175 to about 190 |
| `ziran/domain/tool_summary.py` | `"calibrated"` in `EvidenceSource` | 250 to 251 |
| `ziran/domain/entities/chain_fact.py` | `"calibrated"` in `FactSource`, `calibrated_role` in `DemotionReason`, one branch in `_reason` | 107 to about 111 |
| `ziran/application/knowledge_graph/chain_evidence.py` | calibrated proofs at the end of the role loop in `resolve_roles`, read from `graph.calibration` | 336 to about 350 |
| `ziran/application/knowledge_graph/graph.py` | attribute `calibration = None` | plus 1 |
| `ziran/application/knowledge_graph/chain_analyzer.py` | pass `typed` to `resolve_roles` at its two call sites (lines 280 and 735), so FR-017 holds | 1,655, plus 2 (already over; no logic added) |
| `ziran/interfaces/cli/calibration_options.py` | new: the shared `--calibration FILE` option and its loader call | about 40 |
| `ziran/interfaces/cli/main.py` | the option on `scan`, `audit`, `ci`; set `graph.calibration` beside `trifecta_roles` (line 983) | 3,706, plus about 8 |
| `ziran/application/static_analysis/claude_code_audit.py` | pass the artifact to the graph beside `operator_config_valid` (line 191) | plus 2 |
| `ziran/domain/entities/phase.py`, `ziran/application/static_analysis/analyzer.py` | optional `calibration` field | 378 and 302, plus about 3 each |
| `ziran/interfaces/cli/reports.py`, `ziran/application/cicd/sarif.py` | the text lines and the run property | 1,049 and 807, plus about 12 and 4 (both already over; rendering goes through `artifact.block`) |
| `ziran/application/hybrid/role_votes.py`, `prompts/capability/v2.md` | new (phase 4): vote shares per role from repeated replies | about 80 |
| `benchmarks/static/role_calibration.py` | new: `pac_index`, `fit_roles`, the test-split report | about 150 |
| `benchmarks/static/check_lock.py`, `calibration.lock`, `calibration_plan.json` | new: the release check and its data | about 50 |
| `benchmarks/label_queue.py` | new | about 120 |
| `ziran/application/agent_scanner/scanner.py` | not touched (750 of 750) | 0 |
| `ziran/application/hybrid/jobs.py` | not touched (519, already over) | 0 |

`chain_evidence.py` stays under 400. No module under `agent_scanner/` is touched. The trace CLI
does not get the option in this spec: traces carry no typed search of their own.

## How many providers

Clusters with a true holder of the role, per role, at the default typing budget (δ_r = 0.025),
by misses seen:

| α_r | 0 misses | 1 | 2 | 5 |
|---|---|---|---|---|
| 0.05 | 72 | 110 | 142 | 230 |
| 0.10 | 36 | 54 | 70 | 114 |
| 0.20 | 17 | 26 | 34 | 55 |

`exec` and `high_impact` are the rare roles. The 300 calibration providers of spec 198 are
sized for about 110 positives in the rarest role. If it falls short the role is
`insufficient_support`; it is not filled by keyword pre-screening.

## Order

1. Entities, `binom_cdf`, scoring and set functions, simulation tests.
2. The seam in `resolve_roles` and `_reason`, the option, the block, parity goldens.
3. Fit, lock check, labelling queue.
4. The `hybrid` profile (its own pull request; needs the capability prompt v2).
5. First artifact when `cal_roles` exists; it stays under `ziran_results/calibration/`.
