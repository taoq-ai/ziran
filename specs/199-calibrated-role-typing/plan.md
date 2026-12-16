# Implementation Plan: spec 199, calibrated role typing

**Branch**: `feat/199-calibrated-role-typing` | **Date**: 2026-12-16 | **Spec**: [spec.md](spec.md)

## Summary

A frozen artifact model, a pure score function, the shared input-family mapping, an option on
`scan` and `audit` that loads the artifact, and a whitelisted block in the reports. The fit, the
lock check and the labelling queue live in `benchmarks/`. The seam for added roles is one new
fact source and one hook in the typed search, exercised only by injected scores. The mechanism
ships with analytic and simulation tests before real labels exist.

## Technical context

**Language/Version**: Python 3.11 to 3.13
**Dependencies**: none new (`hashlib`, `math`; Pydantic)
**Testing**: analytic boundaries, seeded simulations with a declared tolerance, golden parity
suites; no private data
**Constraints**: default output unchanged; no measurement in a report while G-12 stands; no
model call

## Constitution check

| Principle | How the plan meets it |
|---|---|
| I. Hexagonal | entities in `ziran/domain`; scoring pure in `ziran/domain`; loader, hash and family mapping in `ziran/application/calibration`; the option in `ziran/interfaces/cli`. The in-process framework set moves inward from the CLI to the application layer. `hashed_paths` reads files by path and imports nothing |
| II. Type safety | frozen Pydantic models for the artifact and for every part of the report block (no `dict[str, Any]` in a domain model); `Literal` types for statuses; mypy strict |
| III. Tests | tests first per `tasks.md`; unit markers; one integration-marked trace test |
| IV. Async-first | no network I/O and no model call. The artifact and the hashed sources are read synchronously once, at the CLI entry, as `load_operator_config` is today |
| V. Extensibility | no new port; one new fact source inside the existing evidence types |
| VI. Simplicity | no new dependency. One recorded exception: the seam for added roles (FR-015 to FR-018, about 30 lines) has no producer in this release. It is kept because issue #666 item 5 asks that near-threshold roles reach the possible tier, and the fact source and reason are the contract a later profile must meet |

No violations; one justified exception under VI.

## Modules by path

Line counts below were read at `ea2d349c`. `develop` has moved since (spec 184), so they are
descriptions. Growth of the excepted files is checked once, in T021, against the merge base
with `develop`; the permanent size test (T022) holds absolute caps only.
The in-process framework set leaves `main.py` for `family.py`, which offsets part of the lines
`main.py` gains.

The enforced guard covers `ziran/application/agent_scanner/` only. The 400-line budget is
applied to every new file, tests included. Files that are already over 400 get wiring only, and
each is listed as an exception with its added lines; logic goes into the small new modules.

| Path | Change | Lines (budget 400) |
|---|---|---|
| `ziran/domain/entities/calibration.py` | new: the models and validators of `data-model.md` | about 120 |
| `ziran/domain/role_calibration.py` | new, pure: `role_scores` (over final resolved proofs), `added_roles` | about 60 |
| `ziran/application/calibration/__init__.py`, `artifact.py` | new: `code_hash`, `load_artifact`, `block` | about 110 |
| `ziran/application/calibration/family.py` | new: `input_family` (FR-019), the in-process framework set moved from `main.py`, `hashed_paths` with its AST import-closure walk, entry-point table and add-list (FR-022) | about 110 |
| `ziran/application/stats.py` | `binom_cdf`, `binom_sf` on the existing `_ibeta` | 175 to about 200 |
| `ziran/domain/tool_summary.py` | `"calibrated"` in `EvidenceSource` | 250 to 251 |
| `ziran/domain/entities/chain_fact.py` | `"calibrated"`, `calibrated_role`, one branch in `_reason` | 107 to about 111 |
| `ziran/application/knowledge_graph/chain_evidence.py` | `calibrated_proofs(graph, scope, tool, final)`: calls `added_roles` with the roles an override or code rule removed; `resolve_roles` itself is unchanged | 336 to about 356 |
| `ziran/application/knowledge_graph/graph.py` | two attributes | 925, plus 2. Exception |
| `ziran/application/knowledge_graph/chain_analyzer.py` | `_find_typed_chains` reads `calibrated_proofs` for its own role map; the shared scopes are not changed | 1,655, plus about 6. Exception |
| `ziran/interfaces/cli/calibration_options.py` | new: the `--calibration FILE` option, the loader call, setting the graph attributes and the family | about 60 |
| `ziran/interfaces/cli/calibration_report.py` | new: the text lines of the contract | about 50 |
| `ziran/interfaces/cli/main.py` | the option on `scan` and `audit`; one call each into `calibration_options`; pass the block to the report, JSON and SARIF calls of the audit (lines 1850 to 2023) | 3,706, plus about 12. Exception |
| `ziran/application/static_analysis/claude_code_audit.py` | accept the artifact and set it on each agent's graph beside `operator_config_valid` (line 191) | 484, plus 3. Exception |
| `ziran/domain/entities/phase.py` | the `calibration` field with `exclude_if` (Pydantic) | 378 to about 382, under 400 with 18 lines left |
| `ziran/application/static_analysis/analyzer.py` | the `calibration` field on the dataclass, default `None`; the audit's JSON writer in `main.py` omits the key when it is unset | 302 to about 305 |
| `ziran/interfaces/cli/reports.py` | one call into `calibration_report` | 1,049, plus 2. Exception |
| `ziran/application/cicd/sarif.py` | the run property out, and kept by `campaign_from_sarif` | 807, plus about 6. Exception |
| `benchmarks/static/role_calibration.py` | new: priorities, sampling, `pac_index`, `fit_roles`, the sensitivity fit, the test-panel report | about 200 |
| `benchmarks/static/check_lock.py`, `calibration.lock`, `calibration_plan.json` | new: the verification, the lock writer (`--write`), the plan | about 90 |
| `benchmarks/static/issue.py` | new: the issuance step (validate frozen inputs, fit roles, write artifact, write lock) | about 70 |
| `benchmarks/static/ledger.py` | the roles digest, the role carry-over and the role reserve bookkeeping (T017), added to spec 198's module | about 120 (spec 198) to about 170 |
| `benchmarks/label_queue.py` | new | about 110 |
| `ziran/application/hybrid/*`, `ziran/application/agent_scanner/scanner.py` (750) | not touched | 0 |

## Defaults set here (reversible; not owner questions)

- Profile `rules` only. α_r = 0.05 for each role. Typing budget 0.10, split equally.
- No relaxation of a target after calibration data is seen; an abstention is not a claim.
- Queue margin 0.1 around a threshold; three tools per provider; one fifth random.

## How many providers

Providers with a true holder in their panel, per role, at the default share (δ_r = 0.025), by
misses tolerated:

| α_r | 0 misses | 1 | 2 | 5 |
|---|---|---|---|---|
| 0.05 | 72 | 110 | 142 | 230 |
| 0.10 | 36 | 54 | 70 | 114 |
| 0.20 | 17 | 26 | 34 | 55 |

The 300 calibration providers of spec 198 are sized so the rarest role has about 110 providers
with a holder in a panel of three. If it falls short the role reads `insufficient_support`. It
is not filled by keyword pre-screening, and the panel is not enlarged after labels are read.

## Order

1. Family mapping, entities, `binom_cdf` and `binom_sf`, score function.
2. Artifact loader, the option, the block, the report lines, the identity goldens.
3. The seam (`calibrated` source, `calibrated_proofs`, the typed-search hook) with injected
   scores.
4. Fit, sensitivity fit, test-panel report, lock check and writer, labelling queue.
5. Register the `typing` plan section; first artifact when the `cal_roles` panel is labelled.
   It stays under `ziran_results/calibration/`.

Build after spec 198 phases 1 to 3 (rows, linkage, and the workflow that T018 adds a step to),
and before spec 200, which extends the artifact, the lock check, the issuance step, the plan and
the size test of this spec.
