# Implementation Plan: spec 198, static-audit benchmark

**Branch**: `feat/198-static-audit-benchmark` | **Date**: 2026-12-16 | **Spec**: [spec.md](spec.md)

## Summary

A benchmark package under `benchmarks/static/` (schema, linkage and splits, replay, scoring
rows, summaries, gate) with its own command line, and one public workflow. The harness reuses
`analyze_tiers()`, `wilson` and the ignored results tree. Nothing under `ziran/` changes. Labelling runs beside the code and is not a code task.

## Technical context

**Language/Version**: Python 3.11 to 3.13
**Dependencies**: none new (Pydantic; `hashlib`, `json`, `random`, `math`, `logging`)
**Storage**: JSON items; results under the git-ignored `ziran_results/static_bench/`
**Testing**: pytest unit tests on constructed and dev items; no private data in any test
**Constraints**: no numeric library; no rate in a CI log while G-12 stands

## Constitution check

| Principle | How the plan meets it |
|---|---|
| I. Hexagonal | nothing under `ziran/` changes; the harness is outside the package and imports it inward only |
| II. Type safety | frozen Pydantic models for items, labels, rows and the manifest; `Literal` types for every state; the harness is type-annotated. Raw graph state and tool records stay `dict[str, Any]` because they are serialised replay input validated by `import_state` and `ToolInventory`, not domain data |
| III. Tests | every code task has a failing test first; unit markers; no private data in a test |
| IV. Async-first | no network I/O; file reads happen in a script entry point |
| V. Extensibility | no new adapter, vector or detector |
| VI. Simplicity | no new dependency; one module per concern; no operator-facing feature beyond the issue |

No violations.

## Modules by path

The enforced guard (`tests/unit/application/test_scanner_size.py`) covers
`ziran/application/agent_scanner/` only. The 400-line budget is applied to every new file here,
tests included, and T024 checks the actual lengths as absolute caps.

| Path | Change | Lines (budget 400) |
|---|---|---|
| `benchmarks/static/__init__.py` | new, empty | 0 |
| `benchmarks/static/schema.py` | new: the models of `data-model.md` and their validators | about 220 |
| `benchmarks/static/linkage.py` | new: linkage graph, freeze, component ids, quarantine | about 130 |
| `benchmarks/static/splits.py` | new: placement order, bands, hubs, leak checks | about 120 |
| `benchmarks/static/replay.py` | new: `Replay` to a fresh graph, with the load failures of FR-002 | about 80 |
| `benchmarks/static/rows.py` | new: `scoring_rows`, owner recovery, collapse, uncovered kinds | about 150 |
| `benchmarks/static/evaluate.py` | new: candidate universe, truth, the formulas of FR-024, summaries | about 220 |
| `benchmarks/static/regression.py` | new: paired comparison, verdict precedence, mutants | about 180 |
| `benchmarks/static/agreement.py` | new: raw agreement, Cohen's kappa, prevalence, the freeze rule of FR-010 | about 80 |
| `benchmarks/static/ledger.py` | new: the look ledger, the rows digest, carry-over and reserve bookkeeping (FR-019) | about 120 |
| `benchmarks/intervals.py` | new: component Bayesian bootstrap, pooled and component-mean ratios | about 80 |
| `benchmarks/static/rubric.md`, `README.md`, `manifest.json`, `linkage.json`, `providers.json`, `accepted_changes.json`, `items/dev/`, `items/challenge/` | new: data | data |
| `benchmarks/detection_regression.py` | `--intervals`, off by default: Wilson intervals for precision, recall and FPR | 328 to about 345 |
| `benchmarks/static/__main__.py` | new: the command line of `contracts/cli.md`, with the `--verdict-only` logging and exception handling | about 90 |
| `ziran/interfaces/cli/*` | not touched: no `ziran` module imports `benchmarks` | 0 |
| `.github/workflows/static-bench.yml` | new, per `contracts/cli.md` | config |
| `benchmarks/README.md` | the command and its flags, beside the other benchmark scripts | docs |
| `benchmarks/chain_flows.py`, `ziran/application/knowledge_graph/*`, `ziran/application/agent_scanner/scanner.py` (750) | not touched | 0 |

No spec index exists outside `specs/`, so no docs line is added for the spec itself.

## Defaults set here (reversible; not owner questions)

- Gate margin 0.02 and mass 0.95; minimum 10 components for a comparison and 30 for an
  interval; Jaccard 0.8; hub share 5%; three items per component; agreement audit 20%; kappa
  floor 0.6.
- Predeclared gate cells: evidenced and union tiers, default and typed mode, per input family
  that has dev items. The heuristic runs only on cells with at least ten components.

## Sample sizes

The unit of independent evidence is the component. Exact binomial counts (checked by direct
summation in round 2 and again by the reviewer): flagged components needed to certify an error
rate below α at confidence 1 − δ when e errors are seen.

| α | δ | e = 0 | e = 1 | e = 2 | e = 5 |
|---|---|---|---|---|---|
| 0.20 | 0.10 | 11 | 18 | 25 | 45 |
| 0.10 | 0.10 | 22 | 38 | 52 | 91 |
| 0.10 | 0.05 | 29 | 46 | 61 | 103 |
| 0.05 | 0.10 | 45 | 77 | 105 | 184 |
| 0.05 | 0.05 | 59 | 93 | 124 | 208 |
| 0.05 | 0.05 / 6 | 94 | 135 | 170 | 264 |
| 0.01 | 0.05 | 299 | 473 | 628 | 1,049 |

Chance that one fixed-level test passes: at α = 0.10, δ = 0.10 and a true error of 4%, 46% with
45 flagged components, 79% with 100, 98% with 190. At α = 0.05 and a true error of 2%, with 190:
82% at δ = 0.10 and about 67% at δ = 0.05. A claim needs calibration and confirmation both to
pass (spec 200), so the joint chance is roughly the product: 62% at 100 and 100, 96% at 190 and
190 for the 90% cell; about 45% at 190 and 190 for a 95% cell at δ = 0.05.

Two frames are sized separately.

Agent systems (for spec 200), assuming a flagged endpoint row in six of ten systems:

| Stage | dev | cal_flags | test | reserve | Flagged per private split | What it supports |
|---|---|---|---|---|---|---|
| 1: the issue's 150 systems, about 100 components | 30 | 30 | 30 | 10 | about 18 | the dev gate and descriptions; spec 200 reads `insufficient_support` |
| 2: one 90% cell, one ladder level | 60 | 170 | 170 | 170 | about 100 | certify and confirm with a joint chance near 62% at a true error of 4% |
| 2b: the same cell with comfort | 60 | 320 | 320 | 320 | about 190 | joint chance near 96% |

The reserve is one test split (owner's decision, ADR 0003, rule 7), re-sized after the pilot.
It funds one further flag look per data version. A release needs it only when its rows digest
differs from the confirmed look (FR-019); a release that leaves the digest unchanged carries the
confirmation over. From the second row-changing release the cell reads `untested`, with flags
shown and no claim, until the next data version.

Every extra ladder level and every extra cell needs its own starting count. A 95% cell roughly
doubles stage 2b. A 99% cell is not planned.

Providers (for spec 199), a separate uniform draw from the provider frame, three random
bindings each:

| Panel | Providers | Why |
|---|---|---|
| cal_roles | 300 provider-only components | the rarest role needs 72 components with a holder in the panel at zero misses and 110 with one (α = 0.05, share 0.025) |
| test | 150 provider-only components | the representative miss-rate diagnostic per role |
| reserve | 150 provider-only components | one further role test report, the size of the test panel, so the role reserve matches the flag reserve: one further look each |

One provider votes per component, so the unit here is the provider-only component. After the
role reserve is used, a release that changes the roles digest has its role test report marked
`untested` until the next data version.

Estimated labelling cost: 20 to 40 minutes per system and 3 to 5 minutes per binding, per
labeller. Both are guesses until the pilot. For stage 2 with the reserve included: about 510
private system components (`cal_flags`, `test`, `reserve`), near 610 systems at 1.2 systems per
component, by two labellers, is roughly 400 to 800 hours; 600 provider components (300, 150,
150) of three bindings each, by two labellers, is roughly 180 to 300 hours. The reserve is a
third of the system figure (170 of 510) and a quarter of the provider figure (150 of 600). Dev (60 components) is model-assisted and not in these hours.

## Order

1. Schema, replay and scoring rows, on constructed items. These fix the identity specs 199 and
   200 rely on.
2. Linkage, placement and leak tests.
3. Summaries, intervals, gate, mutant fixtures, CLI, output-boundary tests, workflow.
4. Build the frames and exclusions, build the linkage graph over them, set the bands and the
   draw rules, and freeze all of it together. Publish the digest.
5. Pilot on dev material and a separate pilot draw. Its feedback may change the rubric, never
   a private draw.
6. Draw the private samples from the frozen linkage, annotate, report agreement, publish the
   split digests and the dataset card as `static-1.0`.

Steps 1 to 3 need no private data.
