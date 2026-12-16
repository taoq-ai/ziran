# Implementation Plan: spec 198, static-audit benchmark

**Branch**: `feat/198-static-audit-benchmark` | **Date**: 2026-12-16 | **Spec**: [spec.md](spec.md)

## Summary

A benchmark package under `benchmarks/static/` (schema, splits, scoring, gate), one thin CLI
command, one public workflow. The harness reuses `analyze_tiers()`, `chain_scope`, `wilson` and
the existing ignored results tree. Nothing under `ziran/application/knowledge_graph` changes.
Labelling runs beside the code and is not a code task.

## Technical context

**Language/Version**: Python 3.11 to 3.13
**Dependencies**: none new (Pydantic; `hashlib`, `json`, `random`, `math` from the standard library)
**Storage**: JSON items; results under the git-ignored `ziran_results/static_bench/`
**Testing**: pytest unit tests on synthetic and dev items; no private data in any test
**Constraints**: no numeric library; no rate in a CI log while G-12 stands

## Modules by path

| Path | Change | Lines (budget 400) |
|---|---|---|
| `benchmarks/static/__init__.py` | new, empty | 0 |
| `benchmarks/static/schema.py` | new: `Item`, `ToolLabel`, `FlowLabel`, `Provenance`, `Manifest`; frozen, `extra="forbid"` | about 150 |
| `benchmarks/static/splits.py` | new: components, hash bands, hubs, leak checks | about 130 |
| `benchmarks/static/evaluate.py` | new: load an item into a graph, analyse both modes, match by scoped endpoints, summaries | about 250 |
| `benchmarks/static/regression.py` | new: paired comparison, gate verdict, mutants | about 180 |
| `benchmarks/intervals.py` | new: component Bayesian bootstrap, interval formatting | about 60 |
| `benchmarks/static/rubric.md`, `README.md`, `manifest.json`, `accepted_changes.json`, `items/dev/*.json` | new: rubric, dataset card, hashes and bands, reviewed losses, public dev items | data |
| `benchmarks/detection_regression.py` | print Wilson intervals beside existing metrics | 328 to about 340 |
| `ziran/interfaces/cli/bench.py` | new: `ziran bench static`; imports `benchmarks.static` lazily and exits 2 with a message when it is not importable (a wheel install) | about 70 |
| `ziran/interfaces/cli/main.py` | one `cli.add_command` in `_register_extra_commands` | 3706, plus 2 (no guard on this file) |
| `.github/workflows/static-bench.yml` | new: dev gate, always-run with a path skip, as `detection-accuracy.yml` | config |
| `docs/reference/cli.md` | the command and its flags | docs |
| `benchmarks/chain_flows.py` | not touched (278) | 0 |
| `ziran/application/agent_scanner/scanner.py` | not touched (750 of 750) | 0 |

No file under `ziran/application/agent_scanner/`, where the size guard runs, is touched. No spec
index exists outside `specs/`, so no docs line is added for the spec itself.

## Sample sizes

The unit of independent evidence is the component. Exact binomial counts, computed in this round
with the standard library: the number of components with a flagged chain needed to certify an
error rate below α at confidence 1 − δ when e errors are seen.

| α | δ | e = 0 | e = 1 | e = 2 | e = 5 |
|---|---|---|---|---|---|
| 0.20 | 0.10 | 11 | 18 | 25 | 45 |
| 0.10 | 0.10 | 22 | 38 | 52 | 91 |
| 0.10 | 0.05 | 29 | 46 | 61 | 103 |
| 0.05 | 0.10 | 45 | 77 | 105 | 184 |
| 0.05 | 0.05 | 59 | 93 | 124 | 208 |
| 0.05 | 0.05 / 6 | 94 | 135 | 170 | 264 |
| 0.01 | 0.05 | 299 | 473 | 628 | 1,049 |

Chance of passing when the truth is comfortably inside the target: at α = 0.10, δ = 0.10 and a
true error of 4%, 46% with 45 components, 79% with 100, 98% with 190. At α = 0.05, δ = 0.10 and
a true error of 2%, 40% with 100, 82% with 190, 92% with 300. The zero-error column is a floor,
not a plan.

- Stage 1, the issue's 150 systems (about 100 components): the regression gate, descriptive
  intervals, and at best a 90% bound that tolerates no calibration error. Bands: dev 30,
  cal_roles 10, cal_flags 30, test 30.
- Stage 2, one cell at 90% (α = 0.10, δ = 0.10): about 100 flagged components in `cal_flags`
  and the same in `test` (spec 200 requires the test split to confirm). With a flag in roughly
  six of ten systems, about 170 components in each, 60 in dev: about 400 components, 450 to 550
  labelled systems. Estimated at 20 to 40 minutes per item per labeller.
- A 95% cell roughly doubles stage 2. A 99% cell needs more than a thousand components. Neither
  is planned.
- Tool labels for spec 199: a role needs provider clusters in which a tool truly holds it. 300
  calibration providers with at most three sampled tools each is the target. A rare role is
  never filled by keyword pre-screening (FR-015).

## Order

1. Schema, rubric, split code and leak tests on synthetic items.
2. Harness and summaries on the existing 30 dev agents converted to items.
3. Gate, mutants, CLI, output-boundary tests, workflow.
4. Labelling: tool labels first (cheap, and they unblock spec 199), then agent systems.
5. Freeze data version `static-1.0`; publish manifest hashes and the dataset card.

Steps 1 to 3 need no private data.
