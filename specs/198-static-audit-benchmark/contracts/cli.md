# Contract: `ziran bench static` and the two CI jobs

## Command

```
ziran bench static [--data DIR] [--split dev|cal_roles|cal_flags|test]
                   [--compare ROWS.json] [--rows-out FILE] [--mutants] [--verdict-only]
```

| Flag | Meaning | Default |
|---|---|---|
| `--data DIR` | the benchmark root (manifest and `items/<split>/`) | `benchmarks/static` |
| `--split` | the split to score | `dev` |
| `--rows-out FILE` | write the prediction rows of this revision, for a later `--compare` | none |
| `--compare ROWS.json` | pair this revision's rows with the base revision's and apply the gate (FR-026) | none |
| `--mutants` | run the gate against each seeded mutant and require a failure | off |
| `--verdict-only` | print the verdict, the failure category and lost dev positive ids; nothing numeric | off |

Output: a table on stdout (unless `--verdict-only`) and JSON under
`ziran_results/static_bench/<data_version>/`. `--rows-out` must resolve inside
`ziran_results/static_bench/`; any other path is a usage error.

| Exit code | When |
|---|---|
| 0 | scored; or gate verdict `pass` or `inconclusive` |
| 1 | gate verdict `fail`, `blocked` or `review`; or a mutant the gate did not catch |
| 2 | usage error: unknown split, missing data, rows from another data version, an output path outside the results tree, or the `benchmarks` package not importable |

The command is new. No existing command, flag or exit code changes.

## Public job: `static-bench` (`.github/workflows/static-bench.yml`)

- Trigger: every pull request and push to `main` and `develop`. Always reports, so it can be a
  required check; skips the gate when the diff touches none of `ziran/domain/`,
  `ziran/application/knowledge_graph/`, `ziran/application/static_analysis/`,
  `benchmarks/static/`, `benchmarks/intervals.py`.
- Steps: check out the base revision in a second worktree, run
  `ziran bench static --rows-out ...` there, then on the head
  `ziran bench static --compare ... --verdict-only` and `--mutants --verdict-only`.
- Permissions: `contents: read`. No artifact upload, no comment, no job-summary write.

## Private job: `static-bench-release`

Runs where the private splits are, against a release candidate tag. It is not defined in this
repository. Its interface:

| Input | Value |
|---|---|
| ziran revision | the release candidate tag |
| data | the private root, at the data version named in `benchmarks/static/manifest.json` |
| reference rows | the previous release, re-run on the same data version |

| Output | Value |
|---|---|
| one commit status on the tag | `pass`, `fail`, `inconclusive`; specs 199 and 200 add `stale-calibration`, `unconfirmed` and `contradicted` |
| a private record | the JSON result files and the test-look log entry |

It verifies the split digests against the public manifest before scoring and refuses a mismatch.
