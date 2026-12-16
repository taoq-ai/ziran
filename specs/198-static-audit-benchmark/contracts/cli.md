# Contract: `ziran bench static` and the two CI jobs

## Command

```
ziran bench static [--data DIR] [--split dev|challenge|cal_roles|cal_flags|test]
                   [--compare ROWS.json] [--rows-out FILE] [--mutants] [--verdict-only]
```

| Flag | Meaning | Default |
|---|---|---|
| `--data DIR` | the benchmark root (manifest, linkage, `items/<split>/`) | `benchmarks/static` |
| `--split` | the split to score | `dev` |
| `--rows-out FILE` | write this revision's scoring rows, with the manifest digest and row schema version | none |
| `--compare ROWS.json` | pair this revision's rows with another revision's and apply the gate (FR-028) | none |
| `--mutants` | run the gate against each seeded mutant and require `blocked` or `fail` | off |
| `--verdict-only` | print the verdict, the failure category and lost dev positive ids; nothing numeric; analysis logging above INFO; exception text replaced by its type | off |

`--rows-out` must resolve inside `ziran_results/static_bench/`.

| Exit code | When |
|---|---|
| 0 | scored; or verdict `pass`, `inconclusive` or `no_base` |
| 1 | verdict `blocked`, `fail` or `review`; or a mutant that was not caught |
| 2 | usage error: unknown split, missing data, a digest or row-schema mismatch, rows from another data version, an output path outside the results tree, or `benchmarks` not importable |

The command is new. No existing command, flag or exit code changes.

## Public job: `static-bench` (`.github/workflows/static-bench.yml`)

- Trigger: every pull request and push to `main` and `develop`. Always reports. Skips the gate
  when the diff touches none of `ziran/domain/`, `ziran/application/knowledge_graph/`,
  `ziran/application/static_analysis/`, `ziran/application/calibration/`,
  `ziran/application/stats.py`, `ziran/interfaces/cli/bench.py`, `benchmarks/static/`,
  `benchmarks/intervals.py`, `.github/workflows/static-bench.yml`.
- Steps:
  1. Check out the base revision in a second worktree.
  2. If the base has no `ziran bench static`, set `no_base` and skip step 3.
  3. In the base worktree: `ziran bench static --data <head>/benchmarks/static --rows-out … --verdict-only`.
  4. On the head: `ziran bench static --compare … --verdict-only` (or without `--compare`
     under `no_base`, which runs the deterministic checks only).
  5. On the head: `ziran bench static --mutants --verdict-only`.
- Both revisions read the head's manifest and items, so a label change cannot make the two
  sides score different data.
- Permissions: `contents: read`. No artifact upload, no comment, no job-summary write.

## Private job: `static-bench-release`

Runs where the private splits are, against a release candidate tag. It is not defined in this
repository. It is one job for specs 198, 199 and 200, in this order:

1. Verify the split and linkage digests against the public manifest; refuse a mismatch.
2. `python -m benchmarks.static.check_lock --release` (spec 199).
3. Refit the role part on `cal_roles` if the lock says so; freeze it.
4. Refit the flag part on `cal_flags` if the lock says so; freeze it.
5. One look at the test split for the role report, the flag confirmation and the release
   table together; append the ledger entry.
6. Write the final lock and the artifact; post one commit status.

| Input | Value |
|---|---|
| ziran revision | the release candidate tag |
| data | the private root at the data version of `benchmarks/static/manifest.json` |
| reference rows | the previous release, re-run on the same data |
| ledger | the append-only look ledger |

| Output | Value |
|---|---|
| one commit status on the tag | `pass`, `fail`, `inconclusive`; specs 199 and 200 add `stale-calibration`, `unconfirmed` and `contradicted` |
| private files | result JSON, the artifact, the ledger entry |
| public files (by pull request) | the updated `calibration.lock` (hashes only) |

Steps 1 to 4 produce no output derived from the test split.
