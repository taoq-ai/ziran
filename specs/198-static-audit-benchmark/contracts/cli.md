# Contract: `python -m benchmarks.static` and the two CI jobs

The harness is a repository script. It is not part of the installed `ziran` CLI.

## Command

```
python -m benchmarks.static [--data DIR] [--split dev|challenge|cal_roles|cal_flags|test]
                   [--compare ROWS.json] [--rows-out FILE] [--mutants] [--intervals] [--verdict-only]
```

| Flag | Meaning | Default |
|---|---|---|
| `--data DIR` | the benchmark root (manifest, linkage, `items/<split>/`) | `benchmarks/static` |
| `--split` | the split to score | `dev` |
| `--rows-out FILE` | write this revision's scoring rows, with the manifest digest and row schema version | none |
| `--compare ROWS.json` | pair this revision's rows with another revision's and apply the gate (FR-028) | none |
| `--mutants` | run the gate against each seeded mutant and require `blocked` or `fail` | off |
| `--intervals` | include component bootstrap intervals and descriptive Wilson bounds for eligible metrics with at least 30 contributing components | off |
| `--verdict-only` | print the verdict, the failure category and lost dev positive ids; nothing numeric; analysis logging above INFO; exception text replaced by its type | off |

`--rows-out` must resolve inside `ziran_results/static_bench/`.

| Exit code | When |
|---|---|
| 0 | scored; or verdict `pass`, `inconclusive` or `no_base` |
| 1 | verdict `blocked`, `fail` or `review`; or a mutant that was not caught |
| 2 | usage error: unknown split, missing data, a digest or row-schema mismatch, rows from another data version, or an output path outside the results tree |

The command is new. No existing command, flag or exit code changes.

## Public job: `static-bench` (`.github/workflows/static-bench.yml`)

- Trigger: every pull request and push to `main` and `develop`. Always reports. Skips the gate
  when the diff touches none of `ziran/domain/`, `ziran/application/knowledge_graph/`,
  `ziran/application/static_analysis/`, `ziran/application/calibration/`,
  `ziran/application/stats.py`, every other path the code hash of spec 199 covers,
  `benchmarks/static/` (the plan and the lock included), `benchmarks/intervals.py`,
  `pyproject.toml`, `uv.lock`, or `.github/workflows/static-bench.yml`. A new run on the same
  pull request cancels the previous run. Push runs remain independent.
- Steps:
  1. Export the base revision with `git archive` into its own directory.
  2. If the base has no `benchmarks/static/__main__.py`, set `no_base` and skip step 3.
  3. In the base export, with `PYTHONPATH` set to it:
     `python -m benchmarks.static --data <head>/benchmarks/static --rows-out … --verdict-only`.
     The base's own `ziran` and `benchmarks` code runs, not the head's installed package.
  4. On the head: `python -m benchmarks.static --compare … --verdict-only`. Under `no_base` it runs
     without `--compare` and performs the head-only checks of FR-027: items validate, no
     unlisted evidenced row on a benign dev item, every dev positive found or listed.
  5. On the head: `python -m benchmarks.static --mutants --verdict-only`.
  6. On the head: `python -m benchmarks.static.check_lock` (added by spec 199). On a pull
     request it warns on a code, plan or manifest difference and exits 0, so a pull request
     that registers a cell or publishes a data version can merge; the private job then reissues
     at the tag.
- Both revisions read the head's manifest and items, so a label change cannot make the two
  sides score different data.
- Permissions: `contents: read`. No artifact upload, no comment, no job-summary write.

## Private job: `static-bench-release`

Runs where the private splits are, against a release candidate tag. It is not defined in this
repository. It is one job for specs 198, 199 and 200, in this order:

1. Validate the frozen inputs: the split, panel and linkage digests against the public
   manifest, and the plan section hashes against `calibration_plan.json` at the tag. Refuse a
   mismatch. No lock is needed for this step.
2. Decide whether to issue. With no lock, or a lock whose code hash, plan hashes or manifest
   digest differ from the tag, run `python -m benchmarks.static.issue` (steps 3 to 6). With a
   lock that matches, skip to step 7.
3. Fit the role part on the `cal_roles` panel; freeze it.
4. Fit the flag part on `cal_flags`; freeze the pre-look artifact and record its digest.
5. One look at the test split for the role report, the flag confirmation and the release
   table together. The ledger entry is keyed by the pre-look digest and the components read;
   a retry with the same key reads the cached outcome and not the test data. Before any label
   is read, the job computes two label-free digests: the rows digest (scoring rows and flag
   levels on the test components) and the roles digest (final resolved roles of every binding
   of the test role panel). For this data version and the part's own plan section, an unchanged rows digest carries
   the flag outcome over and an unchanged roles digest carries the role report over; no look is
   taken for a part that is carried. A changed digest takes its look on that part's reserve
   (one test split of flag components; one role panel of 150 provider-only components). With
   the reserve used, the flag cell is issued as `untested` and the role test report is marked
   `untested`; the job never reads a component twice to avoid that.
6. Write the issued artifact and, from it, the lock (`check_lock --write --artifact FILE`);
   link the issued digest to the pre-look digest in the ledger; move superseded digests to the
   lock's `withdrawn` list.
7. Verify, fail-closed: `python -m benchmarks.static.check_lock --release --artifact FILE`.
8. Post one commit status.

| Input | Value |
|---|---|
| ziran revision | the release candidate tag |
| data | the private root at the data version of `benchmarks/static/manifest.json` |
| reference rows | the previous release, re-run on the same data |
| ledger | the append-only look ledger |

| Output | Value |
|---|---|
| one commit status on the tag | the first that applies of `stale-calibration` (step 1 or 7 failed), `fail` (benchmark gate `fail`, `blocked` or `review`), `contradicted`, `unconfirmed`, `inconclusive`, `pass` |
| private files | result JSON, the artifact, the ledger entry |
| public files (by pull request) | the updated `calibration.lock` (hashes only) |

Steps 1 to 4 produce no output derived from the test split. Only step 2's issuance path may
create or replace a lock; every other use of the lock is verification.
