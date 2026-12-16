# Contract: flags in reports

No new option. Everything here appears only when `--calibration FILE` (spec 199, on `scan` and
`audit`) is given and the artifact has a `flags` part. `ziran ci` carries what its input holds.

## Block (`calibration.flags`, in scan JSON, audit JSON and SARIF run properties)

```json
"calibration": {
  "artifact_digest": "sha256:…", "data_version": "static-1.0", "code_hash": "…",
  "family": "static_definition", "typed": false,
  "flags": {
    "status": "applied", "plan_sha256": "…",
    "population": "endpoint rows of Claude Code definitions in frame systems-1",
    "tiers": {
      "evidenced": {"status": "certified", "alpha": 0.10, "delta": 0.10, "level": 1,
                    "confirmation": "pending"},
      "possible":  {"status": "unsupported_population"}
    }
  },
  "scope": "before_filters"
}
```

| Field | Rule |
|---|---|
| `flags.status` | `applied`, `stale_calibration`, `unsupported_population` or `disabled`, independent of the role part |
| `tiers.<tier>.status` | one of the statuses of FR-014 |
| `alpha`, `delta` | registered targets; present for a registered cell |
| `level`, `confirmation` | present only when `certified` |
| `scope` | present only when a severity filter, suppression or baseline removed chains |
| absent | any count, rate, interval, bound, threshold value, or the `record` |

The values show the shape and are not measurements. The block is written when the result has no
chain, and omitted (not `null`) when no option was given.

## Per chain

```json
"evidence": {"flag": {"level": 1, "flagged": true}}
```

On the displayed copies of an endpoint row in the row's winning tier, when that tier's cell is
`certified`; absent on weaker-tier copies of the same row, on ambiguous chains and otherwise.
Audit findings carry it through the evidence allowlist; scan SARIF through `CHAIN_KEYS`, under
the chain result's properties.

## Status to behaviour

| Status, confirmation | Chains get `flag` | Text line |
|---|---|---|
| `certified`, `confirmed` | yes | `Flagged evidenced chains: at least 90% are real (target; confidence 90%, data static-1.0, confirmed on independent test sources). Precision is balanced over source components, on <population>. Real means a reviewer confirmed the chain is reachable; no exploit was demonstrated. Chains without a source, a sink and a policy are not covered.` |
| `certified`, `untested`, `empty` or `pending` | yes | `Flags shown. Independent confirmation pending. No precision claim.` |
| `withdrawn` | no | `No precision bound for evidenced chains: withdrawn after the independent check.` |
| `insufficient_support` | no | `No precision bound for evidenced chains: too few calibration sources.` |
| `no_threshold_passed` | no | `No precision bound for evidenced chains: the first score level did not meet the target.` |
| `stale_calibration` | no | `No precision bound: calibration not applied (stale_calibration).` |
| `unsupported_population` | no | `No precision bound for <tier> chains of this input kind.` |
| `incomplete_analysis` | no | `No precision bound: the chain analysis of this run is incomplete.` |
| `disabled` | no | none |

Every text block ends with: `A report with no flagged chain says nothing about missed chains.`
With `scope: before_filters` it adds: `The bound describes all flagged chains before filters and
does not transfer to this subset.` The percentages in the first row are the registered targets
(1 − α and 1 − δ_j), not measured values.

## What does not change

Exit codes, `--tier`, the gate's counts, baselines, suppression matching, chain order,
`risk_score`, `chain_key`, steering and dynamic attempts.

## Release job statuses added to spec 198's contract

| Commit status | When |
|---|---|
| `stale-calibration` | input validation or `check_lock --release --artifact FILE` fails |
| `contradicted` | a look withdrew a cell; the issued artifact carries the cell as `withdrawn` |
| `unconfirmed` | no cell was withdrawn, and a certified cell's look ended `pending` or `empty` |

One status is posted, the first that applies of `stale-calibration`, `fail` (the benchmark
gate), `contradicted`, `unconfirmed`, `inconclusive`, `pass`.
