# Contract: flags in reports

No new option. Everything here appears only when `--calibration FILE` (spec 199) is given and
the artifact has a `flags` part.

## Block (`calibration.flags`, in scan JSON, audit JSON and SARIF run properties)

```json
"calibration": {
  "artifact_digest": "sha256:…", "data_version": "static-1.0", "plan_sha256": "…",
  "code_hash": "…", "status": "applied", "population": "…",
  "flags": {
    "evidenced": {"family": "static_definition", "typed": false, "status": "certified",
                  "alpha": 0.10, "delta": 0.10, "level": 2, "confirmation": "pending"},
    "possible":  {"family": "static_definition", "typed": false, "status": "unsupported_population"}
  },
  "scope": "before_filters"
}
```

| Field | Rule |
|---|---|
| `status` | one of the eight statuses of FR-012 |
| `alpha`, `delta` | registered targets; present for a registered cell |
| `level`, `confirmation` | present only when `certified` |
| `scope` | present only when a severity filter, suppression or baseline removed chains from the report |
| absent | any count, rate, interval, bound or threshold value |

The values above show the shape and are not measurements. The block is written when the result
has no chain.

## Per chain

```json
"evidence": {"flag": {"level": 1, "flagged": true}}
```

Written on every chain of a tier whose cell is `certified`; absent otherwise. SARIF: the same
object under the chain result's `properties.flag`.

## Status to behaviour

| Status | Chains get `flag` | Text line |
|---|---|---|
| `certified`, `confirmed` | yes | `Flagged evidenced chains: at least 90% are real, cluster-balanced, on <population> (confidence 90%, data static-1.0, confirmed on the test split). Real means a reviewer confirmed the chain is reachable; no exploit was demonstrated. A report with no flagged chain says nothing about missed chains.` |
| `certified`, `pending` | yes | the same sentence with `certified on calibration; independent confirmation pending` and without the word "confirmed" |
| `insufficient_support` | no | `No precision bound for evidenced chains: too few calibration sources.` |
| `no_threshold_passed` | no | `No precision bound for evidenced chains: no score level met the target.` |
| `stale_calibration`, `unpinned_model` | no | `No precision bound: calibration not applied (<status>).` |
| `unsupported_population` | no | `No precision bound for <tier> chains of this input kind.` |
| `incomplete_analysis` | no | `No precision bound: the chain analysis of this run is incomplete.` |
| `disabled` | no | none |

The percentages in the first row are the registered targets (1 − α and 1 − δ_j), not measured
values.

## What does not change

Exit codes, `--tier`, the gate's counts, baselines, suppression matching, chain order,
`risk_score`, `chain_key`, steering and dynamic attempts.

## Release job statuses added to spec 198's contract

| Commit status | When |
|---|---|
| `stale-calibration` | `check_lock --release` fails |
| `unconfirmed` | a registered cell is certified and the test split does not reach the bound |
| `contradicted` | the test split contradicts the certificate (FR-014); the artifact is not issued |
