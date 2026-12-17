# Contract: the calibration artifact, the option and the report block

## Option

```
ziran scan  ... [--calibration FILE]
ziran audit ... [--calibration FILE]
```

`ziran ci` has no such option. It carries an existing `calibration` block from its input to its
output unchanged and never adds one.

| Case | Behaviour |
|---|---|
| option absent | exactly today's behaviour; no `calibration` key in any output |
| file missing, over 1 MiB, not valid JSON, or failing the schema | usage error, exit 2, before any adapter loads |
| file inside the scanned root | usage error, exit 2 |
| `code_hash` differs | run as with no artifact; role status `stale_calibration`; one warning on stderr |
| `scorer.profile` is not `rules` | role status `unsupported_profile`; run as with no artifact |
| the run has no family, or its family is not in `families` | role status `unsupported_population`; run as with no artifact |
| applies | role status `applied`; chains and roles are unchanged (FR-014) |

No exit code changes because of the option.

## Artifact file (schema version 1)

```json
{
  "schema_version": 1,
  "nonce": "6977e575100401aa6200564a9531cd956b1b8ffa344a4e094ac9c9b2619b22db",
  "data_version": "static-1.0",
  "manifest_sha256": "…",
  "code_hash": "…",
  "role_typing": {
    "population": "one provider per provider-only component of frame providers-1, a random panel of three of its uncatalogued tools, a uniform true holder within a panel that has one",
    "plan_sha256": "…",
    "budget": 0.10,
    "scorer": {"profile": "rules", "table": {"egress": {"schema": 0.7, "description": 0.5}}},
    "roles": {"egress": {"status": "calibrated", "alpha": 0.05, "delta": 0.025, "threshold": 0.5},
              "exec": {"status": "insufficient_support", "alpha": 0.05, "delta": 0.025},
              "source": {"status": "no_informative_threshold", "alpha": 0.05, "delta": 0.025},
              "high_impact": {"status": "insufficient_support", "alpha": 0.05, "delta": 0.025}},
    "families": ["static_definition"]
  }
}
```

The example is synthetic. Generate a fresh 32-byte cryptographically random
`nonce` for every issuance, including an unchanged fit. Encode it as 64 lowercase
hexadecimal digits. Never reuse the example value. A file missing the nonce
requires reissuance and fails schema validation.

Compute the public SHA-256 digest over the exact issued file bytes, including
the private nonce. Only the digest reaches the lock and report block. Keep
the nonce in the private artifact so public fields and a guessed threshold
cannot reproduce that digest (ADR 0003, rule 8). Verify the original bytes
without regenerating the nonce. A new issuance withdraws the previous digest.
An unchanged experiment carries its report without another label read.

## Report block (`calibration`, on scan JSON, audit JSON and SARIF run properties)

```json
"calibration": {
  "artifact_digest": "sha256:…",
  "data_version": "static-1.0",
  "code_hash": "…",
  "family": "static_definition",
  "typed": false,
  "role_typing": {
    "status": "applied", "profile": "rules", "plan_sha256": "…",
    "population": "one provider per provider-only component of frame providers-1, a random panel of three of its uncatalogued tools, a uniform true holder within a panel that has one",
    "roles": {"egress": {"status": "calibrated", "alpha": 0.05, "delta": 0.025},
              "exec": {"status": "insufficient_support", "alpha": 0.05, "delta": 0.025},
              "source": {"status": "no_informative_threshold", "alpha": 0.05, "delta": 0.025},
              "high_impact": {"status": "insufficient_support", "alpha": 0.05, "delta": 0.025}}
  }
}
```

The block is built from a whitelist and never holds a threshold, a count, a rate, a bound or
supplier text. The private record of the fit is a separate file that no run loads. It is omitted, not `null`, when no option was given.

A chain fact from an added role (FR-016; produced only by injected scores in this release):

```json
{"kind": "role", "subject": "<masked tool id>", "claim": "egress", "source": "calibrated",
 "authority": "host", "confidence": 0.67, "detail": "<artifact digest, 12 hex>",
 "strength": "possible", "reason": "calibrated_role"}
```

## Text report lines (only when the option is given)

- calibrated: `Role typing (egress): a true holder is typed egress at least 95% of the time
  (target; confidence 97.5%, data static-1.0). Population: <population>, one tool per provider
  from a random panel of three. Tools written to evade typing are not covered.`
- insufficient support: `Role typing (exec): no miss rate stated (too few calibration
  providers).`
- no informative threshold: `Role typing (source): no informative threshold certified.`
- not applied: `Role typing: calibration not applied (<status>).`

The percentages are the registered targets (1 − α_r and 1 − δ_r), not measured values.

## Labelling queue

```
python -m benchmarks.label_queue --top N --pool DIR [--calibration FILE] [--seed S]
```

Writes `ziran_results/label_queue/queue-<seed>.jsonl`, one row per tool:

```json
{"id": "…", "component": "…", "provider": "…", "sampling": {"kind": "queue"},
 "reasons": ["near_threshold:egress", "stratum:in_process"], "random_sample": false,
 "evidence": [{"role": "egress", "source": "schema", "detail": "<masked>"}],
 "provenance": {"url": "…", "commit": "…", "licence": "…"}}
```

Exit 0 with N rows, or fewer and a `shortfall` line on stderr. Exit 2 on a missing pool.

## Release check

```
python -m benchmarks.static.check_lock [--release --artifact FILE]
python -m benchmarks.static.check_lock --write --artifact FILE      # issuance step only
python -m benchmarks.static.issue --data DIR --out FILE             # release job, steps 3 to 6
```

| Case | Without `--release` | With `--release` |
|---|---|---|
| no lock, plan registers nothing | exit 0 | exit 0 |
| no lock, plan registers a role or a cell | exit 0 | exit 1 |
| code hash differs | warning, exit 0 | exit 1 |
| manifest digest, a plan section hash or the profile differs | warning, exit 0 | exit 1 |
| `--artifact FILE` digest differs from the lock, or is in `withdrawn` | exit 1 | exit 1 |
| `--release` without `--artifact` | n/a | exit 2 |
| all equal | exit 0 | exit 0 |

Without `--release` (pull requests and local runs) no difference between the lock and the
repository fails: the step warns that the next release candidate must be reissued. Only a
supplied `--artifact FILE` that does not match fails there. This is what lets a pull request
register a new cell, change the plan or publish a data version and still merge.

Verification never writes the lock. `issue` needs no lock: it validates the frozen inputs (the
manifest, panel and plan hashes at the tag), fits, writes the artifact and calls
`check_lock --write --artifact FILE`, which derives every lock field from that artifact. The
job then runs `check_lock --release --artifact FILE` on the issued pair. A changed code hash at
a release candidate is the instruction to reissue; no refit flag is stored in the lock. The
release job reports a failed verification as the commit status `stale-calibration`.
