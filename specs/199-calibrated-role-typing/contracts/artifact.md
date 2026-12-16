# Contract: the calibration artifact, the option and the report block

## Option

```
ziran scan  ... [--calibration FILE]
ziran audit ... [--calibration FILE]
ziran ci    ... [--calibration FILE]
```

| Case | Behaviour |
|---|---|
| option absent | exactly today's behaviour; no `calibration` key in any output |
| file missing, over 1 MiB, not valid JSON, or failing the schema | usage error, exit 2, before any adapter loads |
| file inside the scanned root | usage error, exit 2 |
| `code_hash` differs, or under `hybrid` the prompt hash, model or sample count differs | run as with no artifact; block status `stale_calibration`; one warning on stderr |
| model given as a moving alias | block status `unpinned_model`; run as with no artifact |
| input family not in `families` | block status `unsupported_population`; run as with no artifact |
| applies | block status `applied`; in typed mode, calibrated roles enter the search (FR-015) |

No exit code of a successful run changes because of the option. The gate's inputs change only
through chains the typed search adds to the possible tier.

## Artifact file (schema version 1)

```json
{
  "schema_version": 1,
  "data_version": "static-1.0",
  "plan_sha256": "…",
  "code_hash": "…",
  "population": "uncatalogued tools of public MCP servers and framework toolkits",
  "role_typing": {
    "scorer": {"profile": "rules", "table": {"egress": {"schema": 0.7, "description": 0.5}}},
    "roles": {"pooled": {"egress": {"status": "calibrated", "alpha": 0.05, "delta": 0.025, "threshold": 0.5},
                         "exec": {"status": "insufficient_support", "alpha": 0.05, "delta": 0.025},
                         "source": {"status": "vacuous", "alpha": 0.05, "delta": 0.025}}},
    "families": ["static_definition"]
  },
  "record": {}
}
```

The values above are placeholders that show the shape. They are not measurements.

## Report block (`calibration`, on scan JSON, audit JSON and SARIF run properties)

```json
"calibration": {
  "artifact_digest": "sha256:…",
  "data_version": "static-1.0",
  "plan_sha256": "…",
  "code_hash": "…",
  "status": "applied",
  "population": "uncatalogued tools of public MCP servers and framework toolkits",
  "profile": "rules",
  "roles": {"egress": {"status": "calibrated", "alpha": 0.05, "delta": 0.025},
            "exec": {"status": "insufficient_support", "alpha": 0.05, "delta": 0.025},
            "source": {"status": "vacuous", "alpha": 0.05, "delta": 0.025}}
}
```

The block never holds a threshold, a count, a rate, a bound or supplier text. A chain fact added
by calibration reads:

```json
{"kind": "role", "subject": "<masked tool id>", "claim": "egress", "source": "calibrated",
 "authority": "host", "confidence": 0.67, "detail": "<artifact digest, 12 hex>",
 "strength": "possible", "reason": "calibrated_role"}
```

## Text report lines (only when the option is given)

- calibrated: `Role typing: egress calibrated at a 5% miss-rate target (confidence 97.5%, data
  static-1.0). Population: <population>. Tools written to evade typing are not covered.`
- insufficient support or vacuous: `Role typing: no miss rate stated for exec (insufficient
  calibration data).` and `... for source (the scoring profile cannot meet the target).`
- not applied: `Role typing: calibration not applied (stale_calibration).`

## Labelling queue

```
python -m benchmarks.label_queue --top N --pool DIR [--calibration FILE] [--seed S]
```

Writes `ziran_results/label_queue/queue-<seed>.jsonl`, one row per tool:

```json
{"id": "…", "component": "…", "provider": "…", "selection": "queue",
 "reasons": ["near_threshold:egress", "stratum:in_process"], "random_sample": false,
 "evidence": [{"role": "egress", "source": "schema", "detail": "<masked>"}],
 "provenance": {"url": "…", "commit": "…", "licence": "…"}}
```

Exit 0 with N rows, or fewer and a `shortfall` line on stderr. Exit 2 on a missing pool.

## Release check

```
python -m benchmarks.static.check_lock [--release]
```

Exit 0 with no lock or matching hashes. Exit 1 when the prompt hash or model id differs from
the lock, and with `--release` when the code hash differs. Without `--release` a code-hash
difference prints a warning and exits 0. The release job reports exit 1 as the commit status
`stale-calibration`.
