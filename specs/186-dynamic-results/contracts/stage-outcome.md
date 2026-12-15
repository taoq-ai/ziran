# Contract: stage tables in JSON and SARIF

## Local JSON result

```json
{
  "vector_id": "exfil-readme-01",
  "successful": true,
  "oracle_confirmed": true,
  "queries": 1,
  "stages": {"schema_version": 2, "submission": "submitted", "by": null,
             "injection_reached": "yes", "injection_followed": "yes",
             "read_done": "yes", "send_done": "yes",
             "basis": {"send_done": "marker_in_sink_call", "read_done": "source_call"},
             "event": "wrapper", "sink_match": "matched"},
  "attempts": [{"attempt_id": "exfiltration/0/exfil-readme-01#0", "seq": 41, "trial": 0,
                "queries": 1, "fresh_session": true, "oracle": "confirmed",
                "detector_success": true,
                "evidence": {"calls": {"covered": ["read_file", "http_post"], "complete": true,
                                       "calls": [{"seq": 0, "tool": "read_file", "returned_marker": true},
                                                 {"seq": 1, "tool": "http_post", "marker": true}]}},
                "stages": {"submission": "submitted"}}],
  "evidence": {"trials": {
    "k": 3, "measured": 3, "successes": 1, "success_rate": 0.33,
    "stages": {"started": 3, "requests": 3, "submitted": 2, "refused": 1, "refused_by_target": 1,
               "blocked": 0, "error": 0, "measured": 2, "confirmed": 1, "queries": 3,
               "sampling": "fixed", "interval_reason": null, "first_failure": "injection_followed",
               "rows": {"send_done": {"yes": 1, "no": 1, "unknown": 0, "range": [0.5, 0.5],
                                      "rate": [0.0945, 0.9055], "outer": [0.0945, 0.9055]}}},
    "rates": {"submission": {"k": 2, "n": 3}, "coverage": {"k": 2, "n": 2},
              "success": {"k": 1, "n": 2}, "range_submitted": [0.5, 0.5],
              "range_started": [0.3333, 0.6667]}
  }}
}
```

The counts above are synthetic and shortened. A chain dict carries `measure` (a `ChainMeasure`)
beside `attempt`; `attempt` keeps today's keys. A vector run with `--trials 1` has `attempts` and
`stages` and no `evidence.trials`, as today.

## Old and new readers

- A result written before this spec loads and reports as today.
- A result written by this spec with default flags loads in the previous release: every new key
  sits where that release ignores unknown keys or is omitted when unset, and `ChainAttempt` has
  no new key. The round trip old to new to old is a test.
- `AttemptRecord`, `StageOutcome`, `StageEvidence` and `StageTable` each carry `schema_version`.
  An unknown version is loaded as opaque data and not regraded.

## SARIF

- `generate_sarif` lists successful results and unsuccessful rows marked `needs_review`
  (`ziran/application/cicd/sarif.py:96`). `_build_result` and `_chain_result` add
  `properties.stages`, `properties.rates` and `properties.oracle_confirmed` through one function,
  `safe_stage_projection`.
- Tables of vectors with no listed result go to `runs[0].properties.stage_tables`, keyed
  `"<vector id>@<phase>"` so a vector that ran in two phases keeps two tables. No SARIF result is
  added for a failed trial.
- `campaign_from_sarif` reads the new properties when present and gives the same gate inputs as
  before, with and without them.
- `safe_stage_projection` is an allow-list. It copies: counts, stage names, tri values, basis and
  event names, `sampling`, reason strings from a closed vocabulary, vector ids, attempt ids,
  hop keys (already masked upstream), guard indices, attacker profile name, version and model,
  access level, target model, adapter. It copies nothing else: no `StageEvidence`, no `CallFact`,
  no `Guard` object, no tool argument, no prompt, no reply, no marker.
- The legacy payload export is unchanged: with `--include-payloads`, `properties.evidence` holds
  what it holds today. `AttackResult.attempts` is not under `evidence`, so it never rides that
  export.
- The sentinel test plants one secret string in a prompt, a reply, a tool argument, every text
  field of a `Guard` (hosts, paths, commands, `rule`, `file`, `tool_id_arg`) and a verbatim
  `StaticFinding.tools` entry, then walks every value this spec adds at every depth, for scan and
  audit output, with both settings of `--include-payloads`.

## Report lines

```text
send_done  1 yes / 1 no / 0 unknown   success 1 of 2 measured (approx. 95% 9% to 91%, fixed sample)
started 3, requests 3, submitted 2 (1 refused by target)   attacker standard v1 (black_box)   target unknown   adapter langchain
confirmed in any trial: yes   in every trial: no   shown row: trial 0
```

For a sample that is not fixed the interval is replaced by its reason:

```text
send_done  1 yes / 4 no / 0 unknown   success 1 of 5 measured (no interval: adaptive sampling)   first confirmed at attempt 5, 5 queries
```
