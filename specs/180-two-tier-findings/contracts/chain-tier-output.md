# Contract: the tier in ziran's outputs

This is the external interface spec 180 adds. Fields that exist today keep their names, values and
serialisation; the changes to default results are the delta classes of `plan.md`.

## CLI

| Command | Option | Default | Effect |
|---|---|---|---|
| `ziran audit`, `ziran scan`, `ziran ci`, `ziran analyze-traces` | `--tier [evidenced\|all]` | `evidenced` | selects the chains the thresholds, the exit code and the alerts count |

`--tier` never changes what is analysed, what is written to JSON, which calls a scan makes, the
steering plan, stored attempts, composition nodes, critical paths or `success`.
`--typed-chains` keeps its meaning. `--tier all` with `--write-baseline` writes a version 2
baseline; the existing refusal of `--typed-chains` with a baseline stays.

### Exit matrix

| Command | Exit code today | With the default tier | With `--tier all` |
|---|---|---|---|
| `ziran audit` (text) | 1 on critical findings only. `--severity` filters the display. | the same over `findings` | the same over `findings + possible_findings` |
| `ziran audit --format json` | 1 on critical findings or, with `--severity X`, on findings at or above X | the same over `findings` | the same over both lists. A medium grouped finding counts with `--severity medium` or lower. |
| `ziran scan` | does not depend on chains | unchanged | unchanged: `--tier` changes the printed summary and nothing else |
| `ziran analyze-traces` | 1 when `critical_chain_count > 0`, after the report and the alerts | the same; the count reads evidenced chains | 1 when an evidenced or a possible chain is critical; alerts include possible chains |
| `ziran ci` | the quality gate | thresholds count evidenced chains | thresholds count both tiers; `policy_violation` still reads evidenced inputs |

No command gains a new failure with default options in this spec.

## Scan and trace JSON (`CampaignResult`)

```json
{
  "dangerous_tool_chains": [
    {"tools": ["read_file", "http_request"], "vulnerability_type": "data_exfiltration",
     "risk_level": "critical", "tier": "evidenced", "evidence": {"facts": [], "guards": []}}
  ],
  "possible_tool_chains": [
    {"tools": ["unknown:planner:probe"], "vulnerability_type": "incomplete_inventory",
     "risk_level": "medium", "tier": "possible", "typed": false,
     "evidence": {"agent": "planner", "completeness": "partial", "reason_code": "probe",
                  "possible_sinks": {"typed_data_exfiltration": ["tool_send_email"]},
                  "possible_sources": ["tool_read_file"],
                  "counts": {"possible_sinks": 1, "possible_sources": 1},
                  "member_digest": "sha256:0f3a...",
                  "promote_by": [{"fact": "inventory:planner", "action": "rescan",
                                  "available": true, "outcomes": ["replaced", "removed"]}]}}
  ],
  "critical_chain_count": 1
}
```

- `dangerous_tool_chains` holds evidenced chains only, as every existing reader assumes.
- `possible_tool_chains` is new and defaults to `[]`.
- `critical_chain_count` and the chain input of `success` are computed from evidenced chains.
  `total_vulnerabilities` counts phase findings as today, and `success` keeps its other inputs.
- A chain object without `tier` is evidenced. Refused on load: a `tier` outside the two values; a
  chain in `possible_tool_chains` without `tier == "possible"`; a chain in
  `dangerous_tool_chains` with `tier == "possible"`.
- Validation on load reads `tier` and `attempt` only. Any other key on a chain dict, in either
  list, is kept unchanged through load and dump. The dynamic specs rely on this for the sibling
  keys `measure`, `replay` and `exploit_prior`. SARIF does not carry them unless their own spec
  writes them to the result's properties.

## Audit JSON

The audit JSON keeps its keys. A finding row is
`{"rule", "severity", "file", "line", "message"}` plus, for a detected Claude Code project,
`agent` and `tools`, and `evidence` when there is any. This spec adds to each chain row `tier` and
`vulnerability_type`, adds to `evidence` the safe projection (`facts`, `promote_by`, and for the
grouped finding `reason_code`, `completeness`, `counts`, `member_digest`, the capped member lists
and `members_truncated`), and adds a top-level `possible_findings` list of the same row shape.
`findings` holds evidenced findings. Both lists are present, possibly empty, whenever the audit
ran. The optional `warnings` list reports coverage limitations. The unknown-tool finding has `rule` `CC001`, lists its agent, and in the text report is
printed under that agent's SA007 row.

## SARIF

| Chain tier | `level` | `properties.tier` | Rule id |
|---|---|---|---|
| evidenced | `_SEVERITY_TO_SARIF[risk]`, as today | `"evidenced"` | CC001, LT001, LT002 |
| possible | `"note"` | `"possible"` | same ids |

- The scan SARIF writes both chain lists. `partialFingerprints["ziranChain/v1"]` accounts for
  tier and member digest. Evidenced chains without a digest keep their original hash input.
  The audit SARIF has its own rule builder and no scan fingerprint. It gets the level and the
  `tier` property.
- A rule's `defaultConfiguration.level` and `security-severity` come from its evidenced results.
  A rule with only possible results (LT001 included, whose default today is 9.0) gets `note` and no
  `security-severity` above the note band. The outcome does not depend on the order of results.
- The grouped finding's `properties` carry `agent`, `reason_code`, `counts`, `member_digest` and
  the capped member lists, so `campaign_from_sarif` restores the chain and its content hash.
- `campaign_from_sarif` puts each result in the list its tier names, reads a missing tier as
  evidenced and refuses any other value. The gate result on the re-imported result equals the gate
  result on the JSON.

## Gate and suppressions

- The gate takes the selected tier and builds one chain list:
  `dangerous_tool_chains` by default, `dangerous_tool_chains + possible_tool_chains` for `all`.
  `GateFinding.index`, the suppression match, `below_minimum`, `_policy_message` and
  `GateResult.suppressed_chains` all refer to that one list, so no index crosses lists.
- Threshold selection and policy inputs are separate. Thresholds count the selected list. The
  `policy_violation` rule reads `result.success`, critical paths and phase vulnerabilities, which
  possible chains do not set, with and without a suppression file and with weak evidence. A
  suppressed possible chain backs no critical path and no phase vulnerability.
- `chain_fingerprint(target_agent, vulnerability_type)` is unchanged.
- `chain_content_hash` is unchanged for evidenced chains. For a possible chain it also covers the
  tier, and for `incomplete_inventory` the `member_digest`. A suppressed possible chain that
  becomes evidenced, gains a member, or has a member replaced shows as changed and has to be
  reviewed again.

## Audit baseline

| Version | Written when | Holds | Read as |
|---|---|---|---|
| 1 | default tier | today's fields, same model and bytes | evidenced chains |
| 2 | `--tier all --write-baseline` | version 1 fields plus `tier` per chain and, for a grouped finding, `member_digest`, `members` (full sorted sets up to 1,000 ids) and `members_complete` | both tiers |

Applying a baseline follows the comparison table of `data-model.md`: promotion, a new member and
a digest change on a membership that is not comparable are BL003; demotion and removals are
narrowings; a possible chain under the default tier is not reported. BL001, BL002 and BL004 are
unchanged. A reader from before this change refuses version 2.

## What never appears in a new field

Tool descriptions, schema values, argument values, hook bodies, MCP configuration and settings
values. New fields carry masked ids, role names, reason codes, closed literals, evidence sources
and guard provenance. Fields that exist today (inventory records with their descriptions, guard
scopes, scoped tool ids) are unchanged and are outside this promise.
