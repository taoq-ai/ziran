# Spec consistency analysis

| Requirement | Plan and tasks | Verification |
| --- | --- | --- |
| Seal tune and measure membership first | Plan 1, T001 | Split commit on the paper branch precedes both prompt candidates. Exact partitions, one item per request key, and the release’s flag inventory are checked. |
| Diagnose and select on tune | Plan 2 and 4, T002 and T004 | The eight complete same-client arms use tune only. The predeclared rule selects v2b with Astra medium, and the dev log also records the earlier Luna trials and partial Astra high pilot. |
| Activate a versioned prompt with the current reply contract | Plan 3, T003 | Active-version and stale-replay tests run through the hybrid job. Merged prompt bytes and reply validation retain their existing tests. |
| Evaluate once and project the fixed bars | Plan 4, T005 | The sole frozen arm replayed all 105 keys. The scorer reports Wilson intervals by label and tool set. The projection uses declared measure rates and the label-specific v2.1 comparators. Both targets and two of three bars were missed. |
| Protect inputs and hand back | Plan 4 and 5, T005 and T006 | The existing masked recorder and table-B client handle the requests. Outputs go to the external dev cache. The spec lists the closed held-out boundary. |

All six tasks map to these requirements. No open CRITICAL or HIGH spec consistency findings.
