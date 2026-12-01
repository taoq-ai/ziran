# Spec consistency analysis

| Requirement | Plan and tasks | Verification |
| --- | --- | --- |
| Seal tune and measure membership first | Plan 1, T001 | Split commit on the paper branch precedes both prompt candidates. Exact partitions, one item per request key, and the release’s flag inventory are checked. |
| Diagnose and select on tune | Plan 2 and 4, T002 and T004 | Every prompt and model combination uses tune only before the final choice. The spec fixes the ranking rule and the dev log preserves all tune results. |
| Activate a versioned prompt with the current reply contract | Plan 3, T003 | Active-version and stale-replay tests run through the hybrid job. Merged prompt bytes and reply validation retain their existing tests. |
| Evaluate once and project the fixed bars | Plan 4, T005 | The judge scorer reports Wilson intervals by label and tool set. The dev projection uses measure rates and the existing label-specific v2.1 comparators. |
| Protect inputs and hand back | Plan 4 and 5, T005 and T006 | The existing masked recorder and table-B client handle the requests. Outputs go to the external dev cache. The spec lists the closed held-out boundary. |

No open CRITICAL or HIGH spec consistency findings.
