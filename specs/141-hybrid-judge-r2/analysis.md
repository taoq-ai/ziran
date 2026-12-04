# Spec consistency analysis

| Requirement | Plan and tasks | Verification |
| --- | --- | --- |
| Diagnose round 1 on tune only | Plan 1, T001 | ziran-paper's round-2 diagnosis reads tune ids only; its `diagnose` command refuses a file that does not hold the tune ids. |
| Keep the question, the conditions, the reasons and the reply form | Plan 2, T002 and T003 | The prompt-order test and the existing reply tests run against version 3. The version test and the order test ran red against version 2 (2 failed, 151 passed), then green (153 passed). |
| No replay of an older reply | Plan 2, T003 | `test_plausibility_does_not_replay_a_v1_reply_under_v2` holds under version 3: the request key carries the prompt bytes. |
| Every sent wording is a commit | Plan 3, T004 | `b05b9350`, `c19f81bc`, `29f157df`, `211feb32`; each result file in ziran-paper records the commit and the prompt sha256. |
| The head holds the selected wording | Plan 5, T006 | `v3.md` at the head has sha256 `7c255083...`, the primary arm's. |
| Checks | Plan 5, T007 | ruff, the format check, mypy and the suite ran on the head's tree; results are in the handoff. |

| ID | Severity | Finding | Status |
| --- | --- | --- | --- |
| A01 | MEDIUM | The measured arm misses the committed C1 and C3 bars on rater A's labels and sits under the C2 gain. | Open for the owner: the scope question ziran-paper's bar proposal feeds |
| A02 | MEDIUM | The wording treats a web search tool as no sink, against fix 6 of spec 139. | Recorded as an assumption with its overturn |
| A03 | LOW | The head activates version 3 on a draft that should not merge before the owner's answer. | Recorded in Clarifications and in the PR body |

No open CRITICAL or HIGH spec consistency findings.
