# Analysis: the recall gaps the miss map ranks

Spec, plan and tasks read against each other and against ziran-paper's G13-DESIGN section 1 at the branch head.

| ID | Severity | Where | Finding | Status |
| --- | --- | --- | --- | --- |
| A01 | MEDIUM | spec Assumptions, tasks T009 | The design's section 7 step 3 asks for the judge's s and sp on dev items before the tag. The frozen harness refuses a dev pin on reserve rows, so only the pre-judge flags are measured; the prediction is per judge scenario. | Open: G13-REGISTER's driver measures the judge, as the design gives it the dev scoring |
| A02 | MEDIUM | spec How this fails 1 | Fix 1 and fix 2 raise alert volume for every user: inherited agents get CC001 and LT001 rows, and with typed chains most Read and Bash agents get an exfiltration chain. | Recorded: not breaking (new detection); `--write-baseline` accepts the rows |
| A03 | LOW | spec Clarifications | The send command list goes beyond the design's (ssh, scp, rsync, npx). | Recorded as an assumption |
| A04 | LOW | spec Assumptions | Lowercase `websearch` is not aliased, to keep LangChain `web_search` scans unchanged. | Recorded as an assumption |
| A05 | LOW | plan step 1 | `ClaudeCodeAgent` gains an optional field; `effective_tools` is unchanged so v2.1 request keys stay. | Closed |

No CRITICAL or HIGH row is open.
