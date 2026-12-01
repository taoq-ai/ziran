# Analysis: the recall gaps the miss map ranks

Spec, plan and tasks read against each other, against ziran-paper's G13-DESIGN section 1, and against the gate
verdicts at `d022bac` (arch, security, quality: FIX).

| ID | Severity | Where | Finding | Status |
| --- | --- | --- | --- | --- |
| A01 | MEDIUM | spec Assumptions, tasks T009 | The design's section 7 step 3 asks for the judge's s and sp on dev items before the tag. The frozen harness refuses a dev pin on reserve rows, so only the pre-judge flags are measured; the prediction is per judge scenario. | Open: G13-REGISTER's driver measures the judge, as the design gives it the dev scoring |
| A02 | MEDIUM | spec How this fails 1 | Fix 1 and fix 2 raise alert volume: inherited agents get CC001 and LT001 rows, and with typed chains most Read and Bash agents get an exfiltration chain. | Recorded: not breaking (new detection); migration page; `--write-baseline` accepts the rows |
| A03 | HIGH | gate round 1, arch and quality | The new egress roles reached the `canary_egress` goal judge through `tool_roles`. | Closed: `chain_roles` for the typed chains, `tool_roles` unchanged, base-vs-head test |
| A04 | HIGH | gate round 1, security | A `*` in `disallowedTools` hid chains Claude Code allows. | Closed: the deny list is ignored, test |
| A05 | HIGH | gate round 1, arch and security | Scoped `PowerShell` was not a shell; a malformed `disallowedTools` dropped the agent. | Closed: built-in alias; key ignored with a CC000 row at its line, tests |
| A06 | MEDIUM | gate round 1 | Fix 3 counted delete, close and pending-review tools; client aliases stripped roles; untested guards. | Closed: publish verbs only, aliases add roles, 23 of 23 mutants killed |
| A07 | LOW | spec Consumers | `PowerShell` leaves the capability band and units that gain typed pairs get new request keys. | Recorded in the spec |
| A08 | LOW | spec Clarifications | The send command list goes beyond the design's (ssh, scp, rsync, npx); wrapped or path-qualified sends evade it. | Recorded as an assumption and a limit |

No CRITICAL or HIGH row is open.
