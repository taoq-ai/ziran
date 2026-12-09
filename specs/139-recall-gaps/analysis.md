# Analysis: the recall gaps the miss map ranks

Spec, plan and tasks read against each other, against ziran-paper's G13-DESIGN section 1, and against the gate
verdicts at `d022bac` and `70be11a`.

| ID | Severity | Where | Finding | Status |
| --- | --- | --- | --- | --- |
| A01 | MEDIUM | G13-DESIGN section 7 step 3 | The judge's s and sp on dev requests. | Closed: measured on candidate 3's 210 flagged dev requests (ziran-paper `docs/G13-DEV-LOG.md`) |
| A02 | MEDIUM | spec How this fails 1 | Fix 1 and fix 2 raise alert volume. | Recorded: not breaking (new detection); migration page; `--write-baseline` accepts the chain rows |
| A03 | HIGH | gate round 1 | The new egress roles reached the goal judge. | Closed: `chain_roles`, base-vs-head test |
| A04 | HIGH | gate rounds 1 and 2 | The deny list hid chains Claude Code keeps (`*`; unclosed or nested brackets, line breaks, Unicode separators, U+FEFF). | Closed: read only in Claude Code's form, else ignored with a CC000 row; differential test over 49 values |
| A05 | HIGH | gate round 2 | `PowerShell(curl:*)` lost its egress leg and LT001. | Closed: `PowerShell` left the built-in table; LT001 test |
| A06 | MEDIUM | gate round 2 | The spec said units without new pairs keep their request keys. | Closed: corrected; 488 of 518 v2.1-sent precision units re-key (dev log) |
| A07 | LOW | develop drift | Two of 736 B5 precision units are `SKILL.md` files that `develop` reads as skills (spec 125), so they have no agent row at the release. | Recorded in the dev log |
| A08 | LOW | spec Assumptions | Send command list and client names are lists; wrapped or path-qualified sends evade them. | Recorded |

No CRITICAL or HIGH row is open.
