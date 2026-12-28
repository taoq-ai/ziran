# Analysis: within-agent evidence for the typed exfiltration row (spec 203)

`spec.md`, `plan.md` and `tasks.md` read against each other, against `research.md`, the
constitution (`.specify/memory/constitution.md`), spec 167, the owner's answers of 2026-12-22
and the security verdict at `28938d9c`. The repository has no `.specify/extensions.yml`, so no
hook ran. Findings that needed an edit were fixed in the same commit as this file. The findings
of the earlier reviews (the spec review, the arch gate, security rounds 1 and 2) are in the
history of this file and summarised in `research.md`.

| ID | Severity | Where | Finding | Status |
| --- | --- | --- | --- | --- |
| S3a | HIGH | the writer guard at `28938d9c` (`claude_code_audit.py`) | A list of four writer names and unscoped shells failed open. Filesystem MCP tools, grants that hide their operations and in-place editors still let the compiler row be demoted, against the spec's own promise. | Resolved by removing the rule (FR-001). `tests/unit/test_open_tsc_grant.py` holds each probe |
| S3b | HIGH | the rule's premise | An open tsc grant is itself a file writer through the compiler's output options, and a `--noEmit` prefix can be overridden. The gate rated this medium as a note; taken together with S3a it decides the design, because no allowlist of other grants can fix it. | Resolved by removing the rule. Recorded in `research.md`, round 4 |
| S3c | MEDIUM | the fail-closed form | A rule limited to a tsc grant that cannot write applies only to a fully fixed command, which has no row. It would ship code that demotes nothing. | Not built (decision 13 in `research.md`) |
| S3d | LOW | three guards that survived mutation at `28938d9c` | Redundant conditions in the removed code. | Moot: the code is gone |
| C1 | MEDIUM | `spec.md`, the measurement plan | The plan measures an arm that no longer exists. | Fixed: the section says it was not run and is kept as protocol for a later rule |
| C2 | MEDIUM | `contracts/cc001-rows.md`, `docs/migration/within-agent-evidence.md` | Both described output changes that no longer happen. | Fixed: both removed, with the navigation entry and the sentences that pointed to them |
| C3 | LOW | `research.md`, review and arch gate responses | They cite requirement and task numbers of the removed spec text. | Recorded: an introduction says which commit the numbers belong to |
| P1 | LOW | `research.md`, round 4 | The compiler's write-then-run path was not executed; it rests on the TypeScript documentation and a summary of its command-line parser. | Recorded with its status. The decision does not depend on the last step alone: the gate showed that `npx tsc` runs an edited install, and the documented output options make the grant a writer |

No CRITICAL or HIGH row is open.

## Coverage

Every functional requirement and success criterion has a task (tasks.md, Requirement coverage).

## Constitution

No source file changes, so the checks reduce to the new test file: typed, unit-marked, under
the line budget.

## What this spec does not claim

It does not claim that an open `npx tsc` grant is usually used to send data. It claims that a
definition cannot show it will not, which is the claim a lower tier would make. It also does not
claim that the release meets the G-13 bars; without a rule there is nothing new to measure.
