# Analysis: within-agent evidence for the typed exfiltration row (spec 203)

`spec.md`, `plan.md` and `tasks.md` read against each other, against `research.md`,
`contracts/cc001-rows.md`, the constitution (`.specify/memory/constitution.md`), spec 167 and the
owner's answers of 2026-12-22. The repository has no `.specify/extensions.yml`, so no hook ran.
Findings that needed an edit were fixed in the same commit as this file.

| ID | Severity | Where | Finding | Status |
| --- | --- | --- | --- | --- |
| I1 | HIGH | spec US2 against spec 167, acceptance scenario 7 | Spec 167 lists `Read, Bash, mcp__server__tool` as an evidenced exfiltration row. FR-003 makes it possible when the tool has no source or egress role. | Resolved: the conflict is stated in plan.md (Risks), the contract and tasks T005 and T009; spec 167 stays as history |
| G1 | MEDIUM | spec FR-007 | The requirement that no rule reads the description or prompt had no test. | Fixed: T001 asserts the same rows under a different description and prompt body |
| G2 | MEDIUM | tasks.md | No table tied requirements to tasks. | Fixed: Requirement coverage table added |
| S1 | MEDIUM | spec.md | No Clarifications section recorded the owner's two answers and the scope. | Fixed: section added |
| A1 | MEDIUM | spec FR-001 | The local-check list is a closed list chosen by category. Whether it is the right boundary is a design question, not an ambiguity in the text. | Open for the spec review: research.md, open question 1 |
| G3 | LOW | spec FR-008 | Guards keep their handling, and no new task tests them. | Recorded: the existing guard cases of `tests/unit/test_recall_gaps.py` run under the parity test T008 |
| D1 | LOW | spec FR-001, plan.md, contracts/cc001-rows.md | The local-check list is written in three places. | Recorded: FR-001 is the source; the code constant is tested against it in T001 |
| M1 | LOW | spec, Dev measurement plan | The plan runs in another repository and no task here can verify it. | Recorded: T011 hands over the commit sha; SC-004 is met by the log entry in ziran-paper |
| P1 | LOW | plan.md, Changes by path | Line counts are descriptions read at `5c783819`. | Recorded |

No CRITICAL row. The one HIGH row is resolved. A1 is open by design and does not block stories 1
to 3: the build can ship the list as written and a review answer changes one constant.

## Coverage

Every functional requirement and success criterion has at least one task (tasks.md, Requirement
coverage). Every task maps to a story or to the docs, except T011, which hands over to
ziran-paper.

## Constitution

Plan.md's check holds: domain keeps the word list and the companion predicate, the application
layer keeps the proof choice, no I/O, no new port, no new option. The two source files stay under
400 lines. `tests/unit/test_recall_gaps.py` is over 400 lines already and gets one updated case.

## What this spec does not claim

It does not claim that the release meets the G-13 bars after the change. Both round 1 designs
found that it will not on dev. The measurement plan says what happens in either case.
