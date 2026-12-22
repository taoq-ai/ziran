# Analysis: within-agent evidence for the typed exfiltration row (spec 203)

`spec.md`, `plan.md` and `tasks.md` read against each other, against `research.md`,
`contracts/cc001-rows.md`, the constitution (`.specify/memory/constitution.md`), spec 167, the
owner's answers of 2026-12-22, Astra's review at `f4e2d355` and the arch gate at `684ae201`. The repository has no
`.specify/extensions.yml`, so no hook ran. Findings that needed an edit were fixed in the same
commit as this file.

| ID | Severity | Where | Finding | Status |
| --- | --- | --- | --- | --- |
| G1a | HIGH | plan.md, the call in `_policy_chains` | A fresh weak proof dropped `supported_by`, so a guard on the companion alone left `evidence.guards` and the CC001 finding, against the contract. | Fixed: the chosen proof is weakened in place and keeps its support (FR-004); T008 holds a companion-only ask guard |
| G2a | HIGH | spec.md, research.md | The public spec held labelled outcome counts and dev totals, some implicit. | Fixed: removed; the evidence stays in the private round 1 files; CHK017 corrected |
| G3a | MEDIUM | plan.md, the declaration test | The test read the inventory's reason code inside the companion branch only. A scoped local check from a snapshot grant passed for an inheriting agent, and a lone `*` has reason code `wildcard`. | Fixed: `declared_tools(agent)` at the audit boundary gates both rules (FR-001); T002 and T003 test both kinds of inheriting agent with snapshot grants |
| R3 | CRITICAL | plan.md (first draft), contract | The rule changed a shared role proof. Session rows were demoted across hand-offs. | Fixed: the rule acts on the row in `_policy_chains` for a within-agent analyzer only (FR-001); T007 compares session output on and off |
| R4 | HIGH | contract, tasks (first draft) | The shared proof change also altered role evidence, destination evidence and promotion hints on execution and action rows, and the contract mixed up the unit's flag with its rows. | Fixed: no proof changes (FR-005); the contract lists permitted fields and separates unit and row; T008 tests the permitted fields |
| R6 | HIGH | spec FR-002 (first draft FR-001), plan sketch | The sketch split the command after wildcard normalisation and would have targeted a compound command. It also expected a possible row for a fully fixed command, which has no row today. | Fixed: the original command is matched as a simple command; scenario 3 of story 1 requires the unchanged absence |
| R1 | HIGH | spec, Dev measurement plan | The prescribed tune command audits and scores both halves, and the freeze came after it. | Fixed: freeze first, audits restricted to one half's ids, parity inside the locked measure run, the split an explicit input to scoring |
| R2 | HIGH | spec, Dev measurement plan | A lexical tie-break could move read tune material into measure, and the earlier all-dev diagnosis was not disclosed. | Fixed: transitive components, any tune owner makes the component tune, overlap verified, prior exposure stated |
| R8 | HIGH | spec, Dev measurement plan | A tune veto could cancel the owner's measurement, and the decision rule was looser than the owner's answer. | Fixed: no veto; unrounded bounds, reserve declared measure rows, both label sources, arm A only, C3 apart |
| I1 | HIGH | spec US2 against spec 167, acceptance scenario 7 | Spec 167 lists `Read, Bash, mcp__server__tool` as an evidenced exfiltration row. FR-003 makes it and its `Bash(*)` twin possible. | Resolved: stated in plan.md (Risks), the contract and tasks T001 and T011; spec 167 stays as history |
| R5 | MEDIUM | spec FR-003 | The override precedence was restated and disagreed with the resolver. | Fixed: FR-003 reads the resolver's effective role evidence by node id |
| R7 | MEDIUM | tasks.md | The invariance test treated an added reader as leaving the row set unchanged. | Fixed: T004 compares existing pairs and the unit flag and asserts new pairs separately |
| A1 | MEDIUM | spec FR-003 | "Unresolved inventory" has two readings for `Bash(*)`. | Resolved: a declared list with `Bash(*)` is inside the rule, an inheriting agent is outside it (FR-001, research.md) |
| G1 | MEDIUM | spec FR-006 | The requirement that no rule reads the description or prompt had no test. | Fixed: T004 asserts byte-equal rows under a different description and prompt body |
| D1 | LOW | spec FR-002, plan.md, contract | The local-check list is written in three places. | Recorded: FR-002 is the source; T002 holds the list and tests every name |
| M1 | LOW | spec, Dev measurement plan | The plan runs in another repository and needs script changes there (an id restriction on the audit, an explicit split for scoring). | Recorded: they are part of the freeze; T013 hands over; SC-004 is met by the log entry in ziran-paper |
| P1 | LOW | plan.md, Changes by path | Line counts are descriptions read at `5c783819`. | Recorded |
| P2 | LOW | plan.md, "What the prototype showed" | The session comparison was not prototyped. | Recorded: it holds by construction of the keyword; T007 tests it |

No CRITICAL or HIGH row is open.

## Coverage

Every functional requirement and success criterion has at least one task (tasks.md, Requirement
coverage). Every task maps to a story or to the docs, except T013, which hands over to
ziran-paper.

## Constitution

Plan.md's check holds: the predicate is pure application code beside the other role evidence,
the domain is not touched, no I/O, no new port, no user option. `chain_evidence.py` stays under
400 lines. `chain_analyzer.py`, `claude_code_audit.py` and `tests/unit/test_recall_gaps.py` are
over 400 lines already and get wiring only.

## What this spec does not claim

It does not claim that the release meets the G-13 bars after the change. Both round 1 designs
found that it will not on dev. The measurement plan says what happens in either case.
