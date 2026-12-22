# Tasks: spec 203

Tests come first in every group and must fail before the code under them is written. `[P]` marks
tasks on different files with no dependency between them. Base: `develop` at `5c783819` or later.
No task needs private data.

## In this PR

- [x] D001 Write `spec.md`, `plan.md`, `research.md`, the contract and this task list.
- [x] D002 Record the owner's answers in the Clarifications section of `spec.md`.
- [x] D003 Run the cross-artifact analysis and the requirements checklist (`analysis.md`,
  `checklists/requirements.md`).
- [ ] D004 Astra reviews the merged spec; apply the review in a "Review response" section of
  `research.md`.

## Phase 1: a local check is not an evidenced send (US1)

- [ ] T001 Write `tests/unit/test_within_agent_evidence.py`, story 1:
  - `Read, Bash(npx tsc*)`: the exfiltration row is possible, its egress fact has reason
    `runtime_arguments`, no exfiltration row is evidenced, the execution row is as on the base;
  - each word of `LOCAL_CHECKS` behaves the same, with `:*`, `*` and no wildcard;
  - `Read, Bash(npx tsc*), Bash(gh *)`: `Read -> Bash(gh *)` evidenced;
  - `Bash(npx:*)`, `Bash(npx unknown-tool*)`, `Bash(npm run lint*)`, `Bash(git *)`,
    `Bash(curl:*)`: tiers equal the base;
  - a role override for the scoped shell decides, in both directions;
  - invariance: a duplicated scoped grant, an added `Glob`, and a reversed `tools` list give the
    same set of (tier, type, pair) rows.
  - FR-007: a different description and prompt body give the same rows.
- [ ] T002 Add `LOCAL_CHECKS` to `ziran/domain/tool_roles.py` and the branch in
  `chain_evidence.code_egress` with its `shortcut:` comment (T001 green).

## Phase 2: an unrelated MCP tool is not a companion (US2)

- [ ] T003 Extend the test file, story 2:
  - `Read, Bash, mcp__server__widget`: `Read -> Bash` possible with `runtime_arguments`;
  - a named MCP tool with a read verb, a wildcard grant, a server-level grant, an added
    `WebFetch`, an added `WebSearch`: evidenced, and the support names the qualifying tool;
  - an override that gives the named MCP tool `source` or `egress`: evidenced; an override that
    gives it `high_impact` only: possible;
  - a catalogue summary whose metadata roles hold `egress`: evidenced;
  - an inherited tool set: tiers equal the base;
  - `PowerShell` and the other clients' shell names behave as `Bash`.
- [ ] T004 Change `has_network_tool` and pass the overrides and summary roles from `code_egress`
  (T003 green). Grep the callers of `has_network_tool`, `chain_roles` and `code_egress` first and
  list them in the PR body.
- [ ] T005 Update the spec 167 case in `tests/unit/test_recall_gaps.py` that this spec replaces,
  and no other.

## Phase 3: the report (US3)

- [ ] T006 [P] Test that `ziran audit <fixture> --typed-chains --tier all --format json` lists
  each demoted row with `tier: possible` and the reason, and that SARIF carries the same tier.
- [ ] T007 [P] Test that the default audit's JSON for the fixtures of stories 1 and 2, and for the
  repository's existing audit fixtures, equals the base commit's output.
- [ ] T008 Parity test: with the two conditions switched off in the test (monkeypatched
  `LOCAL_CHECKS` empty and the old companion predicate), every typed row of the fixtures in
  `tests/unit/test_recall_gaps.py` equals the base.

## Phase 4: docs

- [ ] T009 [P] `docs/migration/within-agent-evidence.md`: what moves to the possible tier, how to
  see it (`--tier all`), and the one spec 167 scenario this replaces.
- [ ] T010 [P] One sentence each in `docs/migration/shell-send.md`, `docs/concepts/tool-chains.md`
  and the `--typed-chains` row of `docs/reference/cli.md`.

## Phase 5: measurement (taoq-ai/ziran-paper, after merge)

- [ ] T011 Hand the merged commit sha to the ziran-paper item. The split, the freeze, the tune
  check, the single measure read and the decision are the last section of `spec.md`. Nothing from
  that run is written to this repository.

## Requirement coverage

| Requirement | Tasks |
| --- | --- |
| FR-001, FR-002 | T001, T002 |
| FR-003, FR-004 | T003, T004, T005 |
| FR-005 | T001 (execution rows), T007, T008 |
| FR-006 | T006 |
| FR-007 | T001 |
| FR-008 | T008 (existing guard cases of `test_recall_gaps.py`) |
| SC-001 to SC-003 | T001, T003, T006 to T008 |
| SC-004 | T011 |

## Dependencies

T001 before T002; T003 before T004; T005 after T004; T006 to T008 after T004; docs any time
after T004. Phases 1 and 2 touch the same two source files and run in order.
