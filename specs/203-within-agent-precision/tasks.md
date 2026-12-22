# Tasks: spec 203

Tests come first in every group and must fail before the code under them is written. `[P]` marks
tasks on different files with no dependency between them. Base: `develop` at `5c783819` or later.
No task needs private data.

"Rule off" in a test means the analyzer built without `within_agent`, or `weak_send` patched
to return false. "Byte-equal" compares the full serialised rows, timestamps removed.

## In this PR

- [x] D001 Write `spec.md`, `plan.md`, `research.md`, the contract and this task list.
- [x] D002 Record the owner's answers in the Clarifications section of `spec.md`.
- [x] D003 Run the cross-artifact analysis and the requirements checklist (`analysis.md`,
  `checklists/requirements.md`).
- [x] D004 Apply Astra's review of `f4e2d355` ("Review response" in `research.md`).
- [x] D005 Apply the arch gate's findings at `684ae201` ("Arch gate response" in `research.md`).

## Phase 1: tests first

- [x] T001 Restore the spec 167 expectations in `tests/unit/test_recall_gaps.py`.
  Both `Read, Bash, mcp__server__tool` and its `Bash(*)` variant stay evidenced.
- [x] T002 Write `tests/unit/test_within_agent_evidence.py`, story 1:
  - `Read, Bash(npx tsc*)`, `(npx tsc:*)`, `(npx tsc *)`, `(npx tsc --noEmit *)`: the `Read ->
    shell` exfiltration row is possible, its sink egress fact has source `unknown` and reason
    `runtime_arguments`, and the execution row is byte-equal to the rule-off row;
  - `Read, Bash(npx tsc *)` with `Write`, `Edit`, `MultiEdit`, `NotebookEdit` or an
    unscoped shell keeps the evidenced row;
  - `Read, Bash(npx tsc --noEmit)`: no exfiltration row with the rule on or off;
  - outside the rule, byte-equal on and off: `Bash(npx:*)`, `Bash(npx unknown-tool*)`,
    `Bash(npx tsc-foo*)`, `Bash(npx -y tsc*)`, `Bash(npx tsc && curl*)`,
    `Bash(npx tsc; curl *)`, `Bash(npx tsc $(x)*)`, a quoted argument, a second wildcard,
    `Bash(npm run lint*)`, `Bash(git *)`, `Bash(curl:*)`;
  - a role override for the scoped shell: byte-equal on and off;
  - an agent with no `tools` key and an agent with `tools: "*"`, each analysed with an
    inventory whose snapshot grants hold `Bash(npx tsc*)`: byte-equal on and off.
- [x] T003 Extend the file, story 2:
  - `Read, Bash, mcp__server__widget`, `Read, Bash(*), mcp__server__widget`,
    `Read, PowerShell, mcp__server__widget` and another client's shell name: `Read -> shell`
    remains evidenced;
  - byte-equal on and off: a named MCP tool with a read verb, alone and beside an unrelated one;
    `mcp__server__*`; `mcp__server`; an added `WebFetch`; an added `WebSearch`; a tool that maps
    to `http_request`;
  - an agent with no `tools` key and an agent with `tools: "*"`, each with and without snapshot
    grants that hold `mcp__server__widget`: byte-equal on and off;
  - effective role evidence: an override giving the named MCP tool `source` or `egress`, a
    catalogue summary whose metadata roles hold `egress`, and both together: byte-equal on and
    off, including an override giving it only `high_impact` or no roles;
  - an override or summary giving the shell itself `egress`: byte-equal on and off;
  - a guard that restricts the companion (`restricted_support`): byte-equal on and off.
- [x] T004 Extend the file, pairs and order:
  - unit flag: `Read, Bash(npx tsc*), Bash(gh *)` keeps an evidenced exfiltration row, and
    `Read -> Bash(gh *)` is byte-equal on and off;
  - adding `Glob` to a story 1 or story 2 fixture: the pairs that existed before keep their
    tier, the unit flag is the same, and the new `Glob -> sink` pair is asserted separately as
    possible for the compiler and evidenced for the MCP-supported shell;
  - a reversed `tools` list and a repeated grant give the same set of (tier, type, pair) rows;
  - an already-possible disclosure row into a targeted sink keeps its tier;
  - FR-006: a different description and prompt body give byte-equal rows.

## Phase 2: the rule (US1, US2)

- [x] T005 Add `_LOCAL_CHECK` and `weak_send` to `chain_evidence.py` with the `shortcut:` comment.
- [x] T006 Add `within_agent` to `ToolChainAnalyzer`, the call in `_policy_chains` that weakens
  only the required egress fact, and the FR-001 declaration check in
  `agent_analysis` (T001 to T004 green). Grep every construction of
  `ToolChainAnalyzer` and list the callers in the PR body.

## Phase 3: nothing else moves (US3)

- [x] T007 [P] Rule on against rule off, byte-equal:
  - session findings for a parent with subagents that hold the grants of stories 1 and 2, with
    hand-offs in both directions;
  - catalogue rows (`Read, WebFetch`) and a definition that has both catalogue and typed rows;
  - an inherited agent;
  - the default audit (no typed chains) on the fixtures of stories 1 and 2 and on the
    repository's existing audit fixtures.
- [x] T008 [P] Permitted-field test: for every fixture of T002 and T003, rows differ between rule
  on and off only on targeted rows and only in `tier`, `evidence.facts` and
  `evidence.promote_by`; `role_evidence`, `roles`, `flow`, `sink_ports`, the destination record,
  `evidence.guards`, `risk_score` and row order are equal. The fixtures include
  `Read, Bash, mcp__server__widget` with an ask rule on the MCP tool alone: the row stays evidenced,
  its egress fact keeps `supported_by`, and `evidence.guards` and the CC001 finding's guards
  still list the rule.
- [x] T009 [P] Rule off against the base: every typed row of the fixtures in
  `tests/unit/test_recall_gaps.py` matches the original assertions.
- [x] T010 `ziran audit <fixture> --typed-chains --tier all --format json` lists each demoted row
  with `tier: possible`, and SARIF carries the same tier.

## Phase 4: docs

- [x] T011 [P] `docs/migration/within-agent-evidence.md`: what moves to the possible tier, how to
  see it (`--tier all`), and why both spec 167 cases stay evidenced.
- [x] T012 [P] One sentence each in `docs/migration/shell-send.md`, `docs/concepts/tool-chains.md`
  and the `--typed-chains` row of `docs/reference/cli.md`.

## Phase 5: security review

- [x] T014 Test all seven excluded tools, including Mocha with `-n` and Vitest with `Write`,
  then restrict the local check to the stock compiler name `tsc`.
- [x] T015 Remove the MCP demotion and its vocabulary. Test that opaque names,
  names missed by the old token check and known send names all keep their evidence.
- [x] T016 Test skills and exclude them at the audit boundary.
- [x] T017 Align the spec, plan, research, contract and migration guidance. Run focused and
  parity tests, strict type checking, lint and security checks.
- [x] T018 Check the declared grants for writers and unscoped shells before enabling
  the compiler rule. Verify the existing calibration size test without changing its cap.

## Follow-up in taoq-ai/ziran-paper

T013 runs on the merged SHA in taoq-ai/ziran-paper. Follow the last section of `spec.md` for
the components, split, freeze, tune run, single locked measure run and decision. Before using
any bound for the held-out decision, the report must verify that the scorer returned 95%
confidence intervals for C1, C2 and C3 for each label source (panel and rater A) in each arm
(candidate 6 and arm A). Nothing from that run is written to this repository.

## Requirement coverage

| Requirement | Tasks |
| --- | --- |
| FR-001 | T002, T003 (inheriting agents), T006, T007, T016 |
| FR-002 | T002, T005, T014, T018 |
| FR-003 | T001, T003, T008, T015 |
| FR-004 | T002, T003, T008 (guard evidence), T010 |
| FR-005 | T007, T008, T009 |
| FR-006 | T004 |
| FR-007 | T003 (restricted support), T009 (existing guard cases) |
| SC-001 | T002 to T004, T014 to T018 |
| SC-002 | T009 |
| SC-003 | T007, T016 |
| SC-004 | T013 |

## Dependencies

T001 to T004 before T005; T005 before T006; T007 to T010 after T006; docs any time after T006.
