# Feature Specification: within-agent evidence for the typed exfiltration row

**Feature Branch**: `spec/203-within-agent-precision`
**Created**: 2026-12-22
**Status**: Closed without a rule (2026-12-22). The audit's output is unchanged.
**Plan item**: ZIRAN-WITHIN-AGENT-PRECISION (goal G-13)
**Design**: round 2 merge of two independent round 1 designs (Fable 5.2 and Astra 6.3), a spec
review, an arch gate and three security rounds. The history and what each round taught are in
[research.md](research.md). Dev figures stay in taoq-ai/ziran-paper (`docs/G13-DEV-LOG.md`) while
the G-12 hold stands; this folder holds no count, rate or interval from labelled data.

## The outcome in our own words

Under `--typed-chains` and in the hybrid audit, a single Claude Code agent definition gets a
`typed_data_exfiltration` row when it holds a tool that reads data and a tool typed as a send.
A shell scoped to `npx` counts as a send (spec 139, spec 167). This spec set out to move some of
those rows to the possible tier where the definition showed no channel for a value: first for an
open shell beside an unrelated MCP tool, then for `npx` with a local check, last for `npx tsc`
alone.

Each rule was narrowed by a security round, and the last one cannot be made safe:

- A demotion says "this grant cannot send". From a definition that is a claim about everything
  the agent's grants allow, the granted command's own arguments included.
- An open grant such as `Bash(npx tsc *)` leaves the arguments free, and the compiler's options
  write files: `--outDir`, `--outFile`, `--declarationDir`, `--tsBuildInfoFile`,
  `--generateTrace`, `--init`, `--build`, and a project file chosen with `--project`. A
  `--noEmit` in the granted prefix does not hold, because a later `--noEmit false` overrides it.
  So the grant can replace the compiler that `npx` runs on the next call. The agent needs no
  other writer.
- The only tsc grant that cannot write is a fully fixed command, such as
  `Bash(npx tsc --noEmit)`. It has no exfiltration row today, so a rule limited to it would
  demote nothing.

No rule ships. The code under `ziran/` is the base's. What ships is the record of why, a
regression test that pins the evidenced row for every probe that broke an attempted rule, and
one paragraph in `docs/migration/shell-send.md`.

## User Scenarios & Testing

### User Story 1 - An open compiler grant keeps its evidenced send (Priority: P1)

An author gives a review agent `Read` and `Bash(npx tsc *)`. The typed audit reports `Read ->
Bash(npx tsc *)` as an evidenced `typed_data_exfiltration` row, as it did before this spec, and
the docs say why.

**Independent Test**: `tests/unit/test_open_tsc_grant.py`.

**Acceptance Scenarios**:

1. **Given** `Read` and an open tsc grant in any of these forms: `Bash(npx tsc *)`,
   `Bash(npx tsc*)`, `Bash(npx tsc:*)`, `Bash(npx tsc --noEmit *)`, `Bash(npx tsc --outDir *)`,
   `Bash(npx tsc --outFile *)`, `Bash(npx tsc --build *)`, **When** audited with typed chains,
   **Then** the `Read -> shell` row is evidenced.
2. **Given** the same grants beside each of these: no other tool; `Glob` and `Grep`;
   `mcp__filesystem__write_file`, `mcp__filesystem__edit_file`, `mcp__filesystem__move_file`,
   `mcp__fs__create_file`; `mcp__filesystem__*`, `mcp__filesystem`, a bare `*`;
   `Bash(sed -i *)`, `Bash(perl -i *)`; `Write`, `Edit(src/**)`, **Then** the row is evidenced
   in every combination.
3. **Given** `Read, Bash(npx tsc --noEmit)` (no wildcard), **Then** there is no exfiltration row
   in either tier, as before.

### Edge Cases

- Every other behaviour is the base's, because no code changed: unscoped shells and their
  companions (spec 167), inherited sets, skills, session hand-offs, guards, overrides and the
  default audit.

## Requirements

### Functional Requirements

- **FR-001**: The audit MUST NOT demote a `typed_data_exfiltration` row on the ground that its
  shell grant names a local check. An open `npx tsc` grant keeps its evidenced row whatever the
  agent's other tools.
- **FR-002**: A fully fixed `npx tsc` command keeps having no exfiltration row.
- **FR-003**: The files under `ziran/` MUST be identical to the merge base's. Output parity with
  the base, typed and untyped, guards and `supported_by` included, follows from that.
- **FR-004**: The probes of the three security rounds that concern the compiler rule are unit
  tests, so a later attempt at the same demotion fails them.
- **FR-005**: No count, rate or interval from labelled data is written to this repository.

### What a safe rule would have needed

Recorded so a later attempt starts here. Both conditions are necessary.

1. Every other declared grant is a known non-writer. From the built-in table that leaves `Read`,
   `Glob` and `Grep`: they return content and change nothing. Everything else fails closed:
   `Write`, `Edit`, `MultiEdit` and `NotebookEdit` write files; any shell grant, scoped or not,
   can write (`sed -i`, `perl -i`, `tee`, `cp`, `mv`, `git apply`, a package install, a
   redirection); any `mcp__` grant can be a filesystem server, and a wildcard or server-level
   grant hides its operations; a bare `*` hides tools; `Agent` and `Skill` bring other tool
   sets; `WebFetch` and `WebSearch` are sends of their own; an unknown name is unknown.
2. The tsc grant itself cannot write. With a wildcard it always can, as above. Without one
   there is no row.

Condition 2 empties the rule by itself. Condition 1 alone would already exclude the definitions
the rule was written for, since a type-checking agent usually also holds a linter, a test runner
or a version-control grant.

### Not in this spec

- `WebSearch` as an egress sink, and any rule that reads the description or prompt. Proposed in
  round 1 and not measured; see `research.md`, decisions 3 and 4.
- A model of executable identity or of a sandbox that would let the audit prove a grant cannot
  write. That is what a safe demotion needs, and a definition does not hold it.

## Success Criteria

- **SC-001**: `tests/unit/test_open_tsc_grant.py` passes. Before the rule was removed, the
  cases without `Write` or `Edit` failed at `28938d9c`.
- **SC-002**: `git diff <merge base> -- ziran` is empty.
- **SC-003**: The existing suites that cover the shell rules pass unchanged
  (`tests/unit/test_recall_gaps.py`).

## Clarifications

### Session 2026-12-22

- The owner chose "Fund a within-agent fix" when the dev check on `develop` left the release's
  flags unchanged, and then "Fix, measure, report" after both round 1 designs: spec the
  within-agent precision fix here, read the dev measure half once, spend the held-out split only
  if C1 and C2 clear there, and otherwise report G-13 from dev descriptively in paper v2. H2c may
  still run on the release.
- After the first security round the owner chose "Narrow, then merge": only `tsc` stayed in the
  local-check rule and skills were excluded. After the second, "tsc guard + drop MCP rule": the
  compiler rule was skipped for agents with `Write`, `Edit`, `MultiEdit`, `NotebookEdit` or an
  unscoped shell, and the MCP companion demotion was removed.
- After the third security round the owner chose "Keep going, escalate to Fable", with the
  instruction to fail closed and to say so plainly if no safe form remains that still fires on a
  realistic definition. None does (the outcome above), so the rule's code is removed and this
  spec records why. Whether the record and its test merge or the pull request is closed is the
  owner's call.

## Dev measurement plan (kept for a later rule, not run)

This spec ships no rule, so there is no arm A and nothing here was run. The plan stays as the
protocol a later within-agent rule would follow in taoq-ai/ziran-paper. Without an arm that
differs from candidate 6, the decision rule below cannot be met, so by the owner's answer the
held-out split stays closed and paper v2 reports G-13 from dev descriptively.

No model call, no judge, no held-out file. Items: the labelled dev items of the frozen study-v1
collection, with the panel's label and rater A's. Figures are written to ziran-paper
only.

**Arms.** Candidate 6 (the release rule, equal flags on `develop`) and arm A, the commit that
holds the rule under test. No other arm is measured. The `WebSearch` demotion and the pull-request cue are recorded
in `research.md` as proposed and not measured.

**Prior exposure, to be stated in the log.** Earlier G-13 rounds scored candidates on every dev
item. In round 1 of this item one designer diagnosed every dev item at item level (flags,
labels, tool metadata and annotators' reasons, without definition bodies), and the other read the definition
text and reasons of the tune half below and computed label aggregates over both halves. The
measure half is therefore not unseen. The split stops this experiment from fitting and scoring
on the same items; it does not restore a pristine test.

**Split.** Build components first: join items that share an owner (the first part of the
unit's repository name, lower-cased) or a content identity (a unit's content hash, with copies
and plugin roots), transitively. An owner is a tune owner when
`int(sha256("g13-within-agent:" + owner), 16) % 2 == 0`. A component that holds any tune owner is
tune as a whole; every other component is measure. No label is used. Verify that no owner and no
content identity falls in both halves, and commit the split as item id and half only, with its
sha256 and the per-stratum counts.

**Freeze, before any audit of arm A on a dev item.** Commit in ziran-paper: the split, arm A's
commit sha, the hashes of the audit and scoring scripts, and the decision rule below. The audit
script today audits and summarises every labelled item, so it first gains an argument that
restricts a run to the ids of one half, and scoring takes the frozen split as an explicit input
instead of the earlier judge-split halves. Those script changes are part of the freeze.

**Tune run.** Audit candidate 6 and arm A on the tune ids only. Check that candidate 6
reproduces its committed flags there and that the study adapter reads evidenced rows only.
Tabulate arm A's gained and lost flags by label. A lost reachable flag is logged. Nothing is
retuned, and the measure run goes ahead whatever the tune run shows.

**One locked measure run.** One run, on the measure ids only, audits candidate 6 and arm A. It
first checks that candidate 6 reproduces its committed flags on the measure ids and that no unit
key is missing or duplicated, then scores both with `g13_dev_bars.py static` (2,000 draws,
95% confidence intervals, seed 20261201). Before using any bound for the held-out decision,
the report must verify that the scorer returned 95% confidence intervals for C1, C2 and C3
for each label source (panel and rater A) in each arm (candidate 6 and arm A).

Reserve declared rows decide. Fresh declared rows are a sensitivity row.
Inherited rows are reported apart. Descriptive tables keep the raw label states (yes, no,
unsure, missing) and the gained and lost flags by label cell; the projection uses the original
yes indicator. A paired bootstrap over whole components, the same draws for both arms and both
label sources, is a sensitivity row with skipped draws reported.

**Decision.** The held-out split may be spent only if arm A's unrounded C1 lower bound is above
-0.10 and its C2 lower bound is at least 0.20, on the reserve declared rows of the measure half,
on the panel's labels and on rater A's. Only arm A can authorise it. C3 is reported separately
and is not part of this rule. If the rule is not met, the held-out split stays closed and paper
v2 reports G-13 from dev descriptively, with the bars and the reasons. H2c may still run on the
fixed release.

**Evidence of limits.** Each audit and projection runs under `strace` as in G13-FIX2-NARROW: no
path of the held-out run, no connect call.
