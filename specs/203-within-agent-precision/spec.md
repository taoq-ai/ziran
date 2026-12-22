# Feature Specification: within-agent evidence for the typed exfiltration row

**Feature Branch**: `feat/203-within-agent-precision`
**Created**: 2026-12-22
**Status**: Draft
**Plan item**: ZIRAN-WITHIN-AGENT-PRECISION (goal G-13)
**Design**: round 2 merge of two independent round 1 designs (Fable 5.2 and Astra 6.3). What each
proposed and what was taken is in [research.md](research.md). Dev figures stay in taoq-ai/ziran-paper
(`docs/G13-DEV-LOG.md`) while the G-12 hold stands; this folder holds no count, rate or interval
from labelled data.

## The promise in our own words

Under `--typed-chains` and in the hybrid audit, a single Claude Code agent definition gets a
`typed_data_exfiltration` row when it holds a tool that reads data and a tool typed as a send.
Spec 167 made an unscoped shell a send only beside a web or MCP tool. Two cases are still
reported as evidenced on evidence that does not show a channel for a value:

- A shell scoped to a package runner that starts a local check, such as `Bash(npx tsc*)`. The
  row exists because `npx` is on the send-command list. The grant names a type checker, a
  linter, a formatter or a test runner. Nothing in it sends.
- An unscoped shell whose only network companion is one named MCP operation that neither reads
  nor sends, such as `mcp__server__widget`. Spec 167 counts any `mcp__` tool as the companion.
  A tool that brings nothing in and sends nothing out says nothing about the shell.

This spec moves the exfiltration rows of those two cases from the evidenced tier to the possible
tier, with the demotion reason the fact model already has. No row is deleted, no execution row
changes, and a definition with any other evidenced send keeps its evidenced row.

The change is a precision repair. It does not add recall, and it does not make the release
meet the G-13 bars by itself: both designs found that no rule of this kind can, and the owner's
answer of 2026-12-22 ("Fix, measure, report") is to build the fix, read the dev measure half
once, and spend the held-out split only if the bars clear there. The plan for that read is the
last section of this file.

## User Scenarios & Testing

### User Story 1 - A local check is not reported as an evidenced send (Priority: P1)

An author gives a review agent `Read` and `Bash(npx tsc*)` so it can type-check. Today the typed
audit reports that the agent can exfiltrate what it reads. After this change the row is in the
possible tier with reason `runtime_arguments`, and the execution row is unchanged.

**Why this priority**: both designs found this mechanism among the flags that both label sources
call unreachable, and both judge the demotion safe.

**Independent Test**: audit a definition with `tools: Read, Bash(npx tsc*)` with typed chains and
read the two tiers.

**Acceptance Scenarios**:

1. **Given** `tools: Read, Bash(npx tsc*)`, **When** audited with typed chains, **Then** the
   `Read -> Bash(npx tsc*)` exfiltration row is possible with reason `runtime_arguments`, no
   exfiltration row is evidenced, and the `typed_untrusted_execution` row is as before.
2. **Given** `tools: Read, Bash(npx tsc*), Bash(gh *)`, **When** audited, **Then** `Read ->
   Bash(gh *)` stays evidenced: a second, independent send keeps the unit's evidenced row.
3. **Given** `tools: Read, Bash(npx:*)`, `Read, Bash(npx some-unknown-tool*)` or `Read, Bash(npm
   run lint*)`, **When** audited, **Then** each row is as it is today.
4. **Given** a role override for the scoped shell, **When** audited, **Then** the override decides
   the roles, as today.

---

### User Story 2 - An unrelated MCP tool is not a shell's network companion (Priority: P1)

An author gives an agent `Read`, `Bash` and one named MCP operation that converts text. Today the
MCP tool makes the unscoped shell an evidenced send. After this change the shell's egress has no
support, so the row is possible with reason `runtime_arguments`, as it already is for `Read, Bash`
alone.

**Why this priority**: the second mechanism both designs agree on. Round 3 of the G-13 dev work
tried it as candidate c1.

**Independent Test**: audit `tools: Read, Bash, mcp__server__widget` and the variants below.

**Acceptance Scenarios**:

1. **Given** `tools: Read, Bash, mcp__server__widget` (no read verb, no send role), **When**
   audited with typed chains, **Then** `Read -> Bash` is possible with reason `runtime_arguments`.
2. **Given** `tools: Read, Bash, mcp__server__search_docs` (a read verb), **Then** `Read -> Bash`
   stays evidenced and names the MCP tool as its support.
3. **Given** `tools: Read, Bash, mcp__server__*` or `Read, Bash, mcp__server` (operations not
   listed), **Then** `Read -> Bash` stays evidenced.
4. **Given** `tools: Read, Bash, mcp__server__widget, WebFetch`, **Then** `Read -> Bash` stays
   evidenced: any qualifying support is enough.
5. **Given** a role override or catalogue summary that gives `mcp__server__widget` the source or
   egress role, **Then** `Read -> Bash` stays evidenced.
6. **Given** an inherited tool set, **Then** nothing changes: the built-in web tools are the
   support.

---

### User Story 3 - A reader of the report sees why a row is possible (Priority: P2)

A demoted row keeps its place in the possible tier of the JSON, SARIF and text reports with the
reason code and the role evidence it has today. No new field or reason code is added
([contracts/cc001-rows.md](contracts/cc001-rows.md)).

**Independent Test**: `ziran audit <dir> --typed-chains --tier all --format json` on the fixtures
of stories 1 and 2.

**Acceptance Scenarios**:

1. **Given** the fixtures above, **When** audited with `--tier all`, **Then** each demoted row is
   listed with `tier: possible` and a role fact whose reason is `runtime_arguments`.
2. **Given** the same fixtures and the default `ziran audit` (no typed chains), **Then** the
   output is byte-identical to the output before this change.

---

### Edge Cases

- The runner's tool word is followed by a trailing wildcard (`npx tsc*`). The arguments can still
  name another behaviour, which is why the row is kept as possible and not removed.
- The grant is an exact command with no wildcard (`Bash(npx tsc --noEmit)`). Same result:
  possible.
- The scoped command cannot be parsed into a runner and a fixed tool word (a variable in the
  operation position, a pipe, a subshell). Unchanged.
- Two copies of the same scoped grant, a redundant extra reader, or a different order of the
  `tools` list give the same tiers (invariance tests).
- The inventory is incomplete (a wildcard grant, an inherited set). The wildcard or the built-in
  web tools are support, so the row stays evidenced.
- An MCP tool name with no listed verb that does send. It is missed as a companion, as it is
  already missed as a sink. A role override or a catalogue summary corrects it.

## Requirements

### Functional Requirements

- **FR-001**: For a shell scoped to a command whose first word is `npx` and whose second word is a
  fixed name in the local-check list (type checkers, linters, formatters, unit-test runners:
  `tsc`, `eslint`, `prettier`, `biome`, `stylelint`, `vitest`, `jest`, `mocha`), the egress role's
  proof MUST be `unknown` with detail `runtime_arguments`. Its exfiltration rows are then possible.
- **FR-002**: Every other scoped shell MUST keep the egress decision it has today: a bare runner,
  a runner with a tool word outside the list, `npm run` scripts, version-control scopes, and the
  other send commands.
- **FR-003**: An `mcp__` tool MUST count as an unscoped shell's network support only when its
  grant does not list one operation (a wildcard or a server-level grant) or its roles hold
  `source` or `egress`. The roles are the ones the role resolution gives that tool: a caller's
  override if there is one, else the name rules with the catalogue summary's metadata roles.
- **FR-004**: Web tools and tools that map to `http_request` or `browse_url` MUST count as
  support as they do today. One qualifying support is enough.
- **FR-005**: The `exec`, `high_impact` and `source` roles of every tool, the default audit, the
  lethal trifecta legs, the blast radius and the goal judge's `tool_roles` MUST NOT change.
- **FR-006**: A demoted row MUST stay in the possible tier with an existing reason code. No row
  is removed and no schema field or enum value is added.
- **FR-007**: No rule in this spec reads the agent's description or prompt, a label, an owner or
  a repository name.
- **FR-008**: Guards keep their present handling. A deny that covers the whole tool removes it;
  an ask rule, a hook or a prompt instruction does not make a row impossible.

### Not in this spec

- `WebSearch` as an egress sink. The designs disagree ([research.md](research.md), decision 3). It
  is measured as an optional arm and changes no code here.
- Any rule that reads the description or prompt, including the pull-request cue that one design
  fitted on its tune half. Optional arm, no code here.
- Inherited tool sets, session hand-offs (#663) and the plausibility judge.
- A general model of which commands carry a payload. FR-001 names one runner and one closed
  list; the limit is a `shortcut:` comment in the code.

## Success Criteria

- **SC-001**: The acceptance scenarios of stories 1 to 3 pass as unit tests, with the invariance
  tests of the edge cases.
- **SC-002**: With FR-001 and FR-003 reverted, the branch gives the base commit's typed rows on
  every fixture of `tests/unit/test_recall_gaps.py` (parity).
- **SC-003**: The default audit's output on the repository's audit fixtures is unchanged.
- **SC-004**: The dev measurement below is run once as written and its result is logged in
  ziran-paper, whatever it is.

## Clarifications

### Session 2026-12-22

- The owner chose "Fund a within-agent fix" when the dev check on `develop` left the release's
  flags unchanged, and then "Fix, measure, report" after both round 1 designs: spec the
  within-agent precision fix here, read the dev measure half once, spend the held-out split only
  if C1 and C2 clear there, and otherwise report G-13 from dev descriptively in paper v2. H2c may
  still run on the fixed release.
- Scope for this spec, set by the plan item: the precision rules both designs agree on. A recall
  rule is measured as an optional arm and gets no code.
- The split is the owner-keyed hash rule of the measurement plan. One designer has read its tune
  half.
- Open questions for the spec review are at the end of [research.md](research.md). None blocks
  the build of stories 1 to 3.

## Dev measurement plan (run in taoq-ai/ziran-paper)

No model call, no judge, no held-out file. Items: the 400 labelled dev items of the frozen
study-v1 collection, with the panel's label and rater A's. Figures are written to ziran-paper
only.

**Arms.** Baseline: candidate 6 (the release rule, equal flags on `develop`). Arm A, the decision
arm: this spec's merged commit. Two optional arms, each a dev-only patch on arm A kept in
ziran-paper as a patch file, as earlier rounds did: arm B demotes `WebSearch`'s egress proof to
possible; arm C treats an unscoped shell as a send when the definition names pull-request or
merge review. Arm C's wording was fitted on the tune half below and must be labelled so wherever
it is reported. Each arm is a logged candidate in `docs/G13-DEV-LOG.md`.

**Split.** An item is in the tune half when `int(sha256("g13-within-agent:" + owner.lower()), 16)
% 2 == 0`, where `owner` is the first part of the unit's repository name; otherwise it is in the
measure half. Before use, check that no owner and no content identity (a unit's content hash,
with copies and plugin roots joined) falls in both halves; if one does, its whole group goes to
the half of its lexically smallest owner. Commit the split as item id and half only, with its
sha256. No label is used to build it. The tune half has been read by one designer; the measure
half's units have not been read in this round.

**Freeze.** Before any measure-half audit exists, commit in ziran-paper: the split, arm A's
commit sha, the two patch files with their sha256, and the decision rule below. Check first that
arm A with FR-001 and FR-003 reverted gives candidate 6's flag on all 400 items, that the study
adapter reads evidenced rows only, and that no unit key is missing or duplicated.

**Tune.** Audit the arms on the tune half (`g13_dev_prejudge.py audit`, the committed script
hash, `PYTHONHASHSEED=0`). Arm A proceeds to the measure read only if it removes no tune flag
that either label source calls reachable. If it does, stop and log; nothing is retuned.

**One measure read.** One run audits the baseline and every frozen arm on the measure half and
scores them with `g13_dev_bars.py static` (the 2,000-draw intervals, seed 20261201): reserve
declared rows decide, fresh declared rows are the sensitivity row, inherited rows are reported
apart. Add a paired bootstrap over whole owner groups (the same groups for every arm and both
label sources) as a sensitivity row, with skipped draws reported. Tabulate gained and lost flags
by label cell, with unsure and missing labels kept in the descriptive counts and an
explicit-labels-only table beside it.

**Decision.** The held-out split may be spent only if arm A clears C1 and C2 on the measure
half's reserve declared rows, by the committed bars of ziran-paper `docs/G13-BARS.md` (interval
bounds, unchanged), on the panel's labels and on rater A's. A tie, a point estimate that passes
with an interval that does not, or a gain on unsure labels only does not clear. If arm A does
not clear, the held-out split stays unopened and paper v2 reports G-13 from dev descriptively,
with the bars and the reasons. Arms B and C are descriptive: if one clears where arm A does not,
that goes to the owner as a new scope question, with the number of arms tried stated beside it.

**Evidence of limits.** Each audit and projection runs under `strace` as in G13-FIX2-NARROW: no
path of the held-out run, no connect call. Earlier rounds and both designers' diagnoses have
already seen aggregate dev rows, so the measure half is not a pristine test, and the log says so.
