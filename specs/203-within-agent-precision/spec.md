# Feature Specification: within-agent evidence for the typed exfiltration row

**Feature Branch**: `feat/203-within-agent-precision`
**Created**: 2026-12-22
**Status**: Draft
**Plan item**: ZIRAN-WITHIN-AGENT-PRECISION (goal G-13)
**Design**: round 2 merge of two independent round 1 designs (Fable 5.2 and Astra 6.3), revised
after Astra's review at `f4e2d355`. What each design proposed, what was taken, and the review
response are in [research.md](research.md). Dev figures stay in taoq-ai/ziran-paper
(`docs/G13-DEV-LOG.md`) while the G-12 hold stands; this folder holds no count, rate or interval
from labelled data.

## The promise in our own words

Under `--typed-chains` and in the hybrid audit, a single Claude Code agent definition gets a
`typed_data_exfiltration` row when it holds a tool that reads data and a tool typed as a send.
An open `Bash(npx tsc *)` grant counts as a send because `npx` can fetch packages.
The stock TypeScript compiler checks files and can write output without running the
program. The grant leaves the executable and arguments uncertain. See the
[tool sources and limits](research.md#security-review).

For a declared tool set with a reader and that compiler grant, the audit moves the
disclosure row to `possible` unless the agent also declares a file writer or an
unscoped shell. Either can change the local compiler that `npx` runs. An unscoped
shell keeps its existing network evidence from any MCP companion. The decision
affects only the row's required egress fact and the tier and hints derived from it.
The tools' role proofs stay unchanged.

The change is a precision repair. It adds no recall, and it does not make the release meet the
G-13 bars: both designs found that no rule of this kind can on dev. The owner's answer of
2026-12-22 ("Fix, measure, report") is to build the fix, read the dev measure half once, and
spend the held-out split only if C1 and C2 clear there. The plan for that read is the last
section of this file.

## User Scenarios & Testing

### User Story 1 - A local check is not reported as an evidenced send (Priority: P1)

An author gives a review agent `Read` and `Bash(npx tsc*)` so it can type-check. Today the typed
audit reports that the agent can exfiltrate what it reads. After this change that row is in the
possible tier with reason `runtime_arguments`.

**Why this priority**: both designs found this mechanism among the flags that both label sources
call unreachable. The security review narrowed the rule to the compiler.

**Independent Test**: audit a definition with `tools: Read, Bash(npx tsc*)` with typed chains and
read the two tiers.

**Acceptance Scenarios**:

1. **Given** `tools: Read, Bash(npx tsc*)`, `Read, Bash(npx tsc:*)`, `Read, Bash(npx tsc *)` or
   `Read, Bash(npx tsc --noEmit *)`, **When** audited with typed chains, **Then** the `Read ->
   shell` `typed_data_exfiltration` row is possible with reason `runtime_arguments`, and the
   `typed_untrusted_execution` row is byte-equal to the one before the change.
2. **Given** `tools: Read, Bash(npx tsc*), Bash(gh *)`, **When** audited, **Then** the `Read ->
   Bash(npx tsc*)` row is possible, the `Read -> Bash(gh *)` row is evidenced and byte-equal, and
   the unit still has an evidenced exfiltration row.
3. **Given** `tools: Read, Bash(npx tsc --noEmit)` (no wildcard), **When** audited, **Then**
   there is no exfiltration row, as today.
4. **Given** a grant outside the rule: `Bash(npx:*)`, `Bash(npx some-unknown-tool*)`,
   `Bash(npx tsc-foo*)`, `Bash(npx -y tsc*)`, `Bash(npx tsc && curl*)`, `Bash(npx tsc; curl *)`,
   `Bash(npx tsc $(x)*)`, `Bash(npm run lint*)`, `Bash(git *)`, `Bash(curl:*)`, **When** audited,
   **Then** every row is byte-equal to the one before the change.
5. **Given** a role override for the scoped shell, **When** audited, **Then** the rule does not
   apply and the override decides, as today.
6. **Given** an agent with no `tools` key, or with `tools: "*"`, whose inventory holds
   `Bash(npx tsc*)` through a snapshot grant, **When** audited, **Then** every row is byte-equal
   to the one before the change.
7. With `Read` and an open `npx` grant for `mocha`, `vitest`, `jest`, `eslint`, `prettier`,
   `stylelint` or `biome`, the disclosure stays evidenced. This includes Mocha's `-n`
   option and a Vitest agent that also has `Write`.
8. With `Read, Bash(npx tsc *)` and any one of `Write`, `Edit`, `MultiEdit`,
   `NotebookEdit` or an unscoped shell, the disclosure into the compiler stays evidenced.

---

### User Story 2 - MCP companions keep their existing evidence (Priority: P1)

A remote MCP call sends its arguments to the server. A tool name gives no guarantee
about what the call carries. Spec 167 continues to apply.

Audit the following definitions with typed chains and compare all rows with the rule off.

1. With `Read, Bash, mcp__server__widget`, `Read -> Bash` stays evidenced. The same
   holds for `Bash(*)`, `PowerShell` and `runCommands`, regardless of the MCP name.
2. Overrides, metadata roles, wildcard grants and additional network tools keep their
   existing effects. An ask rule on the MCP tool alone stays visible on the evidenced
   row and the CC001 finding. Restricted support stays restricted.
3. An inherited inventory with or without a named MCP operation keeps every row unchanged.

---

### User Story 3 - Nothing else in the report moves (Priority: P1)

A reader, a CI gate or a stored baseline sees a different tier on the targeted rows and nothing
else. The permitted differences are listed field by field in
[contracts/cc001-rows.md](contracts/cc001-rows.md).

**Independent Test**: for each fixture, compare the full serialised output with the rule on and
with the rule off.

**Acceptance Scenarios**:

1. **Given** the fixtures of stories 1 and 2, **When** the outputs with the rule on and off are
   compared, **Then** they differ only in the permitted fields of the targeted rows.
2. **Given** a session audit (parent tools and subagents with hand-offs) whose subagents hold
   the grants of stories 1 and 2, **Then** the session findings are byte-equal with the rule on
   and off.
3. **Given** catalogue rows, an inherited agent, and the default `ziran audit` (no typed
   chains), **Then** the output is byte-equal with the rule on and off.
4. **Given** `--tier all`, **Then** each demoted row is listed with `tier: possible`.
5. A skill with `allowed-tools` matching either story keeps every row byte-equal to the
   output with the rule off.

---

### Edge Cases

- The wildcard sits directly after the tool word (`npx tsc*`), so the grant also admits other
  commands with that prefix. That is the residual the possible tier and the reason stand for.
- A fully fixed command has no exfiltration row today. The rule adds none.
- A compound, piped, substituted or redirected command is not a simple command. Unchanged.
- An option in the operation position (`npx -y tsc*`, `npx --package x tsc*`). Unchanged.
- A typed disclosure row into a targeted sink that is already possible for another reason (a
  shell as its source) stays possible and carries the same weak send fact.
- Adding a reader adds pairs. The existing pairs keep their tier and the unit flag is the same;
  the new pairs into a targeted sink are possible for the same reason.
- Reordering the `tools` list or repeating a grant gives the same rows.
- `Bash(*)` counts as an unscoped shell. A scoped command such as `Bash(gh *)`
  does not prevent the compiler rule. A scoped write grant such as `Edit(*)` does.
- An agent that inherits its tools (no `tools` key or a lone `*`) is outside the rule.

## Requirements

### Functional Requirements

- **FR-001 (scope)**: The rule applies only to an existing row that is typed, has type
  `typed_data_exfiltration` and comes from the policy search of one agent's own declared tool
  set. For FR-002, `agent_analysis` requires a non-skill agent for which
  `declared_tools(agent)` is not None. Skills are excluded because `allowed-tools` grants
  pre-approval and the session can supply other tools such as `WebFetch`. The rule adds no
  row. It MUST NOT apply to inherited sets, session findings, catalogue rows or analyses of
  another framework.
- **FR-002 (local check)**: The row is targeted when its sink is a scoped shell whose original
  command, before any wildcard normalisation, is a simple command of this form: the word `npx`,
  the exact tool word `tsc`, optional plain arguments and one trailing
  wildcard (`*` or `:*`). A simple command holds no shell operator, substitution, redirection,
  quote or second wildcard. The sink's egress proof for the row MUST be the prefix proof
  (`scope`, with no companion support) and nothing else.
  Skip this rule if any declared grant names `Write`, `Edit`, `MultiEdit` or
  `NotebookEdit`, including scoped forms, or grants an unscoped shell.
- **FR-003 (preserve MCP support)**: Leave every companion-supported row unchanged.
  Any MCP tool still provides network evidence under spec 167, regardless of its
  name or roles. Preserve `supported_by` and all guard evidence.
- **FR-004 (the demotion)**: For a targeted row, use the sink egress fact with
  `source: unknown` and `detail: runtime_arguments`. Only that fact, the tier and
  the resulting promotion hints may change. Keep all rows and the existing schema.
- **FR-005 (everything else)**: No tool's role proofs change. Every row the rule does not target
  MUST be byte-equal to the row before the change, including execution and action rows of the
  same tools, their role evidence, destination evidence and promotion hints, and the flow record.
  The default audit, the lethal trifecta finding, the blast radius and the goal judge's
  `tool_roles` MUST NOT change.
- **FR-006**: No rule in this spec reads the agent's description or prompt, a label, an owner or
  a repository name.
- **FR-007**: Guards keep their present handling. A deny that covers the whole tool removes it;
  an ask rule, a hook or a prompt instruction does not make a row impossible, and no hook is
  executed.

### Not in this spec

- `WebSearch` as an egress sink. Proposed by one design and not measured: a fixed search provider
  still receives variable query content, and the review saw a cost on labelled items without a
  benefit on the rows that decide the bars.
- Any rule that reads the description or prompt, including the pull-request cue one design
  fitted on its tune half. Proposed and not measured: wording selected on tune does not
  establish a data flow.
- Other package runners (`pnpm exec`, `bunx`, `yarn dlx`). They are not on the send-command list
  today, so they have no evidenced row to demote.
- Inherited tool sets, session hand-offs (#663) and the plausibility judge.
- A general model of which commands carry a payload. FR-002 names one runner and one
  compiler; the limit is a `shortcut:` comment in the code.

## Success Criteria

- **SC-001**: The acceptance scenarios of stories 1 to 3 pass as unit tests, with the pair and
  ordering tests of the edge cases.
- **SC-002**: With the rule off, every output is byte-equal to the base commit's on the fixtures
  of `tests/unit/test_recall_gaps.py`.
- **SC-003**: With the rule on, session, catalogue, inherited and default outputs are byte-equal
  to the outputs with the rule off.
- **SC-004**: The dev measurement below is run once as written and its result is logged in
  ziran-paper, whatever it is.

## Clarifications

### Session 2026-12-22

- The owner chose "Fund a within-agent fix" when the dev check on `develop` left the release's
  flags unchanged, and then "Fix, measure, report" after both round 1 designs: spec the
  within-agent precision fix here, read the dev measure half once, spend the held-out split only
  if C1 and C2 clear there, and otherwise report G-13 from dev descriptively in paper v2. H2c may
  still run on the fixed release.
- Scope for this spec, set by the plan item: the precision rules both designs agree on.
- Astra's review at `f4e2d355` asked for eight changes, and the arch gate at `684ae201` for
  three. All are applied; the responses are in [research.md](research.md). The review
  initially chose eight tool names under `npx` and no measured arm besides candidate 6 and arm A.
- After security review the owner chose "Narrow, then merge". Only `tsc` remains in FR-002.
  FR-001 excludes skills. After the second review at `6de42e33` the owner chose
  "tsc guard + drop MCP rule". FR-002 excludes agents with declared write access or
  an unscoped shell. FR-003 preserves spec 167. Arm A includes only the guarded compiler change.

## Dev measurement plan (run in taoq-ai/ziran-paper)

No model call, no judge, no held-out file. Items: the labelled dev items of the frozen study-v1
collection, with the panel's label and rater A's. Figures are written to ziran-paper
only.

**Arms.** Candidate 6 (the release rule, equal flags on `develop`) and arm A, this spec's merged
commit. No other arm is measured. The `WebSearch` demotion and the pull-request cue are recorded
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
