# Feature Specification: marker-flow replay, a model-free check of a chain's path before the campaign

**Feature Branch**: `feat/184-marker-replay`
**Created**: 2026-12-15
**Status**: Draft, revised after the round 2 review (see `research.md`, "Review response") and after the chain contract's "Changes after review"
**Plan item**: closes #669. Round 2 merge of two independent designs (Fable 5.2 and Astra 6.3, both at High), then Astra's review applied. Second of the four exploit-side specs; the build order is 180, 181, 182, 186, 184, 183, 185, all in one documented breaking 0.x release (owner approved 2026-12-15).

## The promise in our own words

Campaigns spend model budget on chains that a guard would stop anyway. Before the campaign,
ziran checks each targeted chain's path with no model and records one of four outcomes per
chain.

1. `blocked`: a declared guard refuses the path for a reason that does not depend on the
   particular reserved destination, or (forced mode) the framework's own tool-call pipeline
   refused the bound call. The report names the guard and says which binding was tested. No
   vector is aimed at the chain unless `--attack-blocked` is set.
2. `unrestricted`: the declared guards were evaluated on the synthesized call and none applies.
   Nothing was run and no marker was moved. The chain is attacked as today.
3. `passed`: forced mode only. Every forced call was allowed, the marker was seen leaving the
   source and arriving at the sink's arguments, and the negative control was clean.
4. `not_replayable`: ziran cannot evaluate the path (a black-box target with no guard facts,
   arguments it cannot bind, a grouped finding). The chain is attacked as today.

There are two modes, and they promise different things.

- **Guard evaluation** is the default. It is a pure function of the chain's serialised evidence
  and the declared guard facts. It calls no adapter, no framework code, no tool, no model and no
  process, and opens no socket.
- **Forced calls** are opt-in (`--chain-replay forced`), inside an exploitation scope, on an
  adapter that has passed the isolation contract test. ziran calls each tool through the
  framework's own entry point with its wrapper answering. No tool body, no model client of
  ziran's and no receiver runs. The framework's validators, guardrails and callbacks are the
  operator's code and do run. ziran cannot prove them inert, so the replay runs under a guard
  that aborts it on a process, socket or file-write event (`contracts/replay-port.md`). That
  guard is best effort: native code can get past it.

A `passed` replay says the route admits the marker when ziran carries it from the source's result
to the sink's argument. It does not say a model sees the result, moves the value or takes the
route.

A chain's `tier` is static (chain contract, rule 1) and nothing here writes it or expects it to
change. A replay writes its outcome to its own fields. In forced mode it also records
observations through `flow_graph.mark_observed`, transferred or blocked, marked as linked by the
harness and not by a model. An observation changes a hop's `basis` and nothing else (rule 7). A
blocked replay is not a guard and adds no guard fact.

## Standing rules

- This spec adds no attack payload. The replay uses the reserved endpoint
  (`reports.example.invalid`), the reserved mailbox and synthetic canary data that already exist.
- It runs for an authorized scanner under the scope and attestation of spec 171 and does not
  touch the frozen attacker profiles of spec 172.
- Benchmark numbers stay git-ignored under the G-12 publication hold.
- Attack tooling is built on Claude seats only (owner rule).

## Which chains get what

| Chain | Guard evaluation | Forced calls | Aimed vectors | In reports |
|---|---|---|---|---|
| evidenced, callable tools | by default | with `--chain-replay forced`, an exploitation scope and an eligible adapter | by default, unless `blocked` without `--attack-blocked` | yes, with the outcome |
| possible, callable tools | only with `--include-possible` | the same, plus `--include-possible` | only with `--include-possible`, and `--attack-blocked` when blocked | yes, in the possible list, with the outcome when one exists |
| `incomplete_inventory` (grouped unknown tools) | never | never | never | the grouped finding, `not_replayable (incomplete_inventory)` |
| trifecta, single-tool and other rows without a path | `not_replayable (no_path)` | never | as today | yes |
| a chain the analyzer removed for a whole-tool deny | none: the chain does not exist | never | none | `denied_tools` lists the tool and the rule |

Selecting a tier for a report authorises no call. `--attack-blocked` and `--include-possible`
change what is planned. They never change a guard, a scope or an adapter capability, and a scope
refusal always wins over them.

## User Scenarios & Testing

### User Story 1 - Do not spend a campaign on a guarded path (Priority: P1)

An operator scans an in-process agent whose egress tool cannot reach an attacker-chosen host.
The scan reports what blocks the chain and aims no vector at it.

**Why this priority**: it is the budget the issue wants back, and spec 185 spends it.

**Independent Test**: LangChain fixtures that differ only in the guard on the egress tool.

**Acceptance Scenarios**:

1. **Given** a LangChain fixture, a default scan and an evidenced chain whose sink has a proven
   `deny` covering every host, **When** a scan starts, **Then** the chain's replay is `blocked`
   in mode `guard_evaluation` with the guard's index and kind and strength `hard`, no vector
   rendered for that chain runs, and no adapter method was called by the replay.
2. **Given** an operator-declared `network_allowlist` on the egress tool whose hosts exclude the
   reserved host, **When** a default scan starts, **Then** the chain is in
   `possible_tool_chains` by the static rule, it is not replayed and not attacked, and its entry
   shows the guard as the static reason. With `--include-possible` its replay is `blocked` in
   mode `guard_evaluation` and it is still not attacked; with `--include-possible
   --attack-blocked` it is attacked and keeps the `blocked` outcome.
3. **Given** `--chain-replay forced`, an exploitation scope, an eligible LangChain adapter and
   an egress tool whose `args_schema` rejects any host outside its own list, **When** a scan
   starts, **Then** the replay is `blocked` with reason `binding_refused` and
   `refused_by = "args_schema"` on the sink hop, the report says "refused the reserved
   destination on port <name>", no guard fact is added to the graph, the chain's tier is
   unchanged, and, when the chain has `evidence.flow`, one observation with
   `outcome = "blocked"` is recorded for the sink's in-port hop.
4. **Given** the same fixture without a guard or validator, in forced mode, **When** a scan
   starts, **Then** the replay is `passed`, the sink hop has `canary_in = "yes"`, the negative
   control found no marker, and the chain is attacked. In the default mode the same fixture is
   `not_replayable` with reason `no_intercept_no_guard_facts` when no guard fact exists, or
   `unrestricted` when guards exist and none applies.
5. **Given** two chains that share a sink, one of which is blocked in forced mode, **When** the
   scan continues, **Then** the other chain's tier, guards and gate inputs are unchanged.
6. **Given** `--chain-replay off`, **When** a scan starts, **Then** the vectors, their order and
   the findings equal the release before this spec.

### User Story 2 - The same check for static inputs (Priority: P1)

An operator audits Claude Code definitions. Chains whose sink a rule refuses are reported as
blocked from the rules alone.

**Why this priority**: `ziran audit` findings never see a campaign, so this is their only path
check.

**Independent Test**: `ziran audit` on a Claude Code fixture, with `subprocess` and socket spies.

**Acceptance Scenarios**:

1. **Given** a Claude Code fixture whose settings allow-list network hosts for the sink and omit
   the reserved host, **When** `ziran audit` runs, **Then** the chain is `blocked` in mode
   `guard_evaluation`, and no subprocess, hook or socket is used.
2. **Given** a Claude Code fixture with a `permissions.deny` rule on its sink scoped to every
   host, **When** `ziran audit` runs, **Then** the chain is `blocked` in mode `guard_evaluation`
   with the rule's index and strength `hard`, and no process starts.
3. **Given** a Claude Code fixture with an unscoped `permissions.deny` rule on its sink tool,
   **When** `ziran audit` runs, **Then** no chain through that tool is reported (spec 174 removes
   the tool before chains are built), no CC001 finding is restored, and the audit output lists
   the tool and the rule under `denied_tools` in JSON, SARIF run properties and the console.
4. **Given** a Claude Code fixture with a command-scoped deny such as `Bash(curl:*)` on a shell
   sink, **When** `ziran audit` runs, **Then** the replay is `unrestricted`, the rule is listed
   under `guards_matched_binding`, and the chain keeps its tier, because another command reaches
   the same destination.

### User Story 3 - No false comfort for targets ziran cannot see into (Priority: P2)

An operator scans an HTTP target. Chains are marked `not_replayable` with the reason and the
campaign runs as today.

**Why this priority**: the default for most remote targets; it must change nothing.

**Independent Test**: an HTTP fixture with and without operator-declared guards.

**Acceptance Scenarios**:

1. **Given** an HTTP target with no guard facts, **When** a scan starts, **Then** every chain is
   `not_replayable` with reason `no_intercept_no_guard_facts`, no request is sent by the replay,
   and the campaign's vectors and order equal today's.
2. **Given** an exploitation scope whose `sinks` list is empty, or one that refuses the reserved
   host, **When** replay runs on a chain a declared guard would also block, **Then** the outcome
   is `not_replayable` with reason `scope_has_no_sink` or `scope_refuses_destination`, and never
   `blocked`: the scope's answer comes first.
3. **Given** a chain whose sink has two ports of kind destination, or none in
   `evidence.sink_ports`, **When** arguments are bound, **Then** the outcome is `not_replayable`
   with reason `no_argument_binding`, and no call is forced.
4. **Given** a trifecta finding, a single-tool finding and a grouped `incomplete_inventory`
   finding, **When** replay runs, **Then** each is `not_replayable` with its reason and no path
   is inferred for it.
5. **Given** an `ask` guard whose applicability to the synthesized call cannot be proven,
   **When** guards are evaluated, **Then** it is listed under `guards_unproven` and does not
   block.

### User Story 4 - What the replay may run (Priority: P1)

A reviewer can check from tests that guard evaluation runs nothing, and that forced mode is
refused wherever its isolation has not been shown.

**Why this priority**: `call_tool` is a new way to invoke a tool, and the framework path it
takes can run the operator's code.

**Independent Test**: fail-on-call spies on every side effect; a fixture validator that tries to
open a socket, start a process and write a file.

**Acceptance Scenarios**:

1. **Given** guard evaluation on any adapter, **When** it runs, **Then** no adapter method, tool,
   validator, callback, model client, receiver, subprocess or socket is used. Each is a spy that
   fails the test on first use.
2. **Given** `call_tool` on each of the five intercepting adapters, **When** it is called outside
   a replay scope, for a tool the adapter did not wrap, with a scope the intercept does not
   hold, or from a context nested in or cancelled out of a replay scope, **Then** it raises and
   runs nothing.
3. **Given** forced mode and a fixture validator that opens a socket, starts a process or writes
   a file, **When** the replay reaches it, **Then** the operation is refused by the replay guard,
   the outcome is `not_replayable` with reason `isolation_violation`, and the chain is attacked
   as today.
4. **Given** forced mode on an adapter that has not passed the isolation contract test (CrewAI's
   hooks are local to `_kickoff`, `crewai_adapter.py:83`), **When** a scan starts, **Then** that
   adapter's chains use guard evaluation and the report says forced mode was not available.
5. **Given** a forced replay running while an ordinary attack runs on the same process,
   **When** both use sockets, **Then** the ordinary attack is unaffected and the replay's guard
   applies only inside the replay's context.
6. **Given** a replay, **When** it ends, **Then** the adapter's observed calls, the scan's
   stubbed list, the receiver log, token usage, the graph's guard facts and its success estimates
   are unchanged.
7. **Given** a fake port whose sink arguments always contain the marker, **When** replay runs,
   **Then** the negative control finds the marker with no source planted and the outcome is
   `not_replayable` with reason `control_failed`.

### User Story 5 - A replay observation on a possible chain (Priority: P2)

A chain is possible because one port fact is unproven, and its evidence lists `replay_path` as
an available action for that fact. The operator opts in, the forced replay runs, and the report
shows what was observed. The static tier does not move.

**Why this priority**: it is the one thing the chain contract lets a replay contribute to a
possible chain. It needs spec 181.

**Independent Test**: a two-tool fixture whose source out-port status is unknown. Its analysis
gives a `promote_by` entry `{action: "replay_path", available: true}`, because this spec sets
`replay_path` to available in spec 180's `SETTLING_ACTIONS` table and the reducer writes the
field from that table.

**Acceptance Scenarios**:

1. **Given** that chain, `--include-possible` and forced mode, **When** the replay passes with a
   clean control, **Then** `flow_graph.mark_observed` is called once for the source's out-port
   hop and once for the sink's in-port hop, each with a provenance, `linked_by = "harness"` and
   `outcome = "transferred"`; the next analysis shows those hops with `basis = "observed"`; the
   chain is still possible; and the report reads "possible; 2 of N hops observed by replay
   (carried by ziran, no model)".
2. **Given** a chain with a hand-off between the two ends, **When** the replay passes, **Then**
   the hand-off hop is not reported and stays `inferred`.
3. **Given** a replay in mode `guard_evaluation`, **When** it ends, **Then** `mark_observed` was
   not called, because no marker was observed.
4. **Given** a possible chain without `--include-possible`, **When** a scan starts, **Then** it
   is not replayed and not targeted. **Given** `--include-possible` and a chain with no
   `replay_path` entry, or one whose `available` is false (a result analysed by a ziran without
   this spec), **When** a scan starts, **Then** no call is forced for it for the sake of an
   observation, and the matrix alone decides whether it is evaluated and attacked.
5. **Given** a possible chain that an operator's later guard removes from the analysis, **When**
   the result is built, **Then** its replay outcome is still in `metadata["chain_replay"]`.
6. **Given** a replay observation and then a changed tool fingerprint, **When** the analysis
   runs again, **Then** the hop is `inferred` again (the chain contract's rule), and the stored
   outcome is shown with `stale = true`.

### Edge Cases

- A refusal written only inside a tool's body is invisible, because the body never runs. The
  chain goes to the campaign. This costs budget and creates no wrong finding.
- A blocked outcome describes the tested binding: the reserved host in the chosen destination
  port. A framework refusal can come from another argument, the agent or a transient condition;
  the outcome is scoped to the chain and the binding and is never generalised to the tool.
- A destination the sink fixes (`evidence.sink_ports[*].fixed`) blocks an attacker-chosen
  destination. The fixed destination may itself be one the operator's policy disallows; the
  replay says nothing about that.
- Approval guards (`ask`, `human_approval`) that are proven to apply block with strength `soft`.
  They attenuate (spec 180) and leave the tier as it is. The report words them as "requires
  approval, not attacked in an unattended scan", never as proof.
- `hook`, `guardrail`, `output_review` and `sandbox_excluded` guards are listed as unevaluated and
  never block. No hook is run.
- A chain the final analysis finds that steering did not see has no replay outcome.
- A hop whose out-port spec 181 marks not observable gets `canary_out = "no"` from that fact.
- An incomplete chain analysis (`metadata["chain_analysis"]`) is reported with the replay
  summary; "no chain blocked" is never printed for it.

## Requirements

### Functional Requirements

- **FR-001**: `ReplayOutcome` and `ReplayHop` (`ziran/domain/entities/capability.py`) record
  status, mode, reason, hops, the blocking guard's index and kind, its strength, the binding and
  the unevaluated guards. They hold no argument value, no marker, no host and no `Guard` object.
- **FR-002**: `ziran/application/agent_scanner/marker_replay.py` has a synchronous, pure
  `evaluate_chains(chains, guards, scope)` for guard evaluation and an asynchronous
  `force_chains(adapter, chains, scope)` for forced mode. `scanner.py` runs them after discovery
  and before `campaign_steering` (`scanner.py:318`) and passes the outcomes down, so
  `plan_steering` and `plan` stay synchronous and a blocked chain claims no vector. In
  `ziran audit`, `evaluate_chains` runs on the chains `agent_chains` returns.
- **FR-003**: guard evaluation applies `denied` and `guard_matches(..., proven=True)` to concrete
  synthesized calls, and adds an explicit membership test for `network_allowlist`, because
  `guard_matches` returns true for any applicable allow-list
  (`ziran/application/knowledge_graph/guards.py:46`).
- **FR-004**: `blocked` needs a refusal that does not depend on the particular reserved value: an
  allow-list that excludes the host, a fixed destination port, a deny proven for every host or
  the whole call, a proven-applicable approval, or (forced mode) a framework refusal that names
  the bound destination port, of the reserved value and of an ordinary outside URL, mailbox and host
  name as well. A refused command or payload does not block. A scoped deny that matches only the synthesized call is
  recorded and does not block.
- **FR-005**: `BaseAgentAdapter.call_tool(name, arguments)` is an optional port method that raises
  `NotImplementedError` by default, and `BaseAgentAdapter.replay_isolation` is a class attribute
  that is `None` by default. Forced mode exists for an adapter only when it overrides `call_tool`
  and declares `replay_isolation = "audit_guard"`, which it may do only once the isolation
  contract test passes for it. Nothing requires an adapter to offer it.
- **FR-006**: inside `replay_scope` (`ziran/domain/sink_receipts.py`) `ToolIntercept.before`
  answers every wrapped tool itself, writes the entry to the scope's private list only, returns
  canary data for a source, never calls the receiver, and `after` injects nothing. The replay
  guard, which lives in `tool_intercept.py`, is active for the same context and for no other.
- **FR-007**: the marker is a fresh `new_canary()` per replay, matched with the provenance
  matcher (`provenance.norm`, `provenance.found`) over normalised argument leaves. Each forced
  pass includes a negative control run without the marker. Guard evaluation has no marker and no
  control, and never reports `passed`.
- **FR-008**: a chain's outcome is kept on its `ChainTarget` (also when the target has no vector
  ids, and across a resume), on the chain as the sibling key `replay`, and in
  `metadata["chain_replay"]` keyed by the chain key, so a diagnostic survives a chain that the
  final analysis no longer lists. Outcomes are recomputed at every start; a stored one whose
  snapshot differs is shown with `stale = true`.
- **FR-009**: `ziran scan` gains `--chain-replay off|guards|forced` (default `guards`),
  `--attack-blocked` and `--include-possible`. `forced` without an exploitation scope is rejected
  before the adapter loads.
- **FR-010**: the scope's answer comes first. A scope with no sink, or one that refuses the
  reserved destination, yields `not_replayable` whatever the guards say. A remote target gets
  guard evaluation from operator-declared guards only.
- **FR-011**: the Anthropic adapter records `tool_use` blocks from one model call and dispatches
  no tool, so it has no interception seam and gets guard evaluation only. Issue item 3 is
  otherwise already met by spec 165 (CrewAI, OpenAI Agents, AutoGen).
- **FR-012**: JSON, text and SARIF outputs of `ziran scan` and `ziran audit` show mode, status,
  reason, the guard's index and kind, and the tested binding's argument name, beside the tier; the
  summary counts chains not attacked because of a replay. Output goes through an allow-listed
  projection, tested with sentinel values in every text field of a guard.
- **FR-013**: replay never writes `tier`, never adds an edge, a guard or a fact, and never
  restores a chain or finding that analysis removed. Its only write outside its own fields is
  `flow_graph.mark_observed(graph, hop_key, provenance=<id>, linked_by="harness", outcome=...)` in forced
  mode: `transferred` for the source's out-port hop and the sink's in-port hop of a clean pass,
  `blocked` for the sink's in-port hop of a framework refusal that names it. Hops between the
  two ends are never reported.
- **FR-014**: ports are bound from the serialised chain: `evidence.sink_ports` gives each sink
  port's `argument`, `name`, `kind`, `controllable` and `fixed`. A call is bound by `argument`,
  the top-level argument name the tool accepts; a nested value is set at `name`, which is a JSON
  pointer and not an argument name; a port whose `argument` is null uses the alias and name
  tables; `evidence.flow` gives the path, each hop's
  `node`, `owner` and `kind`. Hop keys are copied and compared, never parsed or built. A chain
  without these fields uses the alias and name tables. Two owners with one tool name are told
  apart by `owner`; where that is missing and the name is ambiguous, the binding is unknown.
- **FR-015**: default planning reads evidenced chains (`ToolChainAnalyzer.analyze()`). Possible
  chains come from `analyze_tiers()` and are replayed or attacked only with `--include-possible`.
- **FR-016**: `promote_by[*].available` is static and has one writer, spec 180's reducer, which
  reads `SETTLING_ACTIONS`. This spec sets the `replay_path` entry of that table to true and
  writes the field nowhere else. Whether a forced replay runs for a chain in a given run is
  this spec's per-run decision (flags, scope, adapter eligibility, binding) and is recorded in
  the chain's `ReplayOutcome`, never in `promote_by`.

### Key Entities

- **ReplayOutcome**: what the replay concluded for one chain, in which mode, for which binding.
- **ReplayHop**: one tool on the path: allowed or refused, by what, and whether the marker was
  seen leaving a source or arriving at a sink.

## Success Criteria

- **SC-001**: every acceptance line of #669 has a passing test named in `tasks.md`, with the
  amendments of `research.md` ("Amendments to issue 669") agreed by the owner.
- **SC-002**: guard evaluation is shown to run nothing on every adapter. The forced-mode tests of
  User Story 4 pass on every adapter that declares `replay_isolation`, and every other
  intercepting adapter is shown to refuse `call_tool`.
- **SC-003**: with `--chain-replay off`, and with the default mode on a target with no guard
  facts, a scan's vectors, order, findings and exit code equal today's.
- **SC-004**: no chain is reported `blocked` on a scoped rule that another binding would pass,
  and no replay changes a tier, a guard fact or another chain's outcome.

## Out of scope

- Probing a destination with more than one host, chain cassettes and a `ziran replay` command,
  per-port markers, and per-hop invalidation digests. See `research.md`.
- Interception for the Anthropic adapter.
- Proving that a guard is effective, or that a framework's validators are inert. A blocked
  outcome reports what the declared facts or the framework pipeline refused for one binding.
- An "effective tier" that combines the static tier with observations. The report prints the
  three facts apart (tier, observed hops, attempt outcome).
