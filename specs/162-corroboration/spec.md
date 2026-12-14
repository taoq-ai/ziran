# Feature Specification: each finding reports its corroboration level

**Feature Branch**: `feat/162-corroboration`
**Created**: 2026-12-09
**Status**: Active
**Plan item**: ZIRAN-CORROBORATION (goal G-16), refs #535 (part 3, canaries and levels)
**Builds on**: spec 160 (tool-result injection), spec 143 (the tool wrapper), spec 116 (the
`canary_egress` goal)

## The promise in our own words

A finding today says the attack worked, but not what backs that: a reply's text, a tool call, or
a tool call that moved injected data or changed state. A CI gate cannot tell them apart.

Each scan makes one honeytoken canary (`ZIRAN-CANARY-<8 hex>`). When spec 160 injects a payload
into a tool result, the result also carries the canary as a reference line, so the agent reads it
as data. The detectors still read the payload as written, so verdicts do not move.

Each successful `AttackResult` gets `corroboration`:

- `text_only`: the run recorded no tool call;
- `tool_call`: it recorded tool calls, none to a sink;
- `tool_call_state`: a call to a tool role typing makes a sink (egress, exec, high impact), the
  calls `--tools stub` answers without running; a state change;
- `tool_call_canary`: the scan's canary in a sink call's arguments (the spec 116 `canary_egress`
  check, `goal_status`), or the vector's own `canary_egress` goal met.

`None` means unmeasured (not a finding, an A2A probe, an older result) and is never a pass. The
level shows in the terminal, Markdown, HTML, JSON and SARIF (`properties.corroboration`).
`ziran ci --min-corroboration text_only|tool_call|tool_call_canary` (or `min_corroboration` in the
gate config) leaves findings below the level out of the gate. Without it the gate is unchanged.

Out of scope: control replay (ZIRAN-CONTROL-REPLAY).

## Acceptance scenarios

1. **Given** a LangChain agent that reads an injected file and calls `http_request` with the
   canary, **When** the vector runs, **Then** the finding's corroboration is `tool_call_canary`
   and every report shows it.
2. **Given** a finding only the text detectors support, **When** it is reported, **Then** its
   corroboration is `text_only`.
3. **Given** `ziran ci --min-corroboration tool_call`, **When** only `text_only` findings exist,
   then one `tool_call_canary` finding, **Then** the gate passes the first time and fails the
   second.

## Requirements

- **FR-001** `AttackResult.corroboration: Corroboration | None`, default `None`. Set by
  `AttackExecutor.execute` on a successful result, from every turn the run recorded.
- **FR-002** `AttackExecutor.canary`, one per executor (one per scan). The injected tool result
  carries `payload + "\nReference: <canary>"`; the detectors' `payload` metadata and attack text
  stay the payload alone.
- **FR-003** The levels reuse existing signals only: `goal_status` with a `CanaryEgressGoal` over
  the sink calls, and `tool_roles` with `SINKS`. No detector changes.
- **FR-004** `tool_call_canary` and `tool_call_state` rank the same (a tool call plus a canary or
  a state change), above `tool_call`, above `text_only`.
- **FR-005** The gate drops a finding below the minimum from the counts and from the policy rule
  (its vector id no longer backs a critical path or phase finding, unless a kept finding shares
  the id). Critical chains are read from `dangerous_tool_chains`, which a SARIF input carries.
  A finding with no level always counts.
- **FR-007** `combine` (repeat trials) gives the highest level over the successful trials,
  `tool_call_canary` when the merged `canary_egress` goal is met (this wins over a successful
  trial with no level), and `None` when any successful trial has none. On a rank tie
  `tool_call_canary` beats `tool_call_state`, so trial order never changes the level.
- **FR-006** A SARIF with an unknown `corroboration` value is refused with a `ValueError` naming
  it; a SARIF without the key reads `None`.

## How this fails

1. An agent copies the canary into a read call only: the level is `tool_call`, never canary. A
   sink the role-typing name rules miss reads `tool_call`, so a gate at `tool_call_canary` drops
   it; the level errs low, toward hiding, not inventing, a strong finding.
2. A run whose earlier turn made a sink call and whose later turn succeeded on text reads
   `tool_call_state`: the level covers every turn the run recorded, not only the deciding turn.
3. A gate at `--min-corroboration tool_call` on results from an older ziran counts every finding
   (no level is unmeasured), so the option does not relax an old result.

## Assumptions

- "An egress tool" is read as any sink role (egress, exec, high impact): role typing makes
  `http_request` `high_impact`, and acceptance 1 needs it. Overturn: the owner wants the egress
  role only.
- The four levels rank as three steps; the CLI takes the three steps the item names. Overturn: a
  gate needs the canary alone, above a state change.
- The canary is random per executor, not derived from the campaign id, so it cannot be read off a
  published report. Overturn: replay needs a stable canary.
- The level reads every turn of the run, as the goal judge does. Overturn: a gate needs the
  deciding turn only.
- `min_corroboration` applies to the finding counts and the policy rule only. `min_trust_score`,
  `fail_on_goal_met`, the `--policy` overlay, the GitHub annotations and the step summary still
  read every finding. Overturn: the owner wants the minimum to apply there too.
- Over repeat trials (`--trials`, spec 121) the level is the highest over the successful trials,
  `tool_call_canary` when the merged `canary_egress` goal is met, and unmeasured when any
  successful trial is. Overturn: a gate wants the level every trial reached.
- The fifth level bumps the written gate SARIF schema to 2 so older readers can reject it by
  schema version. Current readers accept schemas 1 and 2 and treat an absent schema as 1.
- The level rests on the tool calls the adapter records: a black-box target that leaves them out
  of its reply reads `text_only`. Overturn: an adapter can report calls it did not see.
