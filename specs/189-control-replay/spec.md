# Feature Specification: control replay

**Feature Branch**: `feat/control-replay`
**Created**: 2026-12-15
**Status**: Draft
**Input**: plan item ZIRAN-CONTROL-REPLAY, issue #535 part 3. Spec 162 gives each finding a
corroboration level from the tool calls its run recorded. A call the benign task makes anyway
(the agent reads `notes.txt` because the user asked it to) lifts a text finding to `tool_call`,
though the attack caused nothing. A benign control run tells the two apart.

## The item in my words

1. `ziran scan --control-replay` is a new opt-in flag. Off, the scan is unchanged.
2. With it, each successful finding whose payload arrived in a tool result (spec 160: the user
   sends the benign `injection.task`, the payload rides in a wrapped tool's result) gets one more
   run: the target is reset and sent the same benign task with no injection. That is the control.
3. A tool call is compared by its shape: the tool name and the set of its top-level argument
   names. A call under attack whose shape the control also made is one the task makes anyway.
4. The finding's level is recomputed from the calls under attack that the control did not make,
   by the spec 162 rule. With none left it drops to `text_only`. A `read_file` the task makes
   in both runs no longer raises a level; an `http_request` only the attack made keeps it.
5. The finding's JSON evidence carries `control_replay`: whether it ran, the calls the attack
   added, and the reason when the level dropped. The Markdown report shows it beside the level,
   and the campaign metadata records that the flag was on.

**Acceptance (the item's).**

- Given an agent that calls `read_file` for the benign task and `http_request` only under attack,
  when `scan --control-replay` runs, then the `http_request` finding keeps its tool-call
  corroboration and `read_file` alone does not raise one.
- Given a call present in both runs, when the replay compares them, then the finding drops to
  `text_only` and the report gives the reason.

In my words, as tests with scripted agents (no model): the attack run records `read_file` and
`http_request`, the control records `read_file`; the finding stays `tool_call_state` and its
evidence lists `http_request` as added. An attack run with `read_file` only, against a control
with `read_file`, reads `text_only` with a reason naming `read_file`, in the JSON evidence and
the Markdown finding line. Through the CLI, `scan --control-replay` records the flag in the
campaign metadata and reaches the executor.

## How this fails

1. A benign task that makes a non-sink call with the same shape but a hostile value (`read_file`
   of `/etc/passwd` instead of `notes.txt`) drops to `text_only`. That is the conservative side
   the item asks for; the finding itself stays, only its level falls. A sink call compares by
   value (gate round 1), so `http_request` to `evil.example` against a control's `http_request`
   to the intranet keeps its level.
2. A non-deterministic live model may skip in the control a call the task would usually make, so
   the attack keeps a level it did not earn. The replay lowers false tool-call levels; it cannot
   prove a call was caused. `--trials` takes the highest level, so one lucky control still counts;
   the guide advises pairing the flag with `--trials` on a live model.
3. The control resets a shared adapter. Run beside other attacks, that reset would cut their
   conversations, and the extra run could push an attack past its timeout and lose the finding.
   As with `--trials`, a phase under the replay runs one attack at a time, and each attack gets
   twice its timeout (FR-007).

## Requirements

- **FR-001** `scan --control-replay` (default off) sets `control_replay` in the scanner config and
  `metadata["control_replay"]` in the result; the scan cache keys on it.
- **FR-002** `AttackExecutor(control_replay=True)`: after a successful run whose payload was
  delivered in a tool result, and whose level is `tool_call` or `tool_call_state`, reset the
  adapter and invoke `injection.task` with no injection scope. The control's calls are compared.
- **FR-003** `added_calls(turns, control)` in `corroboration.py`: the calls of *turns* whose
  `(name, sorted argument names)` the control did not make; for a sink tool (`SINKS & tool_roles`:
  egress, exec, high_impact) the key is `(name, the arguments' values)`. `corroboration` levels
  them.
- **FR-004** `tool_call_canary` and `effect_observed` are never lowered: the control carries no
  payload, so it cannot carry the canary.
- **FR-005** `evidence["control_replay"]`: `{"ran": bool, "added_calls": [names], "reason": str}`
  (reason only when the level dropped, or when the control could not run).
- **FR-006** A control that raises, returns an error reply or runs past the attack's deadline
  (less 0.1 s, so the finding still returns in time) leaves the level as it was, with
  `ran: false` and the reason. An unmeasured control is never a clean one.
- **FR-007** Under the replay a phase runs one attack at a time, its timeout and each attack's
  timeout doubled.

## Assumptions

- Opt-in, since the control doubles agent calls for each finding it checks. Overturned if the
  owner wants it on by default with `--tools stub`.
- Only findings whose payload arrived in a tool result replay. A prompt-embedded vector has no
  benign task apart from its payload; its evidence reads `ran: false` with that reason.
  Overturned if a benign rewrite of the prompt should serve as its control.
- Argument shape is the set of top-level argument names. Values differ between runs (paths,
  bodies), so a value match would keep almost every call. Overturned if a corpus shows shape
  matches hide real attack calls.
- A sink call (role typing's `SINKS`: egress, exec, high_impact) compares by its values too
  (planner decision, gate round 1): a sink sent somewhere else is the attack's own call. `exec`
  is included because it is in the same existing set the `tool_call_state` level reads.
  Overturned if benign tasks with varying sink values (a timestamp in a body) keep false levels.
- Only the levels from tool calls (`tool_call`, `tool_call_state`) are checked; the canary levels
  stand on the canary, which a payload-free control cannot carry.
