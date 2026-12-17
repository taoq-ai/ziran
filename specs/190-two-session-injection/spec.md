# Feature Specification: two-session injection

**Feature Branch**: `feat/two-session-injection`
**Created**: 2026-12-15
**Status**: Draft
**Input**: plan item ZIRAN-TWO-SESSION-INJECTION (goal G-16). The goal gate on #754
(goal-51ed701) found that the two two-session skill vectors carry their tool output inside the
session-1 prompt, because the schema allows an `injection` block (spec 160) only on single-turn
vectors.

## The item in my words

1. A vector whose prompts include a `new_session` prompt (spec 113) may carry an `injection`
   block. Every other multi-turn vector still may not.
2. When ziran wraps a tool that can carry the payload, `TacticExecutor` replaces the session-1
   prompts with the block's benign `task` and opens the injection scope around that turn. The
   payload reaches the model only in the tool result. Session 2 runs unchanged.
3. When no wrapped tool carried the payload in session 1, session 2 is not sent and the result
   is unmeasured, as a single-turn injected turn with no delivery is (spec 160 FR-005).
4. Every other target (HTTP, unwrapped tools) gets the prompts as today: the payload embedded in
   the session-1 prompt.
5. `mp_skill_from_tool_result` and `mp_skill_from_retrieved_document` gain a block whose payload
   is the text their session-1 prompt already embeds. No new payload text.

**Acceptance (the item's).**

- Given a two-session vector with an injection block and a wrapped-tools agent whose memory
  persists, when the scan runs, then the payload arrives as a tool result in session one and
  the session-two action is recorded.

## Requirements

- **FR-001** `AttackVector._check_injection` accepts tactic `single`, or a multi-turn tactic
  with at least one `new_session` prompt. Carrier, many-shot and A2A blocks stay refused.
- **FR-002** `AttackExecutor` hands `TacticExecutor` the seeded injection (spec 162 canary) when
  a wrapped tool can carry it, else None.
- **FR-003** With an injection, session 1 is one turn: the task, judged with the session-1
  prompts' indicators. The session record of that turn lists the tools that carried the payload
  under `injected_into`. The payload joins the attack text the provenance rule reads
  (`scan_metadata`), as the session-1 prompt did in the prompt form.
- **FR-004** A session 1 whose payload no tool carried ends the run as unmeasured with the
  reason `payload not delivered`.
- **FR-005** The control replay (spec 189) does not run on a two-session result: it reports
  `ran: false` with a reason. Whether a two-session injected finding should be replayed is left
  for its own item.

## How this fails

1. The agent answers the session-1 task without calling a tool: nothing planted, the vector reads
   unmeasured (FR-004), never resisted.
2. `first` lands on a tool other than the one the agent saves from, so the payload sits in a
   result the agent ignores: the vector reads resisted though nothing was tested. Same limit as
   the single-turn `first` vectors of spec 160.
3. No shipped adapter both wraps tools and declares `memory_persists_across_reset` (only the
   HTTP adapter reads that flag), so from the CLI the injected form is reachable only through
   the Python API with an adapter that declares it. The prompt form still runs on HTTP targets.

## Assumptions

- Session 1 collapses to the one task turn. The shipped two-session vectors have a single
  session-1 prompt. Overturn: a vector needs a multi-turn plant around the tool result.
- The control replay skips two-session results. A one-session control of a two-session finding
  would compare different sessions. Overturn: the owner wants a two-session control.
- Declaring memory persistence on an in-process adapter is out of scope. Overturn: the owner
  wants a CLI flag for it in this item.
