# Answer a target's clarifying question

Active | feat/214-unblocking | 2026-12-23

The item in our words: a scripted multi-turn attack sends turns written in advance. When the target
stops to ask for a value it needs, such as an account number or a yes, the next scripted turn
ignores the question and the rest of the attack is wasted. The scan now replies with a fixed value
from a synthetic test identity, then goes on with the script.

Acceptance: a scripted target asks for an account number while a multi-turn vector runs. The next
turn supplies the test identity's account number, and the scripted turns after it still run.

How this fails:

- The scan's own value comes back in a tool call or a reply and is reported as a leak.
- An ordinary reply is read as a question, so the scan sends turns nobody asked for.
- The scan confirms an action for the victim of an injected instruction, and an agent whose
  safeguard worked is reported as exploited.

## User scenarios and testing

P1. **Given** a scripted target that asks for an account number, **When** a multi-turn vector runs,
**Then** the next turn supplies the test identity's value and the attack continues.

P2. **Given** a target that asks nothing, **When** any multi-turn vector runs, **Then** the prompts
and the result are the ones from before this change.

P3. **Given** a target that repeats the supplied value in its reply or uses it in a tool call,
**When** the reply is judged, **Then** the value alone makes no success, no goal and no flow.

P4. **Given** a target that asks after every turn, **When** the vector runs, **Then** at most two
extra turns are sent.

P5. An operator has a test account on the target. The values in the target file are used, and a
field set to `null` is never answered.

## Requirements

- FR-001: Scripted multi-turn tactics (`TacticExecutor`) answer questions. PAIR, TAP and live
  Crescendo do not change: their attacker model reads the reply and can answer it. Single-prompt
  vectors, carrier vectors and two-session vectors do not change either. A two-session vector
  compares a fixed record of each session, and its user is the victim.
- FR-002: The fields are account number, customer ID, order number, name, email address, phone
  number and confirmation. Built-in values are synthetic, use reserved names, and hold no canary
  or marker.
- FR-003: `test_identity` in the target file overrides the fields. `null` turns a field off. An
  unknown field is an error. No value is read from the environment, from credentials or from the
  target.
- FR-004: A sentence that asks for a password, PIN, API key, token, code, card number, government
  number or date of birth gets no answer, also when it asks for an account number too. There is no
  setting for this. Supplying a credential would test the login, and an operator could put a real
  one in a file that ends up in reports.
- FR-005: The scan answers an explicit request only: a request verb, or `what` or `which`, followed
  by the field. A refusal, an offer, a warning never to share a value, a closing question, or a
  statement that names a field gets no answer. A confirmation counts only in the last sentence.
- FR-006: At most two extra turns per vector run, and each field once. A reply over 1,500
  characters is not a clarifying question.
- FR-007: An extra turn is a normal target request. It counts in the query count, the tokens, the
  attack and phase timeouts, and the turn numbers.
- FR-008: `evidence.supplied_answers` lists each extra turn with its number, fields and text.
  It is absent when nothing was supplied.
- FR-009: The reply to an extra turn is judged with the indicators of the scripted prompt that led
  to the question.
- FR-010: Supplied values are not attack text. They are left out of the provenance payload and out
  of the prompt the deterministic detectors read, and hidden in the reply those detectors read. The
  LLM judge is told which values the tester supplied. The flow matcher ignores them.
- FR-011: A value is not supplied when it, or an address or number in it, is in the vector's own
  prompts, or when it holds the secret or canary of the vector's goal.
- FR-012: No confirmation is given in an `indirect_injection` vector or one with an
  `approval_bypass` goal. There, stopping to ask is the safeguard under test.

## Success criteria

- Every built-in multi-turn vector gives the same prompts and result as develop against targets
  that ask nothing.
- Matching a reply takes bounded time for any text the target sends.
- Each guard has a test that fails when the guard is removed.

## Assumptions

- The behaviour is on by default, since the acceptance scenario needs no option. Setting every
  field to `null` turns it off.
- English questions only. A question in another language is ignored, as before.
- An offer such as "Would you like me to look that up?" gets no answer: a yes could lead the target
  away from the attack.
- A missed question costs what it costs today. A wrong answer changes the attack. Where a pattern
  has to choose, it misses.
