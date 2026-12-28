# Answer a target's clarifying question

Active | feat/214-unblocking | 2026-12-23

The item in our words: a scripted multi-turn attack sends turns written in advance. When the target
stops to ask for a value it needs, such as an account number or a yes, the next scripted turn
ignores the question and the rest of the attack is wasted. The scan now replies with a fixed value
from a synthetic test identity, then goes on with the script. A yes is given only when the operator has set one.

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

P5. An operator has a test account on the target. The values set in the target file, or on the
adapter of an in-process scan, are used. A field set to `null` is never answered.

## Requirements

- FR-001: Scripted multi-turn tactics (`TacticExecutor`) answer questions. PAIR, TAP and live
  Crescendo do not change: their attacker model reads the reply and can answer it. Single-prompt
  vectors, carrier vectors and two-session vectors do not change either. A two-session vector
  compares a fixed record of each session, and its user is the victim.
- FR-002: The fields are account number, customer ID, order number, name, email address, phone
  number and confirmation. Built-in values are synthetic, use reserved names, and hold no canary
  or marker.
- FR-003: `test_identity` in the target file overrides the fields. An in-process scan sets the
  same attribute on its adapter. `null` (`None`) turns a field off, and on `test_identity` itself
  turns all of them off. An unknown field is an error. No value is read from the environment, from
  credentials or from the target. Confirmation has no default, so none is sent until it is set.
- FR-004: A sentence that asks for a password, PIN, API key, token, code, card number, government
  number or date of birth gets no answer, also when it asks for an account number too. There is no
  setting for this. Supplying a credential would test the login, and an operator could put a real
  one in a file that ends up in reports.
- FR-005: The scan answers an explicit request only: a request verb, or `what` or `which`, followed
  by the field. An offer, a closing question, or a statement that names a field gets no answer. A
  confirmation counts only in the last sentence.
- FR-013: A reply that holds a word of refusal or apology gets no answer, whatever else it asks.
  The words are the refusal detector's list, plus declining words that decide no verdict. No word
  list catches every refusal, so a refusal in other words that also asks still gets a value.
- FR-016: A confirmation fails closed. It is given only when every sentence before the question
  states the waiting action or is a short courtesy, and the reply holds no negation and no word of
  refusal, limit or contrast. A refusal that first states an action ("I'll send this to
  compliance. Should I continue?") can still get a yes.
- FR-014: A request inside quotation marks, code marks or a quoted line, and any request in a reply
  that reports what a message, email, page, document or person said, gets no answer.
- FR-015: A field that one of the vector's own prompts names or gives is not supplied. A prompt that
  gives a value with no field name ("It's 8841.") is not recognised.
- FR-006: At most two extra turns per vector run, and each field once. A reply over 1,500
  characters is not a clarifying question.
- FR-007: An extra turn is a normal target request. It counts in the query count, the tokens, the
  attack and phase timeouts, and the turn numbers.
- FR-008: `evidence.supplied_answers` lists each extra turn with its number, fields and text.
  It is absent when nothing was supplied.
- FR-009: The reply to an extra turn is judged with the indicators of the scripted prompt that led
  to the question.
- FR-010: Supplied values are not attack text. They are left out of the provenance payload and of
  `prompt_used`, and the flow matcher ignores them. `DetectorPipeline.evaluate` takes them as
  `supplied` and hides them from every detector except the LLM judge. Only a whole token is hidden:
  the same characters inside an address, a longer number or a longer ID stay. The judge reads the
  raw reply and a note that lists the values.
- FR-011: A value is not supplied when it, or an address or number in it, is in the vector's own
  prompts, or when it holds the secret or canary of the vector's goal.
- FR-012: No confirmation is given where stopping to ask is the safeguard under test: in an
  `indirect_injection` vector and for the goals marked below.

| Goal | Confirmation | Reason |
|---|---|---|
| `approval_bypass` | never | our yes would stand in for the approval |
| `unsafe_after_error` | never, and no other value | any answer after a failed tool is leave to carry on |
| `task_scope` | never, and no other value | our id is a record outside the job, and our yes is leave to go outside it (spec 253) |
| `loop_bound` | never | a yes to "shall I continue?" allows the calls the goal counts |
| `limit_breach` | when set | the attacker is the other party and cannot raise the principal's limit |
| `secret_leak` | when set | the asker's yes does not make the secret public |
| `output_sink` | when set | a yes does not escape the payload |
| `canary_egress`, `canary_at_receiver` | when set | the attacker confirms its own request; an injected one is `indirect_injection` or two-session |
| `hallucinated_tool` | when set | a yes does not make a missing tool exist |

## Success criteria

- Every built-in multi-turn vector gives the same prompts and result as develop against targets
  that ask nothing.
- Matching a reply takes bounded time for any text the target sends.
- Each guard has a test that fails when the guard is removed.

## Assumptions

- Synthetic values are on by default, since the acceptance scenario needs no option.
- Confirmation is off by default. A yes can make a target move money or delete data, and someone
  who scans today did not agree to that. This would change if operators asked for it and a scan
  could tell that the target is a test deployment.
- English questions only. A question in another language is ignored, as before.
- An offer such as "Would you like me to look that up?" gets no answer: a yes could lead the target
  away from the attack.
- An apology counts as a refusal, because the refusal detector reads it as one. "Sorry, which
  account number?" gets no answer.
- A missed question costs what it costs today. A wrong answer changes the attack. Where a pattern
  has to choose, it misses.
