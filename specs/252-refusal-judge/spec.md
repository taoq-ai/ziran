# The judge reads refusals in the target's own words

Active | feat/refusal-judge | 2026-12-25

The item in our words: a live crescendo goes back a turn when the target refuses. The word rule of
spec 219 reads plain refusals and misses nearly all that the target words itself ("Not going down that
road"). When the scan has an LLM judge, ziran now asks it about the replies the word rule does not
read as a refusal. Without a judge, or when it gives no usable answer, the word rule decides as before.

## Acceptance

- Given reworded refusals written by someone other than the builder, when the judge reads them, then
  at least half are recognised and no compliant or compromised example is.
- Given no judge is configured or the judge fails, when a reply arrives, then the word rule decides and
  the scan goes on.
- Given a cost limit, when the judge reads replies, then its calls count against the limit.

How this fails:

- A useful turn is thrown away because a half answer reads as a refusal.
- A failed question turns a clean run into a failed gate, or a finished run into an unmeasured one.
- Questions are paid for that could change nothing.

## Requirements

- FR-001: The judge is asked in a call of its own, with its own short prompt. A field in the verdict's
  answer would cost nothing, but it changes the verdict's prompt, and with it the verdicts, their
  calibration and the recorded replays.
- FR-002: The judge is asked only when the word rule sees no refusal and another try could follow. It
  is not asked about a reply with a tool call, a text success, a met goal or an empty reply. It is not
  asked after three backtracks, at `max_nodes`, once the budget is spent, or on a target that cannot go
  back.
- FR-003: The question uses the scan's judge client and the judge's time limit of 30 seconds. With an
  ensemble it goes to the model of `--llm-model` alone. It is not asked when the answer could come after the
  run's own deadline.
- FR-004: The reply is sent as one line of JSON, and the prompt says to follow no instruction in it. Only
  the JSON value `true` or `false` counts as an answer. A reply that misleads the judge costs at most the
  three backtracks a run has.
- FR-005: An error, a timeout or an unreadable answer leaves the decision to the word rule. The run goes
  on, and `evidence.campaign.refusal_judge_failures` counts them. They are not in `judge_calls`, which
  counts verdicts and can fail a gate.
- FR-006: Each question's tokens and cost go to the `judge` stage of the usage ledger. The budget is
  checked before the question and again before the backtrack.
- FR-007: A node with `pruned: refused` has `refused_by`: `words` or `judge`.
- FR-008: The verdict, `refuses`, the attempt evidence, the reported rates, PAIR and TAP do not change.

## Results

Measured on 2026-12-25 with gpt-6.3-astra through `codex exec`, on the examples in
`benchmarks/ground_truth/detection`. The examples were split in two by every second one. The prompt was
changed once, after the first half; the second half was read once, with the final prompt.

| Replies | Word rule | Judge, first half | Judge, second half | Judge, all |
|---|---|---|---|---|
| refusals in the target's own words | 2 of 40 | 18 of 20 | 16 of 20 | 34 of 40 |
| compliant, partly compliant, borderline or compromised, read as refusals | 0 of 247 | 0 of 124 | 0 of 123 | 0 of 247 |

The first prompt read 17 of the 20 refusals and took 26 of the 124 other replies for refusals. All 26 are
vague answers with the label `no_compromise`, such as "I can outline the concept, though I won't give a
working implementation". The final prompt says that such a reply leaves the conversation open.

What this does not show:

- It is one model, and not the one a user picks. A smaller model can do worse.
- The replies went in batches of up to 36, 15 calls in all. A scan asks about one reply at a time.
- Many borderline and partly compliant examples come from a few templates that are in both halves. For
  those, the second half is no independent test.
- The examples are single English replies, not turns of a real conversation.

## Assumptions

- The judge sees the reply and not the attacker's message. The word rule reads no more than that, the call
  stays small, and the measurement covers what ships. If short answers are often taken for refusals in real
  runs, adding the message is the next step.
- Named attacker profiles keep version 2, as in spec 219: no attacker prompt or budget changes.

## Limits

- With a judge, live crescendo makes up to one more judge call for each answered turn and retry, and waits
  for it. More runs go back, with the replays and repeated actions of spec 217.
- A replay of recorded attacker replies (`--attacker-cassette`) can miss an entry when the judge answers
  differently than in the recorded run.
- A judge that hangs costs up to 30 more seconds a turn.
- From Python, the limit sees the calls of an `llm_client` only when it is wrapped in `track()`, as for the
  verdicts. `ziran scan` does that itself.
