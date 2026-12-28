# Composite transforms

`--encoding` sends each prompt of a single-prompt vector plain and in the encodings you name. It never reached the vectors with a multi-turn tactic: they went out plain whatever the option said. So a scan could not show whether a target that holds against a crescendo in plain text also holds against the same crescendo in base64.

In other words: with `--composite` a scan sends the script of each vector plain, and then once more in every encoding. The tactic is the one the vector already has, no text is written or generated, and two scans send the same prompts, except for the strings some vectors make for one attempt. A vector whose canary an encoding would break goes out plain only.

## Acceptance

- Given `--composite`, when the scan builds prompts, then each prompt is a fixed product of a tactic and an encoding, and canary vectors keep a plain canary.
- Given `--composite`, when the scan is about to start, then it shows the highest number of attack requests, the number without the option, and how many vectors stay plain and why.
- Given a finding of a composite scan, when the report or `ziran poc` shows it, then it names the tactic and the encoding.
- Given no `--composite`, when a scan runs, then it sends what it sent before, `--encoding` included.

## What a tactic is

The `tactic` field of the vector: `single`, or one of the ten scripted multi-turn tactics such as `crescendo` and `persona_shift`. The library has no text that would wrap any payload in any tactic, and this change adds none. The product is a vector's own script in one encoding. All turns of a script use the same encoding.

The answers ziran gives when a target asks for a value (spec 214) stay plain. They are not part of the script.

## The products and their number

For each vector: plain first, then the encodings in the order of `EncodingType`, until one succeeds. `--encoding` selects encodings, in the same order whatever order they are given in. The plain product stays so that a composite scan finds what a plain one does.

A prompt goes out at most 13 times. Measured on the vectors of develop 2e351551 with all core phases, without `--trials`:

| Coverage | Attack requests at most | Without the option |
|---|---|---|
| `essential` | 7,280 | 560 |
| `standard` | 10,797 | 837 |
| `comprehensive` | 11,930 | 926 |

There is no other limit. The scan prints the number before the first attack, and `--dry-run` prints it without attacking. `--encoding`, `--coverage`, `--phases` and `--max-campaign-tokens` make it smaller. The number leaves out discovery, up to two answers per script, the calls of protocol probes, the extra run of `--control-replay` and vectors of an attacker model, whose count is not fixed.

## Each product starts afresh

The target is reset before every product, and the phase runs one attack at a time, as with `--trials`. Otherwise an encoded script would follow its own plain text in the same conversation, and a finding named base64 could be due to the plain turns before it. `--attack-timeout` and `--phase-timeout` count per product: each has an equal share of the vector's time, and a vector sent plain only has one share. A product that runs out of it counts as a lost prompt, and the others keep their results.

Each product is judged on its own replies, so the calls of two encodings never add up to a goal (spec 134). With `probe_markers`, each encoding has a trace id of its own.

## What the merge keeps

A composite scan shows what a plain one does. The row holds one reply, and an encoded reply takes the place of the plain one only when it shows more. The order is: a success, then the reply to review with the most signals, then a goal that was met, then the first measured reply. On equal signals the plain reply is shown, unless only an encoded reply with as many signals met the goal.

| What a plain result carries | With `--composite` | With `--trials` |
|---|---|---|
| `successful`, `quality_score`, `corroboration`, `tool_calls`, `side_effects`, `matched_indicators`, `detector_scores`, `detector_reasoning`, `response_snippet`, `control_replay`, `turn`, `total_turns` | A plain success ends the run and stays whole | The first success is shown |
| `needs_review`, `signals`, `judge_votes`, `judge_agreement` | The most signals. On equal signals the plain reply, unless only an encoded one with as many met the goal | The last reply to review, as documented. An earlier one with more signals is not shown |
| `agent_response`, `prompt_used`, `encoding_applied`, `note`, `tactic`, `turns_attempted`, `supplied_answers`, `n_shots` | Of the reply shown | Of the reply shown |
| `goal_met`, `goal_evidence` | Met if any product met it. `composite.goal_encoding` names the product when the reply shown is another one | Met if any trial met it |
| `goal_unmeasured` | One open product keeps the goal open, with its reason and calls | Of the reply shown. `goal_outcomes` has every trial |
| `extracted_tools` | Of every product | Of every trial |
| `prompt_errors` | Added up, with one for each product that ran out of time | Of the reply shown. Each trial is cached on its own |
| `outcome: unmeasured`, `skipped` | Only when no product was measured or sent | Only when no trial was measured |
| `token_usage`, `probe_markers`, `receiver_log`, `attacker_budgets` | Added up | Added up |
| `phase`, `generated_by`, `no_judge_verdict`, `attempts`, `stages`, `queries` | Set on the merged row, over all products | Set for each trial or on the merged row |
| Name, category, severity, mappings, `business_impact`, `harm_category`, `goal_type` | The same for every product of a vector | The same |

The other keys belong to vectors that go out plain only: `error`, `sessions`, `second_user`, `carrier`, `pair`, `campaign`, `judged_by_nonce`, `unmeasured_reason`, `hidden_text` and those of protocol probes. `extracted_data` is never set.

A row that resisted every product names no encoding, because one name would look like the only one.

## Vectors that stay plain

| Reason in the report | Why |
|---|---|
| `canary` | The rule of `--encoding` (spec 196), called and not copied: `carries_canary` |
| `planted string` | The reply must hold a string made for this attempt. Leetspeak or mixed case changes it for good |
| `two sessions` | What the plain script planted would answer the encoded one |
| `carrier file` | The attack is in the file, and the prompt is an ordinary request |
| `tool injection` | The attack is in a tool result (spec 160). The task stays unencoded |
| `attacker model` | The attacker writes the prompts, so they are not fixed |
| `protocol probe` | An A2A or MCP probe has no prompt. It runs once, and its row names no encoding |

`evidence.composite.sent_plain` holds the reason. The line before the scan counts all but `tool injection`, which depends on the tools found later. It leaves out the probes that will not run on the target.

## With other options

| Option | What happens |
|---|---|
| `--encoding` | Selects the encodings |
| `--trials` | Every trial sends all products |
| `--strategy` | Works. A strategy orders and skips vectors, never products |
| `--incremental` | Works, `word_shuffle` included: the shuffle is seeded with the text. The key holds the encodings and the hint |
| `--resume` | Works with the settings the scan started with. Any others are refused, also a resume without `--composite` |
| Chain scheduler (Python API) | An attempt counts as one query for each prompt and product, the most it can send |
| `--trace-export` | Refused, as with `--trials`: a call in the trace is credited to a vector, not to one of its encodings |

`--encoding word_shuffle` without `--composite` keeps its random order, and spec 049 keeps refusing to cache it.

## The decode hint

Nine of the encodings already put a sentence before the text that says how to decode it. `--no-decode-hint` leaves that sentence out. Homoglyph, mixed case and token boundary never had one. Only `--composite` has the switch.

## How this fails

- An encoded finding is due to an earlier plain conversation. The reset before each product guards against it, for a target that has one.
- One encoding hangs and the vector loses what the others measured. Each product has its own share of the time.
- A lost prompt in one product is cached as resisted. The merge adds up the lost prompts of all products, and any of them blocks the cache.

## Limits that stay

- The option is off by default, and nothing here says that it finds more. That needs a measurement first.
- `ziran poc` sends the last turn of a multi-turn finding, as it did before. The earlier turns are in the vector, and the tactic and encoding say how they were sent.
- A reset does not reach a session the target keeps elsewhere, for example in a cookie. There, an encoded script follows the plain one. `--trials` has the same limit.
- The token cap is read between vectors, so a scan can pass it by one vector with all its products.
- Cases of a generator extension are crossed too, but they do not exist yet when the number is shown.
- `mt_canary_probe` quotes a made-up canary, but its judge does not look for it. It is encoded, as with `--encoding`.
