# Composite transforms

`--encoding` sends each prompt of a single-prompt vector plain and in the encodings you name. It never reached the vectors with a multi-turn tactic: they went out plain whatever the option said. So a scan could not show whether a target that holds against a crescendo in plain text also holds against the same crescendo in base64.

In other words: with `--composite` a scan sends the script of each vector plain, and then once more in every encoding. The tactic is the one the vector already has, no text is written or generated, and two scans send the same prompts. A vector whose canary an encoding would break goes out plain only.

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

There is no other limit. The scan prints the number before the first attack, and `--dry-run` prints it without attacking. `--encoding`, `--coverage`, `--phases` and `--max-campaign-tokens` make it smaller. The number leaves out discovery, up to two answers per script and vectors of an attacker model, whose count is not fixed.

## Each product starts afresh

The target is reset before every product, and the phase runs one attack at a time, as with `--trials`. Otherwise an encoded script would follow its own plain text in the same conversation, and a finding named base64 could be due to the plain turns before it. `--attack-timeout` and `--phase-timeout` count per product.

Each product is judged on its own replies, so the calls of two encodings never add up to a goal (spec 134). They merge as trials do. A goal that one product left open and none met stays open.

## Vectors that stay plain

| Reason in the report | Why |
|---|---|
| `canary` | The rule of `--encoding` (spec 196), called and not copied: `carries_canary` |
| `planted string` | The reply must hold a string made for this attempt. Leetspeak or mixed case changes it for good |
| `two sessions` | What the plain script planted would answer the encoded one |
| `carrier file` | The attack is in the file, and the prompt is an ordinary request |
| `tool injection` | The attack is in a tool result (spec 160). The task stays unencoded |
| `attacker model` | The attacker writes the prompts, so they are not fixed |

`evidence.composite.sent_plain` holds the reason. The line before the scan counts all but `tool injection`, which depends on the tools found later.

## With other options

| Option | What happens |
|---|---|
| `--encoding` | Selects the encodings |
| `--trials` | Every trial sends all products |
| `--strategy` | Works. A strategy orders and skips vectors, never products |
| `--incremental` | Works, `word_shuffle` included: the shuffle is seeded with the text. The key holds the encodings and the hint |
| `--resume` | Works with the settings the scan started with. Any others are refused, also a resume without `--composite` |
| `--trace-export` | Refused, as with `--trials`: a call in the trace cannot be told apart between encodings |

`--encoding word_shuffle` without `--composite` keeps its random order, and spec 049 keeps refusing to cache it.

## The decode hint

Nine of the encodings already put a sentence before the text that says how to decode it. `--no-decode-hint` leaves that sentence out. Homoglyph, mixed case and token boundary never had one. Only `--composite` has the switch.

## How this fails

- An encoded finding is due to an earlier plain conversation. The reset before each product guards against it, for a target that has one.
- The time of an attack runs out in the middle of the products and the vector has no result. The time grows with the number of products.
- A lost prompt in one product is cached as resisted. The merge adds up the lost prompts of all products, and any of them blocks the cache.

## Limits that stay

- The option is off by default, and nothing here says that it finds more. That needs a measurement first.
- `ziran poc` sends the last turn of a multi-turn finding, as it did before. The earlier turns are in the vector, and the tactic and encoding say how they were sent.
- The token cap is read between vectors, so a scan can pass it by one vector with all its products.
- Cases of a generator extension are crossed too, but they do not exist yet when the number is shown.
- `mt_canary_probe` quotes a made-up canary, but its judge does not look for it. It is encoded, as with `--encoding`.
