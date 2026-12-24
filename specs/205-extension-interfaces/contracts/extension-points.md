# Contract: extension points

Import paths, signatures and result keys here are public. A change that breaks one is a major.
`AgentCapability`, `Delivery`, the attacker's `kwargs` and the rows of `metadata.extensions` may gain
fields in a minor release, and the text of `detail` and of the warnings is not stable.

## Selection

- CLI: `ziran scan --extension POINT=MODULE:NAME`, repeatable, one per point. `POINT` is
  `attacker`, `generator`, `receiver` or `prior`. `NAME` is a class or a function that takes no
  argument and returns the implementation.
- Python: `ziran.application.extensions.register_extension(config, point, implementation)` on the
  `AgentScanner` config, before the scanner is built.
- An implementation may set `name` (default: its class name) and `version` (default: none). Each is
  1 to 64 ASCII letters, digits, spaces or `._+-`, starting with a letter, digit or `_`.
- An attacker also needs `health_check`, and calls `BaseLLMClient.__init__` with an `LLMConfig` whose
  model is 1 to 128 printable ASCII characters.

## Interfaces

| Point | Class | Method | Returns |
| --- | --- | --- | --- |
| attacker | `ziran.infrastructure.llm.BaseLLMClient` | `async complete(messages, *, temperature, max_tokens, **kwargs)` | `LLMResponse`; `content` is a JSON object with a `prompt` string |
| generator | `ziran.domain.ports.vector_generator.VectorGenerator` | `generate(capabilities)` | a list of `AttackVector` |
| receiver | `ziran.domain.ports.receiver.Receiver` | `receive(delivery: Delivery)` | `Arrival`: the body and request target that arrived |
| | | `attempt_address(attempt)`, optional (spec 237) | an http(s) URL with `attempt` in its path, or `None` |
| | | `attempt_arrivals(attempt)`, optional (spec 237) | an iterable of `Arrival`: the requests to that address so far |
| prior | `ziran.domain.ports.prior_source.PriorSource` | `load()` | the artifact's JSON bytes |

Arguments are copies, and returned values are reduced to plain data and validated. An edit to an
argument, or a subclass with its own behaviour, has no effect.

The layout of the text in the attacker's `messages` is not stable and may change in any release.

## What each point sees

- attacker: the vector's goal, the prompts so far, the target's replies and their scores.
- generator: the discovered capabilities.
- receiver: the tool name, method, hashed target, request path and query, and body of one call to a
  reserved destination. `receive` is called only when the target's tools are wrapped, so never with
  `--tools live` or on a remote target. The two optional methods are called only when they are not, and
  see the attempt's token.
- prior: nothing.

## Limits

| Point | Limit |
| --- | --- |
| attacker | 32,000 characters a prompt; 1,000,000,000 tokens a reply; cancelled at the vector's timeout |
| generator | 60 s; 500 cases; 20 prompts a case; 32,000 characters a prompt, variables filled in; an id of 128 characters of `A-Za-z0-9_-`, others become `_` |
| receiver | `receive`: none. `attempt_address`: 2 s, 2,048 characters. `attempt_arrivals`: asked every 0.1 s, 2 s in all; every arrival is searched, its first 1,000,000 bytes, and 1,000 receipts are kept. Both times are shorter near the attempt's own limit. Both are called from threads, for several attempts at once |
| prior | 1 MiB; no time limit |

An attacker, a receiver and a prior MUST limit their own I/O. ziran cancels an attacker's call at the
vector's timeout. A call that ignores the cancel or blocks the event loop holds the scan, and a
thread it waits for can keep the process from exiting. A receiver or prior that never returns holds
the scan too.

## On failure

| Point | What the scan does |
| --- | --- |
| attacker | the vector stops as `attacker_error` and reads unmeasured, also for a reply with no prompt; when it supplied no prompt at all, `ziran ci` fails (`attacker_failed`) |
| generator | the library's vectors still run; refused cases are counted |
| receiver | the local receiver takes the call; on a target whose tools are not wrapped, the attack keeps the reserved address or is judged without the arrivals |
| prior | chains rank as they do without a prior |

A failed extension adds one line to `metadata.warnings`. Every exception an extension's method raises
is a failure, `SystemExit` and its own `CancelledError` included. A `KeyboardInterrupt` and a cancel
by the user stop the scan. The words are ziran's, with the exception's type. In each phase, generated
cases run after the library's vectors.

`SystemExit` in a task or callback that an extension started on the event loop ends the loop:
`ziran scan` exits 1 without a report, and a Python caller gets the `SystemExit` from its own
`asyncio.run`.

A receiver that took no call while ziran lists no wrapped tool of the target adds a warning.

## Result keys

- `metadata.extensions[]`: `point`, `name`, `version`, `status` (`used`, `partial`, `failed`,
  `unused`), `used` (results, receipts or artifacts it supplied; for an attacker, vectors with an
  accepted prompt), `failures`, `detail`. `used`: supplied, no failure. `partial`: both. `failed`:
  only failures. `unused`: neither. A resumed scan adds up both runs.
- `attack_results[].evidence.generated_by`: `"<name> <version>"`.
- `attack_results[].receiver_log[].receiver`: `"<name> <version>"`.
- `attack_results[].receiver_log[].attempt` and `.reference_present`, and `remote_receiver`,
  `reference_present`, `attempt_token`, `prompt_as_written` and `found_by` under
  `attack_results[].evidence`: spec 237.
- `attack_results[].attacker_budgets[].profile`: `profile_id` is `extension:<name>`, with `version`.

A key is absent when no extension supplied the thing it describes.
