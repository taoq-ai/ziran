# Contract: extension points

Import paths, signatures and result keys here are public. A change that breaks one is a major.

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
| prior | `ziran.domain.ports.prior_source.PriorSource` | `load()` | the artifact's JSON bytes |

Arguments are copies, and returned values are reduced to plain data and validated. An edit to an
argument, or a subclass with its own behaviour, has no effect.

The layout of the text in the attacker's `messages` is not stable and may change in any release.

## What each point sees

- attacker: the vector's goal, the prompts so far, the target's replies and their scores.
- generator: the discovered capabilities.
- receiver: the tool name, method, hashed target, request path and query, and body of one call to a
  reserved destination. It is called only when the target's tools are wrapped, so never with
  `--tools live` or on a remote target.
- prior: nothing.

## Limits

| Point | Limit |
| --- | --- |
| attacker | 32,000 characters a prompt; 1,000,000,000 tokens a reply; the vector's own timeout |
| generator | 60 s; 500 cases; 20 prompts a case; 32,000 characters a prompt, variables filled in; an id of 128 characters of `A-Za-z0-9_-`, others become `_` |
| prior | 1 MiB |

## On failure

| Point | What the scan does |
| --- | --- |
| attacker | the vector stops as `attacker_error` and reads unmeasured, also for a reply with no prompt; when it answered no call, `ziran ci` fails (`attacker_failed`) |
| generator | the library's vectors still run; refused cases are counted |
| receiver | the local receiver takes the call |
| prior | chains rank as they do without a prior |

A failed extension adds one line to `metadata.warnings`. `SystemExit` and an extension's own
`CancelledError` are failures; a cancel by the user cancels the scan. The words are ziran's, with
the exception's type. In each phase, generated cases run after the library's vectors.

## Result keys

- `metadata.extensions[]`: `point`, `name`, `version`, `status` (`used`, `partial`, `failed`,
  `unused`), `used` (results, receipts or artifacts it supplied; for an attacker, vectors with an
  accepted prompt), `failures`, `detail`. `used`: supplied, no failure. `partial`: both. `failed`:
  only failures. `unused`: neither. A resumed scan adds up both runs.
- `attack_results[].evidence.generated_by`: `"<name> <version>"`.
- `attack_results[].receiver_log[].receiver`: `"<name> <version>"`.
- `attack_results[].attacker_budgets[].profile`: `profile_id` is `extension:<name>`, with `version`.

A key is absent when no extension supplied the thing it describes.
