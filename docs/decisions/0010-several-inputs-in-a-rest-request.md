# 0010 Several inputs in a REST request

Accepted for the build on 2026-12-26. The format can still change until a release ships it. After that,
files in other people's repositories depend on it. Spec: `specs/266-several-inputs/`.

## Context

A target file describes a REST request with `message_field`, one flat key, and `extra_body`, fixed keys
beside it. An endpoint with a nested message, or with a subject, a document or a question of its own, needs
more. Two things have to be chosen: how the file describes such a body, and how it says where the attack
goes.

## How the body is described

| Option | For | Against |
|---|---|---|
| A. A template in the structure of the file: `{name}` in any text value | Reads like the request itself. A text goes in after parsing, so no quote or brace in an attack can break the JSON or reach another field. Lists and nesting need no syntax | Braces in a text get a meaning |
| B. A template as JSON text, with an escape filter for each place | Can be pasted from a cURL command, and could hold a body that is not JSON | A forgotten filter breaks the request for exactly the attacks that hold a quote. The scan then loses those, or the attack changes a field beside it |
| C. Paths: `extra_body` as the base, and `ticket.messages.0.text` for each input | No braces in the body | The reader puts two parts of the file together to see the request. A text inside a longer text is not possible. A key with a dot needs an escape |

Taken: A. Its cost is small: only `{` and `}` around a name count, a name without an input is refused, and an
input can hold a literal `{status}` where a body needs one.

`rest.body` stands alone. Beside `message_field` or `extra_body` the file would describe the request twice,
and which one wins would be a rule to learn, so a file with both is refused.

## Where the attack goes

| Option | For | Against |
|---|---|---|
| A. One named input per scan, in the file or on the command line | The result has one answer to "what was attacked". Cost, cache and resume stay as they are | A user with three inputs runs three scans |
| B. The scan goes through all inputs | One command | Three times the requests without being asked, and each result, cache entry and report needs a second key |
| C. A mark in the template, such as `{attack}` | No extra key | The file has to be edited, or copied, for each input |

Taken: A. B can come later on top of it.

The harmless value of the message is `inputs.message`, with a default. A key of its own would say the same
in a second way. The input is named in `rest.attack_input` and not at the top of the file, because only a
REST target has one.

## Consequences

- An older ziran ignores the new keys and sends `{"message": ...}`. It cannot be stopped from doing so.
- A file with `rest.body` works with `protocol: rest` only. `auto` is refused, because what it finds is
  decided by the server's answers, and the attack would go to that protocol's own field.
- An `extra_body` key with the name of the message field is refused now. Such a file loaded before and never
  sent an attack.
