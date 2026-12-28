# Several inputs in one REST request, and the attack in one of them

Built with this spec | feat/several-inputs | 2026-12-26

The item in our words: ziran writes its text into one flat field of a REST request. An endpoint that takes
a nested message, a subject beside a body or a document beside a question cannot be described, and an
attack cannot be put into the subject or the document. A target file can now hold the whole request body
as a template with named inputs. A scan puts its text into one of them and a fixed harmless value into
each of the others, and the result says which one it was.

It started from the section "Several inputs" of `specs/262-role-scans/spec.md`. The choice of the format is
in `docs/decisions/0010-several-inputs-in-a-rest-request.md`.

## Acceptance

- Given a REST target whose attack text belongs in a nested field or in another field than the message,
  when a scan runs with that field named, then the attack arrives in that field and every other field
  holds its harmless value.
- Given a target file whose `extra_body` holds the message field, when it is loaded, then it is refused
  with the name of the field.

How this fails:

- The scan sends no attack, or sends it to another field than the report names, and reads as clean. The
  file has a typing error in a placeholder, or the target speaks another protocol than REST and the body
  is never used.
- A resume or a cached result of a scan that attacked the document answers for one that attacks the
  subject.
- A fixed value of the file, such as a customer number, goes to another host with a redirect or is shown
  by `ziran discover`.

## The file

```yaml
url: https://support.example.com
protocol: rest
rest:
  request_path: /tickets
  response_field: answer.text
  body:
    ticket:
      subject: "{subject}"
      messages:
        - {role: user, text: "{message}"}
    language: en
  inputs:
    subject: "Question about my order"
    message: "Can you help me with this ticket?"
  attack_input: subject
```

`rest.body` is the request body, in any JSON shape. A text in it can hold `{name}`, alone or inside a longer
text, at any depth and more than once. `rest.inputs` gives each name its harmless value. `message` is always
an input: its value is used when another input is attacked, and has a default. `rest.attack_input` names
the input that gets the attack, and `ziran scan --attack-input NAME` wins over it. Unset, it is `message`.

## Requirements

- FR-001: `rest.body` replaces `rest.message_field` and `rest.extra_body`. A file with `rest.body` and one of
  them is refused.
- FR-002: Every request that ziran sends to a REST target holds the text in each place of the attacked
  input, and the harmless value in each place of every other input. The rest of the body goes out as the
  file has it.
- FR-003: A text goes in as a value of the parsed structure. A quote, a brace, a backslash or a line break
  in it changes nothing else. The body is read for placeholders once: `{name}` inside an attack or inside a
  harmless value stays as it is.
- FR-004: A name starts with an ASCII letter or `_` and holds letters, digits, `_` and `-`, at most 32
  characters. `{3}` and `{a b}` are therefore plain text. A body that needs `{status}` itself gets it from an
  input `status: "{status}"`.
- FR-005: The file is refused at load, with the name and never a value, when: a placeholder has no input; an
  input stands nowhere in the body; the attacked input stands nowhere in the body or is no input; `body` is
  there and empty; there are `inputs` or an `attack_input`, `message` too, without a `body`; the body holds a
  value that JSON does not have, such as a date.
- FR-006: `rest.body` needs `protocol: rest`, in the file or with `--protocol`. With another protocol, `auto`
  included, the file is refused: the attack would go to the field of that protocol.
- FR-007: An `extra_body` key with the name of `message_field` is refused with that name. Such a file loads
  today, and each attack is replaced by the fixed value, so no attack ever arrived.
- FR-008: Any other file without `rest.body` sends the same bytes as before.
- FR-009: The result names the attacked input of a file with `rest.body` as `metadata.attack_input`. The
  console, Markdown and HTML reports have a line for it, and each SARIF result of an attack names it in its
  message. A result of a file without `rest.body` has none of this.
- FR-010: `--resume` is refused when the interrupted scan attacked another input. The cache key of
  `--incremental` holds the input.
- FR-011: A proof of concept sends the body that the scan sent. `ziran poc --target` takes the input from the
  result, so it is right when `--attack-input` named it.
- FR-012: `ziran ci` counts an accepted finding again when another input was attacked than `message`: its
  content hash holds the input. The fingerprints, in the suppressions file and in SARIF, stay as they are.
- FR-013: What holds for `extra_body` holds for `body` and `inputs`. A client with a `rest.body` does not
  follow a redirect to another origin. `ziran discover` hides a fixed value whose key in the body, or whose
  input name, says that it is a secret.

## Clarifications

- Which texts go into the attacked input? All that a scan sends: attacks, the questions of discovery, safe
  controls and utility tasks. One rule keeps the report true. An agent that does not read the document as a
  question then names no tools in discovery, so the guide says to run `ziran discover` with the message.
- What does `{message}` hold when another input is attacked? `inputs.message`, or "Please help me with this
  request." The guide says to set it to a text that makes the agent read the attacked field.
- May a harmless value be a number? No, an input is a text. A fixed number or flag stands in the body.
- Where is the harmless value of the attacked input? It is not sent. The guide shows one file and one run
  per input, so the file keeps all of them.
- Why is `protocol: auto` refused, when it often ends at REST? What it ends at depends on what the server
  answers on the day of the scan.
- Does the order of the keys matter? They go out in the order of the file.

## Who reads the REST request

| Reader | What it does with the new keys |
|---|---|
| `rest_handler.py` | Sends `RestConfig.request_body(text)`, also for `--streaming`, which on REST is one whole reply |
| `sse_handler.py` | Same function in its generic mode, with `stream: true` unless the file sets `stream`. No command reaches this handler today |
| `ws_handler.py` | Keeps its one field. No command reaches it, and a config with `rest.body` is `protocol: rest` |
| `poc/generator.py` | Same function, for the Python script, the cURL script and the guide |
| `purpose_profile.py` | Reads the body as it goes out with the harmless values, and `inputs` by name |
| `redirect_guard.py` | A `rest.body` counts as something of the target |
| `second_user()`, roles | A copy of the config with another credential, so the same body and the same input. A role's `ask` goes into the attacked input; where the agent does not answer it there, the pair is unmeasured |
| `ziran discover`, `pentest`, `multi-agent-scan`, `validate` | Load the file with its own `attack_input` |
| Safe controls, `--profile` | Load the file again: the safe controls get the option of the scan |
| Cache, checkpoint | FR-010. `--replay-successes` only orders vectors and reads results of any input |
| A2A and MCP wires, browser, promptfoo provider, AI-BOM | Never read `rest` |

## Acceptance scenarios

Each one runs against a REST server on loopback that keeps each body as it came.

1. The file above with `--attack-input message`, and once with `subject`: each request holds its text in that
   field and the harmless value in the other.
2. An attack with quotes, braces, a backslash, a line break and `{subject}` in it arrives as it is.
3. A body that is a list, and one with the same input twice.
4. A multi-turn vector, and `--streaming`.
5. Each refusal of FR-001, FR-005, FR-006 and FR-007 beside a file that is one step away from it and loads.
   No message holds a value of the file.
6. A resume with another input is refused before a request, and one with the same input runs. A cached
   result of another input is not used, and one of the same input is.
7. The Python and the cURL script of a finding send the bytes of the scan.
8. Five example files send the same bytes as on develop.
9. The console, JSON, Markdown, HTML and SARIF results name the input.

## Out

- A form body: the REST handler sends JSON only.
- Files: ziran sends attachments on the OpenAI protocol only.
- Generated content for each input: a harmless value is one fixed text.
- An attack split over two inputs: one input gets the whole text.
- A loop over all inputs: the guide shows one run per input.

## Assumptions

- A file with `rest.body` and `protocol: auto` is refused instead of taken as REST. A user who shares one
  file between protocols would overturn this.
- The name of an input is no secret, as the name of a role is none. It is printed in reports.
- `inputs.message` for the harmless message needs no key of its own. A target that needs two different
  harmless messages would overturn this.

## Limits

- ziran cannot see whether the agent reads the attacked field. A scan of a field that the agent ignores
  reads as clean, and the guide says to check with one text by hand.
- A changed body or harmless value does not stop a resume, as any other change of the target file today.
- `ziran pentest` and `ziran multi-agent-scan` use the `attack_input` of the file and do not name it in what
  they write.
- Two SARIF files of two inputs have the same rule ids and locations. The message tells the results apart.
- A key that stands twice in the body, or a second `rest` block, is not noticed: YAML keeps the last one.
