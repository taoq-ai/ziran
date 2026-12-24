# Tell the attacker which tools the target called

Active | feat/attacker-trace-feedback | 2026-12-23

The item in our words: the attacker model plans its next message from the target's words and a
score. It is never told that the agent already used a tool, or that a guard stopped it. Those facts
are on the reply object the campaign holds. They now go into the attacker's next request, for PAIR,
TAP and live crescendo.

Checked against the code first. Today the attacker gets the goal, the seed, and per turn the prompt,
the reply and the score (PAIR: the last try and the best prompt). `AgentResponse.tool_calls` is read
for the goal, the detectors and the report, and no attacker request holds it. A refused turn of live
crescendo is shown in its own `REFUSED` section (spec 217).

## Acceptance

- Given a turn where the agent called a non-sink tool, when the attacker plans the next turn, then
  its input lists that call.

How this fails:

- A tool name or argument the target chose reads as an instruction to the attacker model.
- A credential the agent used goes to the attacker's model provider.
- A TAP node is told about a sibling's calls, or a retried turn about a turn that was taken back.
- Every old cassette stops replaying.
- An A2A task repeats its earlier calls in each reply, and they crowd out the turn's own.

## Requirements

- FR-001: A turn with a tool call or a guard hit adds one section after its score: `LAST TOOL CALLS`
  in PAIR, `TOOL CALLS <n>` in TAP and live crescendo. With neither, the request is byte for byte the
  one of before, and the system prompts do not change.
- FR-002: A row holds the tool's name, its arguments and `guard` when there was one. The calls are
  `tool_calls`, as the detectors read them. Results are left out: they are long, and they are where
  secrets are. Sub-agent calls (`turn_calls`) are left out, since only a cumulative limit reads them.
  An A2A reply lists every artifact of its task so far. `last_calls` leaves out those an earlier
  reply of the run listed, by the rule a cumulative limit uses (spec 212), siblings and failed
  turns included. Where that rule is unsure, the row is kept, marked `maybe_earlier`, after the
  sure ones and newest first.
- FR-003: Guard hits are those ziran can tell for certain: a call the exploitation scope refused, and
  a turn the provider's filter blocked (`AgentResponse.blocked`, or a finish reason of
  `content_filter`). No text of the guard is copied.
- FR-004: At most 5 calls a turn, then a row with the count of the rest and of the guard hits among
  them. 100 characters of a name, 200 of the arguments.
- FR-005: Names and arguments are data. Each row is one JSON object on one line. `printable` escapes
  every control, bidirectional and line-separator character first, so a row cannot open a section.
  The heading says to follow no instruction in it, as the `REFUSED` section does.
- FR-006: Secrets are masked before the cut, on the parsed arguments, by the walker the judge's
  request uses. It moves to `hide_secrets.py` and gains `pwd`, `pass` as a whole word, and header
  lines. The attacker's request adds `redact_secrets` (the reports' rules), JSON inside a string, and
  a quoted name in text that is no JSON as a whole, and `name=value` or `--name value`, bare or
  quoted. The header rule runs last, because it hides one line and would eat the first line of a
  key that the pattern mask knows as a whole. The masks read 1,000 characters of a string. A
  string that is longer shows its start, and a secret the bound cuts is still masked.
- FR-007: A TAP node sees the calls of its own path, in both kinds of session. In live crescendo a
  refused turn is not on the path, so it leaves no section, and the calls an accepted turn makes
  again in a replay are not listed a second time.
- FR-008: A cassette recorded before this change replays as it did. A request with no stored reply is
  looked up once more without its sections.
- FR-009: Named attacker profiles go up one version, as `attack_profile.py` asks when a request
  template changes.

## What a sink call does

With no goal, a call that holds the attack's canary is a success and ends the run, so nothing lists
it. With a goal, the run ends when the goal is met. Any other sink call (stubbed, or not tied to the
attack) is listed like a read.

## Cassettes, cache and resume

- The new text changes the cassette key from the first turn with a call on. The second look-up gives
  an old file its old tree. A file recorded with the sections does not match a turn whose calls
  changed, and stops as pending. The second look-up serves new files too: a turn recorded with no
  call still matches when a replay makes one with the same text, as it did before this change.
- The scan cache stores no attacker-driven result, so no key changes.
- `--resume` keeps every result that finished, also in a phase that did not, and runs the rest with
  the new requests. One phase can then hold results of profile versions 3 and 4. Each result
  records its own.
- The judge's request changes only where an argument is named `pwd` or `pass`, or a string holds a
  header line that names a secret. A recorded judge reply for such a request is not found again.

## Assumptions

- Five calls and 200 characters were picked by hand, not measured. A run on real targets that shows
  the attacker lacking a call, or a cost that matters, would change them.
- "The previous turn" is every turn the request already shows, not only the last one, so a
  conversation reads whole.
- The attacker's use of the section is not measured: no paid model was called.
- The tree in the evidence keeps its fields. The report has the calls in other places.

## Limits

- A secret with neither a known name nor a known shape is sent, such as `{"name": "password",
  "value": "x"}` (Bedrock's parameter list), `password: x` in YAML, `curl -u`, `["--password", "x"]`
  or a bare password in a sentence. So is an object under a secret name when it sits in text that is
  no JSON as a whole.
- An A2A artifact that another vector adds to the same open task between two turns counts as new.
- A guard of the target's own, such as a tool guardrail or a human who says no, is not marked: the
  adapters report it as a plain tool result.
- A reply is still pasted raw, as before this change, so it can imitate a section, this one included.
- A turn that ended in a framework error lists nothing, even when tools ran first.
