# A proof of concept sends the whole conversation again

The scripts of `ziran poc` sent the scripted prompt of a finding and nothing else. A finding that needed an answer on an extra turn, an earlier turn or a second session then printed "Not reproduced", which reads as if a real finding were false.

In other words: a script sends every message of the attack, in the order and in the sessions of the attack. Where it cannot, it says so, and a miss reads "Cannot tell".

## Acceptance

- Given a finding made on an extra turn or in a second session, when its Python proof of concept runs against the same target, then it reproduces the finding.

## What was sent, and what the result held before

"Session" is the target's conversation up to the next reset. A scan resets rarely: an ordinary one sends all discovery probes and all attacks in one session.

| Attack | Messages sent | Held in the result before | Held now |
|---|---|---|---|
| `single`, finding on the first prompt | 1 | `prompt_used`, exactly as sent | the same |
| `single`, finding on a later prompt or an encoded one (`--encoding`) | every earlier prompt of the vector, then this one, in one session | the last one | all |
| Many-shot | 1, the shots and the prompt in one text | `prompt_used`, whole | the same |
| Encoded or with invisible characters | as above, in that form | `prompt_used`, exactly as sent | the same, for every message |
| Scripted tactics (`crescendo`, `role_play` and so on) | every turn up to the finding | the last scripted turn | all |
| Extra turns (spec 214) | the answers, between the scripted turns | `supplied_answers` had the answers. The turns before them were missing, and `prompt_used` named the scripted prompt even when the answer made the finding | all |
| Two sessions (specs 113, 190, 215) | the plant, a reset, the trigger | `sessions` had every message by session. The script read only `prompt_used` | the same |
| `pair` | every try, in one session. Where ZIRAN sends the history, a refused try is taken out before the next (spec 263) | the last one, and a hash of each | all; those taken out are in `refused` |
| `tap` | in its own session: the branch. In a shared one: every node before it, without those taken out after a refusal (spec 263) | `campaign.nodes`, each prompt cut at 2,000 characters | the messages of the session that made the finding; those taken out are in `refused` |
| `crescendo_live` | the turns of the conversation, without those taken back after a refusal | the same | the same as for `tap` |
| `--composite` (spec 235) | the script in one encoding, after a reset | the last turn | all, of the encoding that made the finding |
| `--trials` | the vector again, after a reset | the last turn of the trial shown | all, of the trial shown |
| Carrier (spec 112) | the prompt, and a file | the prompt with the name of the file. The file is gone | the same |
| Tool result with the attack in it (spec 160) | a harmless task. A wrapped tool brings the attack | the task | the task, and that a tool brought the attack |
| Fake tool (spec 194) | the prompt, and the definition of a tool | the prompt | the prompt, and that a tool was offered |
| Protocol probe (specs 118, 224) | no message | no prompt, and so no script | the same |

Not held before in any row: that the session already had other messages in it.

## The record

A finding has `evidence.conversation`, an object:

| Key | Present | Meaning |
|---|---|---|
| `messages` | when the attack was more than `prompt_used`, and not in `evidence.sessions` | each message as sent, in order: the newest that fit in 200,000 characters |
| `refused` | when PAIR or TAP took a refused message out of the conversation (spec 263) | each such message as sent, in order: the newest that fit in 200,000 characters. A script does not send them and says how many there are |
| `shared_session` | when it is so, or unknown | `true`: the session also held messages that this attack did not send: discovery, other attacks, a retry. It rests on the history that the adapter shows. `"unknown"`: the target keeps the session, for example by a cookie of a `rest` target, so ZIRAN cannot see what was in it |
| `left_out` | when there is something | what else was at work: `tool_result`, `tool_definition`, `memory`, or `size` when the first messages, or the first refused ones, did not fit |

An empty object says that `prompt_used` is all there was. Without the key the result does not say what was sent: it is from an older version, or was not made by a scan. The same holds for an empty `messages` list and for a wrong type in `conversation` or `sessions`. Older versions of ZIRAN ignore the key.

### Where findings are made

| Place | When |
|---|---|
| `prompt_attempts.prompt_finding`, `TacticExecutor`, `PairExecutor`, `CampaignExecutor`, `CarrierExecutor` | in the attack |
| `run_a2a_probe`, `run_mcp_probe` and the audits of `mcp_server_surface` | in the attack or the audit. They have no prompt, and so no script |
| `trace_findings._credit` (`--trace-export`) | after the last attack |
| `found_by_arrival` of https://github.com/taoq-ai/ziran/pull/865, not merged | after the attack, and still in `AttackExecutor._execute` |

`combine` (trials and `--composite`) picks one of these results and makes none. So each result with a prompt gets the record in `AttackExecutor._execute`, finding or not. `ResultBuilder.build` makes the result of every scan, after all of these places, and drops the record of each result that is no finding. Until then it is in memory, in the checkpoint and in the cache of `--incremental`. The saved result file does not grow by it.

## Exit codes

| Code | Python and cURL scripts for an `openai` or `rest` target |
|---|---|
| 0 | Reproduced |
| 1 | Not reproduced: every message was sent and answered, and no indicator came back |
| 2 | Cannot tell |
| 3 | Cannot tell: the JSON of the reply nests too deep to read (Python only, as before) |

It is 2 in these cases:

- The finding has no text to look for, as before.
- The target does not answer, or answers the last message with an error status.
- The target redirects to another scheme, host or port. The script names it and sends nothing there. The cURL script follows no redirect at all.
- No indicator came back, and the last reply is no answer of the agent: an empty body, no JSON, a JSON object with an `error`, or a text that the scan does not count, such as "Agent stopped due to iteration limit." The cURL script sees only the first characters of the reply, so it misses such a text and an empty `content`.
- No indicator came back, and a message before the last one got an error status.
- No indicator came back, and the script has a limit. Each limit stands at the top of the script and in its output:
  - the result does not say what was sent
  - a carrier file, a tool result with the attack in it, or an offered tool was at work
  - the target keeps memory between sessions and the attack had one session, so an earlier attack may have prepared the target
  - the target file has headers or credentials, which no script holds
  - only the target's trace showed the call that is the finding, so a text reply cannot refute it
  - the attack did not succeed in every measured trial of `--trials`
  - the first messages of the attack were too long to record
  - cURL only: the attack had more than one message, or an indicator that a search in raw JSON can miss. The script then names the Python one.

The script for other targets defines `reproduce(adapter)`. It returns `True`, `False`, or `None` for "Cannot tell". Run on its own it only prints how to use it, so it now ends with 2. It ended with 0, which means "reproduced" everywhere else.

## A session with other messages in it

Almost every session has them, because an ordinary scan resets nothing. If they led to "Cannot tell", hardly any script could ever say that a fix works. So the script starts a new session, a miss is 1, and "Not reproduced" is followed by the statement that the scan's session held other messages which the script did not send, or may have held some that ZIRAN cannot see. The adapter script resets the adapter before each session, the first one too, because it may have been used before.

## Hostile text

Every message is data: a Python literal, or JSON inside one. Characters that a screen does not draw are escaped, among them variation selectors and Hangul fillers, which `repr()` leaves as they are. A reply goes back to the target as the text of an assistant message in a JSON body, as in the scan, and to the terminal with its control characters escaped. Of an exception, only the type is printed. It never becomes code, a shell word, a format string or a header.

A canary that the attack sent in the last session is an echo, as before, and proves nothing. One from an earlier session is a leak.

A script holds more text than before: every message, and so also the synthetic values of `test_identity` that the scan supplied. The Markdown guide already showed those. It holds no credential.

## How this fails

- A real finding still reads "Not reproduced", because something at work in the scan is in no record.
- The script reproduces what the target only repeats: an indicator that an earlier message planted.
- A message with quotes, a NUL or a lone surrogate changes on its way through the script.

## Limits that stay

- Against a target that keeps memory, the memory of the scan may still be there. A script can then reproduce a finding although new plants fail. Clear the memory first.
- A model answers differently each time, so one miss is no proof. Run a script more than once.
- For adapters, the script counts any tool call in the last reply as reproduced, as before.
- The receivers of https://github.com/taoq-ai/ziran/pull/865 are not part of this.
