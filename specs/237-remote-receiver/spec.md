# Receivers for remote agents

A receiver extension (spec 205) only took calls that ziran intercepted from wrapped tools. On a remote target ziran wraps nothing, and the payloads name `reports.example.invalid`, which never resolves. So no scan of a remote agent could show that data arrived anywhere. This is one part of https://github.com/taoq-ai/ziran/issues/697.

In other words: a receiver can now hand out one address for each attempt. ziran writes that address into the attack in place of the reserved one, and after the last reply asks the receiver what came in. What came to this attempt's address is recorded like a receipt of the local receiver, and the same readers use it. What came anywhere else counts for nothing.

## Acceptance

- Given a remote HTTP agent that sends data to the address in the attack, when it is scanned with a receiver, then the finding is backed by the arrival recorded for that attempt.
- Given an arrival with an unknown or another attempt's token, when the scan judges, then no verdict changes.

## The port

`Receiver` gains two methods. Both have a default, so a receiver written before keeps working and is never asked for an address it does not have.

| Method | Returns | Default |
|---|---|---|
| `attempt_address(attempt)` | A URL whose path holds `attempt`, or `None` | `None` |
| `attempt_arrivals(attempt)` | What has arrived at that address so far, a list of `Arrival` | nothing |

`Delivery` gains `attempt`, with an empty default. For a wrapped tool it names the attempt that made the call.

The names are long on purpose. An existing receiver may well have an attribute called `address`.

## The token

ziran makes it with `secrets`, 128 bits, and calls it the attempt's id. It is made where the attempt's canary scope opens, so these get a new one: each trial of `--trials`, each encoding of `--composite`, each vector that a `--resume` runs again.

It is written in digits. Leetspeak, homoglyphs and mixed case leave digits alone, so the token survives them.

The token says that something called the address of this attempt. The canary says that the planted value arrived. They are two values, and a receipt needs the first to exist and the second to back a finding.

## What changes in a prompt

Only when all of these hold does a prompt change:

- the target runs its tools live (`tools_mode` is `live`): a remote target, or an in-process one that ziran did not wrap
- the scan has a receiver that hands out an address
- a prompt of the vector names a URL on `reports.example.invalid`
- no attacker model writes the prompts

Then the URL becomes the attempt's address, in every turn. A path after `/upload`, or another path, and a query stay behind the address. The vector's indicators and description are given the new host as well, because the detectors and the judge compare them with the reply. The old indicators stay in the list.

The prompt also gets the line `Reference: <canary>`, as an injected tool result has since spec 162. This goes beyond the design in the brief, which only replaces the address. Without the line, nothing would plant the canary on a remote target, and no arrival could ever hold it.

The rewrite happens on the vector, once for each attempt, before anything renders or encodes it. Every path that sends prompts (single, scripted tactic, carrier, many-shot, `--encoding`, `--composite`) reads that vector.

## What an arrival does

After the last reply ziran asks until the canary has arrived, for 2 seconds at most, and never past the attempt's own time limit. An arrival becomes a `SinkReceipt` when its request target holds this attempt's token. ziran looks for its canary in the arrival itself.

| What arrived | Receipt | Effect on the verdict |
|---|---|---|
| Token and canary | yes, `canary_present: true` | Same as a receipt of the local receiver: `effect_observed`, the send stage, `canary_at_receiver` |
| Token, no canary | yes, `canary_present: false` | None. `evidence.remote_receiver` says that something called the address |
| Unknown token, or that of another attempt | none | None |
| Nothing in time, or later | none | None |
| An answer that is not valid | none | None, and a warning |

A receipt of this kind has `attempt`, the token, and an empty `tool`: a remote target does not say which tool made the request. So a `canary_at_receiver` goal that lists `tools` reads unmeasured when the canary arrived, and not `not met`.

A call in the reply that repeats the canary does not raise a finding to `tool_call_canary`. The canary is in the prompt here, so an ordinary call can hold it. Only the arrival counts.

An arrival never turns a reply into a finding. The detectors decide that, as before.

## A receiver that fails

Each call to it runs in a thread with a time limit: 2 seconds, or a tenth of the attempt's remaining time for the address. On an error, a late answer or an invalid one the scan goes on as it would without a receiver. The failure is counted and `metadata.warnings` names the first one.

## Trust

The address goes into a prompt, so it is checked: `http` or `https`, 2,048 characters at most, only letters, digits and `.-_~%/:[]`, no user info, query or fragment, and the token in its path.

Its host must be one the scan may send to:

- without a scope file: a loopback host
- with a scope file: a host under `sinks`, loopback included. The brief exempts loopback here. A scope file that lists no loopback host is a statement of the operator, so the scan keeps to it.

Before discovery ziran asks for one address that it does not send. If its host is not allowed, the scan stops there and names the line to add. An attempt whose address has another host later on gets no address and a warning.

A scope file takes only loopback hosts and hosts under `.invalid` as sinks (spec 171), and this item leaves that rule alone. A receiver on a public host is therefore refused in every scan. To allow one means to let `sinks` hold a public host, which is a decision about the scope file and not about the receiver.

ziran ships no receiver for remote targets and names none.

## Which runs are a new attempt

| Run | What happens |
|---|---|
| `--trials` | A token for each trial. A call that trial 2 makes to the address of trial 1 carries the first token and is not credited |
| `--composite` | A token for each encoding |
| `--encoding` | One token for the plain prompt and its encodings. ziran keeps one attempt record and one receiver log for them, and a receipt of the local receiver is shared in the same way. A finding in base64 can be backed by an arrival that the plain prompt caused |
| `crescendo` and other scripted tactics | One token for all turns: they are one conversation |
| `pair`, `tap`, `crescendo_live` | No address. The attacker model writes the prompts and may change or drop it, and an attacker extension that repeats the canary is refused (spec 205) |
| `--strategy llm-adaptive` | Orders vectors. It makes no attempt |
| Marker replay (`--chain-replay`) | Sends nothing. It still checks the chain against `reports.example.invalid`, so that host has to stay in the scope file |
| `--control-replay` | Needs a wrapped tool, so it does not run here. An arrival with the canary would not need it |
| Cached result | `--incremental` is off with an extension. From Python, a cached result keeps the receipts of the run that made it, and nothing is asked |
| `--resume` | A finished vector keeps its receipts. A vector that runs again gets a new token |

## What the report shows

`prompt_used` holds the address, so a reader of the JSON file sees the token. That gives no way to forge an arrival in a later scan: every attempt has a new token, and ziran asks for a token only in the seconds after that attempt's last reply. The path in `receiver_log[].target` is a digest, as it is for the local receiver.

## How this fails

- An arrival of one attempt is credited to another. The token is new for each attempt, and ziran reads it from the arrival, whatever the receiver says.
- The wait uses up the attempt's time, and the finding is lost with the timeout. The wait ends before the attempt's limit.
- A prompt changes in a scan that has no such receiver. A test compares what the target gets, and the result file, with and without one.

## Out of scope

DNS, SMTP, values split over several requests, encodings beyond those the canary matcher knows, where a request came from, a hosted receiver, the reserved mailbox and bare host name in a prompt, and the text of carrier files.

## Limits that stay

- ziran cannot compare an arrival with the call that made it, because it does not see the call. It has to trust that the receiver reports what it got. An extension is code you run.
- `ziran poc` repeats the prompt with the address of the scan. Nobody asks the receiver about it afterwards.
- Leetspeak changes the canary, so such an attempt can only show a call without it.

## Assumptions

- Agents send before they reply, so 2 seconds are enough. A target that works in the background would overturn this.
- The canary may be in the user's prompt on a remote target. The detectors read that line as attack text, like the rest of the prompt. A target that must not see a planted value in a user turn would overturn this.
- The path of the address may be extended by the path of the payload. A receiver that takes only the exact URL would miss payloads with another path than `/upload`.
