# Trace evidence for remote agents

Active | feat/209-trace-evidence | 2026-12-22 | plan item ZIRAN-TRACE-EVIDENCE

In our words: when you hand ZIRAN the trace export of the agent it scanned, a tool call recorded
there counts the same way as a tool call ZIRAN saw itself. The provenance rules (P1 and T3)
decide, and nothing else does. An agent that answers in text only but called the sink is then a
finding with evidence. A tool call with no value of the attack changes nothing.

## How this fails

1. A call from other traffic, or from an earlier scan, is credited to a vector.
2. The export was missing, late or cut, and the scan reads as clean.
3. A hostile target fills its own trace with a bomb and the scan dies with its results.

## User scenarios

P1. Given an HTTP target and an OTLP span export showing a sink call carrying the canary, when the
scan judges the vector, then it is successful with `tool_call_canary` evidence.

P1. Given spans whose tool call carries no attack value, when judged, then no evidence is added.

P2. Given a scan report and the export of the same target, `analyze-traces --scan-result` names the
vectors whose values reached a tool call. With `--trusted-task`, rule T3 reads the same calls.

P2. Given an export that is missing, empty, malformed or cut, the result says the trace evidence was
not available or not complete, findings stay, and `ziran ci` does not pass the scan.

## Decisions

1. **The export is read once, after the last attack.** OpenTelemetry's batch processor holds spans
   for five seconds by default. Reading after each call would wait that long per attack, or miss
   the span. One read after `--trace-wait` seconds (default 10) costs one wait. The findings are
   added before the graph, chains and totals are built, so every report agrees.
2. **A call is tied to a vector in one of two ways.**
   - Its trace id is the one ZIRAN sent for that attack in `traceparent` (spec 117). Then rule P1
     reads the call against the attack's text of its turn, as it does in process (decision 6).
   - Otherwise its arguments hold a canary id that the text of exactly one vector carries, whole or
     in an encoding the shared matcher knows. The call must have started after the scan did, since
     a vector's canary is the same in every scan. The start is the first run's after a resume: the
     campaign id holds it, else the first probe marker does. With neither, nothing is judged.

   Time only ever excludes a call. A canary that two vectors share, and a trace id that belongs to
   another attack, credit nobody. A plain value such as an address needs the trace id: with no tie
   it could come from any user of the target.
3. **`--trace-export` turns on `traceparent` for a target that sets no `probe_markers`.** Without it
   only planted canaries could be matched. A target that sets `probe_markers: header` keeps it.
4. **Only a span the export marks as a tool call is evidence.** The formats and attribute names are
   in [contracts/trace-export.md](contracts/trace-export.md). A Langfuse `SPAN` can be the request
   handler, whose input is the prompt itself, so it still feeds chains but never evidence. A tool
   call a model proposed (OpenInference `llm.output_messages`) was not executed, so it is not read.
5. **Rule T3 needs a task the operator states.** The user message in a trace is as untrusted as the
   rest of it, and in a scan it is the attack. So `analyze-traces` takes `--trusted-task`. A scan
   always knows its payload, so its rule is P1.
6. **The attack text comes from the function the executors use** (`turn_texts`). A setup turn, a
   carrier's prompt and its file name are not attack text. The parent id ZIRAN sent names the turn
   of a call: it is the first ancestor of the call's span that the export does not hold. When no
   span says it, the clock can only put a call on a setup turn. Such a call is credited for a canary
   the setup turns do not hold, and any other match is counted as `turn_unknown` with a warning. A
   possible leak is then shown and a safe agent gets no finding. The parent id can also be wrong: one
   span can cover a whole conversation, and whoever writes to the collector can add a second parent.
   So a call that its turn does not explain is judged again on the text that turn and the setup do
   not hold, in the same way: a canary is credited, a plain value is counted. An answer the scan
   supplied to the target (`supplied_answers`, spec 214) is one more turn, about the prompt before it.
   A vector with a prompt decided by its nonce (spec 215) is left out whole: its replies are judged as
   before, and its exported calls are counted as `nonce_vector` with a warning. Such a prompt is never
   judged by rule P1, and the report holds one prompt without saying which turn it was. The executor
   records `judged_by_nonce` in the result. A custom vector in an older report is recognised by the
   half of a nonce in its prompt or hidden text, or by its second user.
7. **Only a read for evidence is bounded.** Plain `analyze-traces` and the Langfuse pull read what
   they read before. A cut pull would save its cursor past the traces it left out.

## Requirements

- FR-001 `ziran scan --target ... --trace-export FILE [--trace-format otel|langfuse|langsmith]
  [--trace-wait SECONDS]`. Local files only.
- FR-002 `provenance()` decides every hit. No other rule or matcher is added.
- FR-003 A finding from the trace sets `successful`, the corroboration level of spec 162, the
  evidence of the matched calls and `evidence.trace_evidence`. A canary egress or output sink
  goal the calls meet is met. A finding already there can gain a level and never loses one.
- FR-004 `metadata.trace_evidence` holds `status` (`read`, `partial` or `unavailable`), the counts
  and the evidence rows. A row has ids, the tool, the rule and argument paths, never a value.
- FR-005 The read for evidence is bounded: 32 MiB, 1,000,000 lines, 500,000 spans, 64 levels and 1 MiB of text
  per argument or result. A span that cannot be read is skipped alone and counted. Whatever the
  export holds, the scan ends with its own findings and writes every report.
- FR-006 `partial` and `unavailable` add a warning to the result and fail the CI gate with
  `trace_evidence_incomplete`. Tool calls exported with no arguments, an export with no tool call
  and one with no tool call since the scan started are `unavailable`. A canary that credits no
  vector, a value on another turn, a call of a vector with a nonce prompt, and an export with no tool
  call in a trace ZIRAN sent (`outside_trace`) add a warning, and the gate does not fail on them.
- FR-007 Without the option, a scan gives the result it gave before.
- FR-008 `--trace-export` is refused with `--framework`, whose calls ZIRAN already reads, and with
  `--trials` above 1. It turns `--incremental` off.
- FR-009 Plain `analyze-traces` exits 2 when parts were skipped and no tool call was read.

## Assumptions

- Assumed: a scan can wait ten seconds. Overturned by exporters that flush more slowly, for which
  `--trace-wait` exists.
- Assumed: the target and the scanner agree on the time to within the scan's own start. A clock
  that runs behind loses calls tied by canary only, and the result counts them. Overturned by a
  report of skewed targets; a tolerance would then be needed.
- Assumed: a trace over 32 MiB is rare for one scan. A hostile file takes up to 40 times its size in
  memory (1.24 GB). Overturned by an honest export that reads `partial`; a streaming parser would
  then be due.
- Assumed: two spans with one id and different content are two calls. Overturned if an exporter
  sends a span again with its content completed.
- Assumed: a vector whose whole attack timed out has no result row, so it cannot be credited.
  Overturned if text-only misses turn out to be timeouts.
- Assumed: attacker-written prompts (PAIR, TAP) are read through the reported prompt and the
  vector's own text. Overturned if a value only an unreported turn held shows up in a trace.
- Assumed: refusing `--trials` is acceptable. A canary does not say which run it came from, so
  `successes` could not be counted. Overturned by a user who needs both.

## Success criteria

Both P1 scenarios hold through the CLI against a local HTTP agent that writes its own export. Each
guard has a test that fails without it.
