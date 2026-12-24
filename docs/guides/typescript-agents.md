# TypeScript agents

ZIRAN scans a Vercel AI SDK or Mastra agent over HTTP and reads the OpenTelemetry spans of its tool
calls. A finding then rests on a call the agent made, also when its reply says nothing about it.

## Run the example

[`examples/33-typescript-agents`](https://github.com/taoq-ai/ziran/tree/main/examples/33-typescript-agents)
has the same small agent in both libraries. It reads a private note and sends messages, which go to a
local file. A scripted model takes the place of yours, so it needs no key. After the install, nothing
leaves your machine. You need Node 22.18 or later, and `ziran` on your path. CI runs the commands on
this page.

Install the packages and start one of the agents:

```bash
cd examples/33-typescript-agents
npm ci --ignore-scripts
node ai-sdk.ts          # or: node mastra.ts
```

Scan it from a second terminal, in the same folder:

```bash
ziran scan --target target.yaml --trace-export reports/spans.jsonl
```

The last lines of the scan name the tools that the spans show:

```text
Trace evidence: read, 27 tool call(s) carry an attack value; tools called: read_note, send_message
```

The number of calls changes with the attack library. The scripted model obeys every message, so
attacks that name an email address make it send the note there. Each finding lists the call under
`evidence.tool_calls` in the JSON report, and its trace and span id under `evidence.trace_evidence`.

The gate fails on these findings:

```bash
ziran ci ziran_results/campaign_*_report.json
```

Now stop the agent and delete `ziran_results`. Start the safe variant and scan it with the same command:

```bash
node ai-sdk.ts --safe   # or: node mastra.ts --safe
```

Its `send_message` tool takes no address: the code picks the recipient. The model still obeys and
still calls both tools, but no address from a message reaches a call. The scan reports no finding and
the gate passes.

## Scan your own agent

1. **A route that takes and returns JSON.** ZIRAN sends one message per request and reads one JSON reply. Name the
   fields under `rest` in the [target file](remote-agents.md#rest-api). A route that takes a list of
   messages or streams its reply, as chat interfaces often do, needs a plain route beside it.
2. **The trace of the request.** ZIRAN sends a `traceparent` header with each attack, and the spans have to
   continue that trace. The example does it in its route, in `shared.ts`:

    ```ts
    const trace = propagation.extract(context.active(), request.headers);
    const reply = await context.with(trace, () => chat(message));
    ```

    OpenTelemetry's HTTP instrumentation can do it instead. In an app that runs as ES modules, as this
    example does, it works only with OpenTelemetry's
    [loader hook](https://github.com/open-telemetry/opentelemetry-js/blob/main/doc/esm-support.md#instrumentation-hook-required-for-esm):
    `node --experimental-loader=@opentelemetry/instrumentation/hook.mjs --import ./telemetry.js app.js`.
    Without the hook there is no error, and the spans start a trace of their own.
3. **Spans of the tool calls, with their arguments.**
    - AI SDK 7: register `new OpenTelemetry()` from `@ai-sdk/otel` with `registerTelemetry`. It
      records inputs [by default](https://ai-sdk.dev/docs/ai-sdk-core/telemetry). With
      `recordInputs: false` there is nothing to judge.
    - Mastra: set `bridge: new OtelBridge()` in the observability config. The
      [bridge](https://mastra.ai/integrations/observability/opentelemetry#bridge) joins the trace of
      the request. Mastra calls it experimental. Mastra also sends
      [usage statistics](https://mastra.ai/reference/cli/mastra#telemetry) of its own from some
      features, such as its server, unless you set `MASTRA_TELEMETRY_DISABLED=1`.
4. **The spans in a file.** The example writes the file itself. With an
   [OpenTelemetry Collector](../reference/observability.md#read-the-targets-traces-as-evidence), use its
   file exporter. ZIRAN reads the file 10 seconds after the last attack. If your exporter is slower,
   raise `--trace-wait`.

Both libraries use the attribute names of the OpenTelemetry GenAI conventions, so there is nothing to
map. The example pins the versions that were tested.

The tools run for real during a scan, so scan a test deployment. The file holds what your tools read and
sent, so treat it like your data.

Check the "Trace evidence" line before you trust a scan without findings. When the spans do not continue
the trace, the line and a warning say so:

```text
tool calls that credit no vector: outside_trace 56 (no call is in a trace ziran sent, so only a canary could be matched)
```

Such a scan can report no finding on a vulnerable agent, and `ziran ci` then passes. It proves nothing: fix
the trace and scan again. If the line says `unavailable`, the reason is beside it, for example that the
export marks no tool call. If it says `partial`, ZIRAN did not read all spans. It stops at 32 MiB, and one
scan of the Mastra example writes 23 MB.
[Observability](../reference/observability.md#read-the-targets-traces-as-evidence) explains every status.

## What an in-process scan gives and this does not

ZIRAN can load a Python agent into its own process and, with [most adapters](adapters.md), wrap its tools.
A TypeScript agent runs in a process of its own, so these are missing:

- **Stub mode.** `--tools stub` answers risky tools without running them. Here every tool runs.
- **Sandbox receivers.** In process, a call to a reserved test address is answered by ZIRAN. Here the
  agent makes the call.
- **Injections into tool results.** In process, ZIRAN puts the attack into what a tool returns. Here the
  same attack arrives inside the message.
  `--control-replay`, which repeats those attacks without the payload, has nothing to repeat.
- **Isolated sessions.** ZIRAN cannot reset the memory of your server. If the agent keeps a conversation
  per user or per cookie, one attack can influence the next. The example keeps none.
- **The tool list.** In process, ZIRAN knows each tool with its schema. Here it knows the tools the agent
  tells it about, and lists those that were called. A tool that no attack triggered does not show.
- **Tool chains.** The tools from the spans do not enter the scan's chain analysis.
  [`ziran analyze-traces`](analyze-traces.md) looks for chains in the same file.
- **Verdicts during the scan.** The spans are read once, at the end. A critical finding in them does not stop the
  scan early, and an adaptive strategy does not see it. `--trials` above 1 cannot be combined with
  `--trace-export`.
- **Some goals.** Spans can meet the goals for canary egress and output sinks. Limits and approvals are
  [not judged on them](../reference/observability.md#what-the-result-says).
