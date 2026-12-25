# TypeScript agents

The item in our words: someone with a Vercel AI SDK or Mastra agent follows one page and gets a scan
whose findings rest on the tool calls in the agent's own spans. The page also says what they miss
compared with a scan that loads the agent into ZIRAN's process.

## Acceptance

- Given the example agent of each library with a scripted model, when CI follows the guide, then ziran scan lists the tools seen in the spans and at least one finding is backed by a recorded tool call.
- Given a safe variant of the same example, when it is scanned, then no finding is reported.

## What the libraries emit

Read on 2026-12-24 in the current docs, then checked on spans recorded from the pinned versions.

| | Vercel AI SDK 7.1.20, `@ai-sdk/otel` 1.0.211 | Mastra 1.91.0, `@mastra/otel-bridge` 1.6.7 |
|---|---|---|
| Docs | [Telemetry](https://ai-sdk.dev/docs/ai-sdk-core/telemetry), "GenAI tool call spans" | [OpenTelemetry](https://mastra.ai/integrations/observability/opentelemetry), "Semantic conventions", and [OtelBridge](https://mastra.ai/reference/observability/tracing/bridges/otel) |
| Span | `execute_tool {toolName}` | `execute_tool {tool_name}` |
| `gen_ai.operation.name` | `execute_tool` | `execute_tool`. The page gives `tool.execute` as an example, but the spans have `execute_tool` |
| Name | `gen_ai.tool.name` | `gen_ai.tool.name` |
| Arguments | `gen_ai.tool.call.arguments`, JSON text, on by default | the same. The docs do not name it, the spans have it |
| Result | `gen_ai.tool.call.result`, JSON text | `gen_ai.tool.call.result`, plain text for a string |
| Trace | the active OpenTelemetry context | the active OpenTelemetry context, through the bridge |

ZIRAN's reader takes all of these as they are, so it did not change. The recorded spans are now test
fixtures in `tests/fixtures/typescript_agents/`.

## What was missing

The scan counted the calls in the export but named a tool only when its call carried an attack value.
`read_note` was in no report. The outcome now has `tools` and `tools_count`, and the "Trace evidence" line prints them.

## How this fails

- A safe variant that calls nothing, or a route that answers with errors, also has no finding. The job
  requires both tools in the spans and no unmeasured attack in every run.
- The page and the job drift apart. A test compares the commands.
- The spans do not continue the trace, and a vulnerable agent gets no finding. The page shows the warning
  and names the loader hook that ES modules need. Without the hook the spans of the example start a trace
  of their own, with it they continue the one that was sent.
- A new version of a library renames an attribute. The versions are pinned, so this shows when someone
  raises them.

## Out of scope

- Tools from the spans in the scan's tool inventory and chain analysis.
- A live OpenTelemetry Collector. The example writes the OTLP file itself.
