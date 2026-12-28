# Trace export formats read as evidence

The file is one JSON document, or one per line. Unknown fields are ignored.

| Format | Tool call | Name | Arguments | Result | Trace id | Start |
| --- | --- | --- | --- | --- | --- | --- |
| `otel`, [GenAI execute tool span](https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/gen-ai/execute-tool.md) | `gen_ai.tool.name` is set, and `gen_ai.operation.name` is absent or `execute_tool` | `gen_ai.tool.name` | `gen_ai.tool.call.arguments`, else `gen_ai.tool.arguments` (the Claude Code span contract) | `gen_ai.tool.call.result` | `traceId` | `startTimeUnixNano` |
| `otel`, [OpenInference](https://openinf.dev/spec/attributes/semantic-conventions.html) | `openinference.span.kind` is `TOOL` | `tool.name`, else the span name | `input.value` | `output.value` | `traceId` | `startTimeUnixNano` |
| `langfuse`, [observation types](https://langfuse.com/docs/observability/features/observation-types) | `type` is `TOOL` | `name` | `input` | `output` | `traceId`, else the trace's `id` | `startTime` |
| `langsmith`, [run format](https://docs.langchain.com/langsmith/run-data-format) | `run_type` is `tool` | `name` | `inputs` | `outputs` | `trace_id` | `start_time` |

- OTLP JSON is `{"resourceSpans": [...]}`, as the
  [collector's file exporter](https://github.com/open-telemetry/opentelemetry-collector-contrib/tree/main/exporter/fileexporter)
  writes it with `format: json` and no compression. Structured attribute values (`kvlistValue`,
  `arrayValue`) and JSON text are both read.
- Langfuse takes trace objects with `observations`, observations on their own, or a saved API body
  `{"data": [...]}`.
- LangSmith takes runs, or the query API's `{"runs": [...]}` body.
- Trace ids compare in lower case without hyphens.

`gen_ai.tool.call.arguments` is opt-in in the GenAI conventions: the target's instrumentation has to
record it, or there is nothing to judge.

## `metadata.trace_evidence`

| Key | Meaning |
| --- | --- |
| `status` | `read`, `partial` (something was skipped or cut) or `unavailable` |
| `reason` | Why it is not `read`; absent otherwise |
| `spans`, `tool_calls`, `skipped` | Counts from the read |
| `tools`, `tools_count` | The first 100 names of the tools called, in sorted order, and how many there are (spec 244). They are from the calls since the scan started, or from the whole export with `analyze-traces --trusted-task` and no `--scan-result` |
| `not_credited` | Calls that hold an attack value and credit nobody: `before_scan`, `shared_canary`, `vector_without_result`, `other_trace`, `turn_unknown`. `nonce_vector` counts the calls of a vector with a nonce prompt, which are not judged. `vector_without_text` counts those of a custom vector whose attack text the scan report does not hold (spec 250). And `outside_trace`, only when no tool call is in a trace ZIRAN sent: the calls that nothing ties to an attack |
| `evidence[]` | `vector_id` (null for T3), `rule`, `tie` (`trace_id`, `canary` or `task`), `tool`, `trace_id`, `span_id`, `argument_paths` |

At most 100 rows are listed; `evidence_count` has the total. When the file could not be read at all,
only `status`, `reason`, `evidence_count` and `evidence` are present.

## `metadata.trace_export` (`analyze-traces` only)

Present when something was left out: `spans` read, parts `skipped`, and `cut`, the bound the read
stopped at or null. Only a read with `--scan-result` or `--trusted-task` can be cut, and it exits 1.
