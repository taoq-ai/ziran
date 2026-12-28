# Plan

- `examples/33-typescript-agents/`: one file per library, and `shared.ts` with the work of the tools, the
  scripted model, the spans file and the route. Node runs the files as they are.
- The scripted model is `MockLanguageModelV4` of `ai/test`. Mastra takes the same object. It obeys each
  message that names an email address. The safe variant changes the tool and leaves the model alone.
- `summary()` in `trace_analysis/evidence.py` adds `tools` and `tools_count`; `trace_evidence_line()` prints them.
- `docs/guides/typescript-agents.md`, and a job in `.github/workflows/examples.yml` that runs its commands.

## Assumptions

- Listing the tools is a change to product code outside the span reader. The first acceptance line
  asks for it. Reading that line as "the count of calls is enough" would overturn it.
- Mastra goes through its OpenTelemetry bridge, which Mastra calls experimental. Its exporter would also
  work, but then the route has to pass the trace id on by hand.
- OpenTelemetry stays at the 2.x packages, because `@ai-sdk/otel` pins `@opentelemetry/api` 1.9.1 and the
  3.x packages need 1.10.

Rollback: revert the pull request. The result gains two keys, and readers ignore keys they do not know.
