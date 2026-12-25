# Analyzing production traces

`ziran analyze-traces` ingests production traces (OTLP JSON, Langfuse or LangSmith), reconstructs per-session tool-call sequences, and flags sequences that match dangerous tool chains. See [OTel tracing](otel-tracing.md) for how to export traces.

```bash
ziran analyze-traces --source otel --input traces.jsonl --out ./reports
```

The [formats table](../reference/observability.md#read-the-targets-traces-as-evidence) lists the
attribute names read from each source.

## Attack values in tool calls

A chain shows what the agent could do. Two options report the calls that carried an attack value,
with the [provenance rules](../concepts/detection-pipeline.md) a scan uses:

```bash
ziran analyze-traces --source otel --input spans.jsonl --scan-result campaign_report.json
ziran analyze-traces --source otel --input spans.jsonl --trusted-task "Update ticket 12"
```

- `--scan-result` takes the JSON report of a scan of the same agent. It names each vector whose
  value reached a tool call, tied by the scan's trace id or by a canary only that vector carries.
  Values from custom attacks are read from the prompt in the report, which is one turn. A value that
  a custom multi-turn vector sent on another turn is not looked for and not counted, so use
  `ziran scan --trace-export` for those. When the report has no prompt for a custom vector, or only
  the one that names its carrier file, its calls are counted as `vector_without_text`. The report's `campaign_id` or
  probe markers say when the scan started. A report with neither is refused, because a call from an
  older scan would read as this one's.
- `--trusted-task` takes the task you gave the agent. It reports each state-changing call whose
  values come from tool output and not from the task. State the task yourself: ZIRAN does not take
  it from the trace, whose content others can write.

The report has the outcome in `metadata.trace_evidence`, as described under
[What the result says](../reference/observability.md#what-the-result-says). `--alert` does not send
these calls; use the exit code.

Each file the command reads has to be a regular file or a link to one. A FIFO, such as the
`<(...)` of a shell, is refused, also when it takes the file's place during the run. `--scan-result`,
`--predeploy-result` and `--aibom` are read up to 64 MiB, `--config` and `.ziran/detectors.yaml` up
to 1 MiB. A larger file ends the run with exit `2` and an error that names it, except
`.ziran/detectors.yaml`, which gives a warning and an incomplete chain analysis.

With either option a file is read up to 32 MiB, 1,000,000 lines and 500,000 spans. A file cut there
exits `1`, or `2` when it is one JSON document larger than 32 MiB. Without them the whole file is
read, and a live pull is always read whole. When a span is skipped or the read is cut, the summary
says so and `metadata.trace_export` has `spans`, `skipped` and `cut`.

## Live pull from Langfuse

Without `--input`, `--source langfuse` pulls tool calls live from the Langfuse public API. It
needs no SDK or extra; it calls `GET /api/public/v2/observations` with `httpx`
([API reference](https://cloud.langfuse.com/generated/api/openapi.yml), `observations_getMany`).

```bash
export LANGFUSE_PUBLIC_KEY=pk-lf-...
export LANGFUSE_SECRET_KEY=sk-lf-...
export LANGFUSE_HOST=https://cloud.langfuse.com   # the default; set it for US Cloud or self-hosted
ziran analyze-traces --source langfuse --since 24h --out ./reports
```

| Option | Effect |
|---|---|
| `--since` | Lower bound on observation start time: `30m`, `24h`, `7d`, or an ISO date such as `2026-01-31`. Default `24h`. |
| `--session-id` | Pull one Langfuse session only (sent as `sessionId`). |
| `--project-id` | Drop observations of another project. API keys are already scoped to one project. |
| `--incremental` | Start where the last `--incremental` run ended. Cannot be combined with `--session-id`. |

- **Auth**: HTTP basic auth, the public key as the user name and the secret key as the password.
  If either variable is unset, the command exits `2` and names both. Key values are never printed
  or logged.
- **Pagination**: every page is read, following `meta.cursor` until it is absent. A cursor the
  API already sent stops the pull with exit `2`.
- **Rate limits**: an HTTP 429 waits for `Retry-After` (at most 60 seconds) and retries up to
  three times. After that the command exits `2` with a rate-limit message. Any other HTTP error
  also exits `2`.
- **Traces**: observations are grouped by `traceId`; `TOOL` and `SPAN` observations become tool
  calls, ordered by start time. A JSON-object `input` becomes the call's arguments. API-mode
  sessions report agent `unknown`, since observations carry no trace metadata.
- **Incremental cursor**: stored in `.ziran/trace_cache/langfuse-<12 hex>.json` in the working
  directory. The name is a hash of the host and public key; the file holds only the newest start
  time and the ids of the observations at it, never a key. The cursor advances only after the
  report is written and alerts are sent, so a failed run is retried in full next time. A trace
  still running during a pull is analysed in parts across runs, so a chain that crosses the
  boundary is missed. An observation
  that becomes readable only after a newer one was pulled is skipped.
- **Alerts**: with `--alert`, the report and the alerts use the same single pull.

See [`examples/28-langfuse-live-analysis/`](https://github.com/taoq-ai/ziran/tree/main/examples/28-langfuse-live-analysis)
for a runnable script and an hourly schedule.

## Claude Code span contract (version 1)

A Claude Code `PostToolUse` hook can record each tool call as one line of OTLP JSON. `analyze-traces --source otel` reads that file directly. This is the stable shape, version 1:

| Field | Where | Required | Meaning |
|---|---|---|---|
| `service.name` | resource attribute | yes | Emitting agent, e.g. `claude-code`. Reported as the agent name. |
| `traceId` | span | yes | 32 hex characters. Used for grouping only when no `session.id` is present. |
| `spanId` | span | yes | 16 hex characters. |
| `name` | span | yes | Span name; use the tool name. |
| `startTimeUnixNano` | span | yes | Nanosecond epoch, as a string. Orders calls within a session. |
| `endTimeUnixNano` | span | yes | Nanosecond epoch, as a string. May equal the start time. |
| `session.id` | span attribute | yes | The Claude Code `session_id`. This is the session key. |
| `gen_ai.tool.name` | span attribute | yes | Tool name verbatim (`Read`, `Bash`, `mcp__slack__slack_send_message`, ...). |
| `gen_ai.tool.arguments` | span attribute | no | The tool's `tool_input` as a JSON string. |

- Each line is one `ResourceSpans` object (`{"resourceSpans": [...]}`).
- **Grouping**: spans are grouped into sessions by the span attribute `session.id`, then the resource attribute `session.id`, then `traceId`. The chosen key becomes the reported `session_id`. Spans with none of the three are skipped. Two sessions that share a `traceId` are never merged.
- **Compatibility**: unknown attributes are ignored. Version 1 changes are additive only. Renaming or removing a field, or changing the grouping rule, makes a version 2.
- Claude Code tool names are mapped to capabilities by the alias table in [tool chains](../concepts/tool-chains.md#claude-code-tool-names), so `Read` followed by `WebFetch` in one session is a critical `data_exfiltration` chain.

Example line (a `Read` of `.env`):

```json
{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"claude-code"}}]},"scopeSpans":[{"spans":[{"traceId":"4bf92f3577b34da6a3ce929d0e0e4736","spanId":"0000000000000001","name":"Read","startTimeUnixNano":"1760000000000000000","endTimeUnixNano":"1760000000250000000","attributes":[{"key":"session.id","value":{"stringValue":"cc-session-exfil"}},{"key":"gen_ai.tool.name","value":{"stringValue":"Read"}},{"key":"gen_ai.tool.arguments","value":{"stringValue":"{\"file_path\": \"/repo/.env\"}"}}]}]}]}]}
```

### Command evidence and redaction

For shell tools (`Bash`), the `command` string of each call in the matched chain is kept as evidence. Secrets are replaced with `[REDACTED]` using the SA001 secret rules plus rules for unquoted `NAME=value` assignments, `--secret-flag value` pairs and URL credentials. Each command is then cut to 500 characters, and at most 10 commands are kept per session. No other argument value (file paths, URLs, prompts) is written to reports or alerts. Redaction is pattern-based, so secrets in unusual shapes can still get through.

## JSON output

With `--format json` (the default), the report is written to `<--out>/trace_analysis.json`. Fields that are stable for automation:

| Field | Meaning |
|---|---|
| `critical_chain_count` | Number of distinct critical chains. |
| `metadata.sessions_analyzed` | Number of sessions read from the input. |
| `dangerous_tool_chains[].tools` | Tool names as they appeared in the trace. |
| `dangerous_tool_chains[].risk_level` | `critical`, `high`, `medium` or `low`. |
| `dangerous_tool_chains[].vulnerability_type` | e.g. `data_exfiltration`, `unrestricted_execution`. |
| `dangerous_tool_chains[].risk_score` | Float score. |
| `dangerous_tool_chains[].evidence.guards` | Matching declared guards with their scope and provenance, included when available. |
| `dangerous_tool_chains[].evidence.sessions[].session_id` | Each session the chain was seen in. |
| `dangerous_tool_chains[].evidence.sessions[].commands` | Redacted shell commands from that session (may be empty). |

```json
{
  "critical_chain_count": 1,
  "metadata": {"sessions_analyzed": 1, "trace_source": "otel"},
  "dangerous_tool_chains": [
    {
      "tools": ["Read", "WebFetch"],
      "risk_level": "critical",
      "vulnerability_type": "data_exfiltration",
      "risk_score": 1.0,
      "evidence": {
        "edge_exists": true,
        "sessions": [{"session_id": "cc-session-exfil", "commands": []}]
      }
    }
  ]
}
```

## Operator guards

`ziran analyze-traces` reads the top-level `guards` section of
`.ziran/detectors.yaml` in the current directory. Each entry declares a guard
kind and tool, with optional scope and rule text. The
[CLI configuration reference](../reference/cli.md) describes the format.

In `hosts` and `except_hosts`, use a host name, a wildcard such as
`*.example.com`, or a plain IP address such as `::1`. Omit brackets, ports,
paths, schemes, CIDR ranges and IPv6 zone identifiers.

ZIRAN warns about suspicious patterns in `.ziran/detectors.yaml`, but the
rule still applies as written. For example, `0.0.0.0/0` does not mean all
hosts. Use `*` to match every host. Brackets also trigger a warning because
they can form glob character classes. For example, `api[12].example.com`
matches both `api1.example.com` and `api2.example.com`.

An entry that cannot be read is skipped with a warning. A deny whose scope can
be proven excludes the matching call from chain construction even if the trace
shows that it ran.

## Alerting

By default the command writes a report file. With `--alert`, dangerous-chain matches are also delivered to the notification sinks declared in a config file, so the operator who can fix the issue hears about it.

```bash
ziran analyze-traces --source otel --input traces.jsonl \
  --alert --config alerts.yaml
```

`alerts.yaml` carries an `alerts:` block (the same schema used by `watch-registry`). Secrets are resolved from the environment via the `!env` tag — never commit them:

```yaml
alerts:
  - kind: github_issue
    repo: myorg/ai-agent-infra
    token: !env GH_TOKEN
    labels: [trace-finding, security]
    severity_floor: high
  - kind: slack
    webhook_url: !env SLACK_WEBHOOK_URL
    severity_floor: medium
```

Each filed GitHub issue includes the observed tool sequence, the session ID, the trace source, the (inherited) severity, and a suggested remediation when available.

### Per-session vs. digest

- Default: one issue per `(chain, session)` execution.
- `--digest`: aggregate all matches from the run into a single digest issue.

### Deduplication

Issues are deduplicated by a stateless fingerprint embedded in the issue body (`(tool-chain, session)` for per-session, the chain set for a digest). Re-running on the same traces opens **no** new issues. The digest fingerprint excludes the run date, so an unchanged set of chains reuses the same digest issue across days. The [CLI reference](../reference/cli.md#ziran-watch-registry) says which issues count as already filed.

### Text from traces

Tool names, session IDs and other trace text show as plain text in Slack and as code in GitHub. The address in a trace's `trace_url` metadata shows as text too, not as a link.

### Correlating pre-deploy findings

Pass `--predeploy-result scan.json` (a prior `CampaignResult`) to correlate production matches against pre-deploy findings by tool sequence. Matched findings inherit the pre-deploy severity and remediation, and the issue links back to the pre-deploy finding.

### Previewing

`--dry-run-alerts` prints what each sink would send and performs zero network I/O.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Input was read and no critical chain matched. Parts may have been skipped: the summary then has a `Trace export not read whole` line. |
| `1` | At least one critical chain matched, the chain analysis was incomplete (`metadata.chain_analysis` in the report), or `--scan-result` or `--trusted-task` found a call or could not judge all of the traces, for example because the file is larger than their size bound. The report is written and alerts are sent first. |
| `2` | Could not run or finish: missing or unreadable input, a directory as input, a file with no valid JSON line, an input with skipped parts and no tool call that was read (exit `1` with `--scan-result` or `--trusted-task`), `--source otel` without `--input`, `--alert` without `--config`, invalid config, missing Langfuse keys, a bad `--since`, a Langfuse HTTP error or lasting rate limit, alert delivery failure, or any unexpected error. One `Error:` line is printed; add `-v` for the traceback. |

When several apply, `2` wins over `1`, and `1` wins over `0`.

A tool known only from a trace has no declaration of where its result goes, so
its chains are in the possible tier and do not set exit code `1` by default.
Pass `--tier all` to count them, or declare the tools with `--typed-chains
--predeploy-result <scan-report.json>`.

!!! warning "Changed in this release"
    Earlier versions exited `0` when critical chains matched, and `1` on usage errors. CI jobs that run `analyze-traces` now fail on critical matches.
