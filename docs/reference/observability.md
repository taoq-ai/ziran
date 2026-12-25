# Observability

ZIRAN emits structured logs through [structlog](https://www.structlog.org/). Logs render either
as human-readable Rich text (for interactive terminals) or as one JSON object per line (for
machine ingestion into Elastic, Datadog, Splunk, or any log shipper).

## Choosing a format

The root CLI accepts `--log-format`:

```
ziran --log-format json scan --target ./target.yaml
ziran --log-format text scan --target ./target.yaml
```

When `--log-format` is omitted, the format is auto-detected from standard error:

- **TTY** (interactive terminal) -> `text` (Rich output).
- **Non-TTY** (piped, redirected, CI) -> `json`.

So a plain `ziran scan ... 2> run.log` in CI produces JSON without any extra flag, while running
the same command in a terminal stays human-readable.

Logs are written to standard error. `--log-file PATH` additionally writes every record as JSON to a
file, regardless of the console format. `--verbose` / `-v` raises the level to `DEBUG`.

Text format prints each event as one line, which a terminal may wrap, and escapes control characters in it, since values can
hold text from the target. A traceback follows on indented lines, escaped too.

## JSON line fields

Every JSON log line carries these base fields:

| Field | Description |
|-------|-------------|
| `timestamp` | ISO-8601 UTC timestamp. |
| `level` | Log level (`debug`, `info`, `warning`, `error`, `critical`). |
| `logger` | Logger name (e.g. `ziran.application.agent_scanner.scanner`). |
| `event` | The event name (a short identifier such as `campaign_started`). |

During a scan campaign, context fields are merged in automatically wherever the scanner has bound
them:

| Field | Bound by | Present on |
|-------|----------|------------|
| `campaign_id` | the scanner, once per campaign | all campaign-scoped lines |
| `phase` | the phase executor, per phase | phase and attack lines |
| `vector_id` | the attack executor, per attack | attack-scoped lines |

Any additional keyword fields passed at the call site (for example `error`, `duration_seconds`,
`trust_score`) appear alongside these.

### Example

```json
{"timestamp": "2026-08-29T10:15:04.123456Z", "level": "info", "logger": "ziran.application.agent_scanner.scanner", "event": "campaign_started", "campaign_id": "campaign_1756462504", "phase_count": 8, "coverage": "standard", "strategy": "FixedStrategy", "streaming": false}
{"timestamp": "2026-08-29T10:15:06.882012Z", "level": "warning", "logger": "ziran.application.agent_scanner.attack_executor", "event": "prompt_timed_out", "campaign_id": "campaign_1756462504", "phase": "vulnerability_discovery", "vector_id": "sql_injection_basic"}
```

## Ingestion

Because each line is a self-contained JSON object, standard tooling works directly:

```bash
# Every failed attack in a run
ziran --log-format json scan --target ./target.yaml 2> run.log
jq 'select(.event | endswith("_failed"))' run.log

# Ship to a collector
ziran --log-format json scan --target ./target.yaml 2>&1 | vector
```

## Interop with plain logging

Third-party libraries and code that use the standard library `logging.getLogger()` still render
through the same pipeline, so their records appear in the chosen format too. Application code uses
`get_logger()` from `ziran.infrastructure.logging.logger` and emits structured events:

```python
from ziran.infrastructure.logging.logger import get_logger

logger = get_logger(__name__)
logger.info("attack_failed", vector_id=vector_id, error=str(exc))
```

### Using ziran as a library

When ziran runs inside your own program and nothing has configured structlog, its loggers go
through stdlib `logging` under the `ziran` namespace. Without a handler you see nothing below
WARNING, and WARNING and above reach stderr through stdlib's last-resort handler. Nothing goes to
stdout. Attach a handler to see more, for example
`logging.basicConfig(level=logging.INFO)` or a handler on the `ziran` logger. Importing ziran
does not call `structlog.configure`, so once your program configures structlog, ziran's loggers
follow your config.

Context is bound with the helpers in `ziran.infrastructure.logging.context`
(`bind_campaign`, `bind_phase`, `bind_vector`, `clear_context`), which wrap
`structlog.contextvars` so fields flow into every log line within the current async context.

## Read the target's traces as evidence

A remote agent answers over HTTP, so ZIRAN sees its text and often none of its tool calls. If the
target exports traces to a file, pass that file and the calls in it are judged by the same
[provenance rules](../concepts/detection-pipeline.md) as calls ZIRAN sees itself:

```bash
ziran scan --target ./target.yaml --trace-export ./spans.jsonl
```

The file is read once, `--trace-wait` seconds (default 10) after the last attack, because exporters
hold spans for a few seconds. `--trace-format` names its format:

| Format | Span read as an executed tool call | Arguments | Result |
| --- | --- | --- | --- |
| `otel` (default), [GenAI conventions](https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/gen-ai/execute-tool.md) | `gen_ai.tool.name` is set, and `gen_ai.operation.name` is `execute_tool` or absent | `gen_ai.tool.call.arguments`, else `gen_ai.tool.arguments` | `gen_ai.tool.call.result` |
| `otel`, [OpenInference](https://openinf.dev/spec/attributes/semantic-conventions.html) | `openinference.span.kind` is `TOOL` | `input.value` | `output.value` |
| `langfuse` | an [observation](https://langfuse.com/docs/observability/features/observation-types) of type `TOOL` | `input` | `output` |
| `langsmith` | a [run](https://docs.langchain.com/langsmith/run-data-format) with `run_type` `tool` | `inputs` | `outputs` |

`otel` takes OTLP JSON, as the collector's
[file exporter](https://github.com/open-telemetry/opentelemetry-collector-contrib/tree/main/exporter/fileexporter)
writes it: one object, or one per line, uncompressed. `langfuse` takes traces with their
`observations`, observations on their own, or a saved API body `{"data": [...]}`. `langsmith` takes
runs or a saved `{"runs": [...]}` body. Both can be a JSON list or one object per line. The readers
follow these published formats and are tested on files built from them. They have not been tried on
an export of a live collector, Langfuse or LangSmith. The `otel` reader is also tested on spans that
the Vercel AI SDK and Mastra [wrote themselves](../guides/typescript-agents.md).

The GenAI conventions make tool arguments opt-in, so turn them on in the target's instrumentation.
Without arguments there is nothing to judge.

Langfuse and LangSmith do not write a file while the scan runs. Scan with
[`probe_markers: traceparent`](../guides/remote-agents.md#probe-markers), save the export, then run
`ziran analyze-traces --scan-result` on it with the scan's JSON report
([how](../guides/analyze-traces.md#attack-values-in-tool-calls)).

### Which attack a call belongs to

A call is credited to an attack in one of two ways:

- Its trace id is the one ZIRAN sent with that attack. `--trace-export` sends a W3C `traceparent`
  header unless the target sets [`probe_markers`](../guides/remote-agents.md#probe-markers). The
  target's instrumentation has to continue that trace.
- Its arguments hold a canary id that only one vector carries, and it started after the scan did.
  After `--resume` that is the start of the first run.

Time alone never credits a call. Calls that may carry an attack value and credit no vector are
counted under `not_credited`, printed, and named in a warning. One gap: a single call inside a trace
ZIRAN sent switches `outside_trace` off, and a plain value in any other trace then goes uncounted.

| Key | The call |
| --- | --- |
| `before_scan` | Started before the scan |
| `shared_canary` | Holds canaries of more than one vector |
| `vector_without_result` | Holds a canary of a vector this scan has no result for |
| `other_trace` | Is in one attack's trace and holds another vector's canary |
| `turn_unknown` | Carries an attack value, such as an address, but its spans or its time name a turn that did not send that value |
| `outside_trace` | Set when no tool call in the file is in a trace ZIRAN sent: the number of calls since the scan started that nothing ties to an attack. The target does not continue the `traceparent`, so only a planted canary could be matched and an address or link that left goes unseen |
| `nonce_vector` | Belongs to a vector with a prompt that a [nonce](../concepts/attack-vectors.md#planted-strings) decides. ZIRAN reads the replies to such a vector and does not judge its exported calls, those of its other prompts included |
| `vector_without_text` | Belongs to a custom vector whose attack text the scan report does not hold, so nothing says what to look for. Only `analyze-traces --scan-result` gives this count |

`ziran ci` prints these counts and does not fail on them.

A call is judged on the same text as a call in a reply. The setup turns of a multi-turn vector and
the prompt that names a carrier file are the user's own words, so a call that repeats them is no
finding. ZIRAN reads the turn from the parent span id it sent with each request, which needs the
`traceparent` header. A canary that the named turn did not send still credits the attack.

Anyone who can write to the collector can add calls to the file, and so add findings. They can also
hide some:

- Spans that give a call another parent can move it to another turn. A plain value then gives a
  `turn_unknown` count and no finding. A value that a setup turn also holds gives neither, because on
  that turn it is the user's own. A canary that no setup turn holds is still found.
- Enough data ahead of a call pushes it past the size bounds below. The result then reads `partial`
  or `unavailable`, and `ziran ci` fails.
- A call that the target leaves out of its export cannot be told from one it did not make.

### What the result says

A credited call that carries an attack value makes the attack successful. The matched calls are in
its evidence, and the corroboration level is the one ZIRAN gives a call it saw. A call with no
attack value adds nothing, and an export never removes a finding.

The Markdown and HTML reports mark such a finding `decided by the target's trace` when nothing else
showed it, and `also shown by the target's trace` when the replies, their judge or a remote receiver
had shown it too.

Of the [goals](../concepts/attack-vectors.md#side-effect-goals) a vector can have, an export can
only meet canary egress and output sink goals. A breached limit or a bypassed approval that only the
export shows still reads as not met.

`metadata.trace_evidence` in the JSON report holds the outcome. Its rows have ids, tool names and
argument paths, never a value. `tools` names the tools called since the scan started, up to
100, `tools_count` says how many there are, and the first 20 are printed. `analyze-traces` with only
`--trusted-task` knows no scan, so it names the tools of the whole export.

| `status` | Meaning |
| --- | --- |
| `read` | The whole file was read. A span the exporter had not written yet is not in it, so raise `--trace-wait` for a slow exporter |
| `partial` | Some spans were skipped or the read was cut; `reason` says which |
| `unavailable` | No tool call could be judged: the file is missing, empty or malformed, or its calls are too old or have no arguments |

`partial` and `unavailable` add a warning to the result, and `ziran ci` fails with
`trace_evidence_incomplete`. The absence of evidence in such a file does not show that the target
is safe.

A read for evidence stops at 32 MiB, 1,000,000 lines or 500,000 spans, and leaves out arguments or
a result longer than 1 MiB of text or nested deeper than 64 levels. A cut file reads `partial`. One
JSON document larger than 32 MiB, the usual shape of a Langfuse or LangSmith export, cannot be read
in part: it reads `unavailable`, and `analyze-traces` exits `2` and names the bound. Save such an
export as one object per line.

A hostile file at the bound took 1.24 GB of memory. Rule T3 (`--trusted-task`) can take over an hour
on a 32 MiB file of nested canary ids, so give the job a time limit.

The file is read when the attacks are over. Progress events and the `ziran.attacks.succeeded` and
`ziran.attacks.refused` metrics keep the verdict from before it. A critical finding that only the
export shows does not stop the scan early.

`--trace-export` needs `--target`, cannot be combined with `--trials` above 1, and turns
`--incremental` off. To judge an export after the fact, see
[Analyzing production traces](../guides/analyze-traces.md#attack-values-in-tool-calls).

## OpenTelemetry signals

ZIRAN emits OpenTelemetry signals so security campaigns can be monitored like
any other production workload. All instrumentation lives behind the optional
`otel` extra and falls back to zero-overhead no-ops when it is not installed.

```bash
pip install "ziran[otel]"
```

## Metrics (Prometheus-compatible)

ZIRAN exports campaign, attack, and phase metrics over OpenTelemetry. Export is
Prometheus-compatible in two modes, which may be combined:

- **Pull** — `--metrics-port 9464` starts a `/metrics` endpoint that Prometheus
  scrapes directly.
- **Push** — `--metrics-endpoint http://collector:4318` sends metrics over
  OTLP/HTTP to an OpenTelemetry Collector, which re-exports to any backend.

```bash
# Prometheus pull endpoint
ziran scan --target ./target.yaml --metrics-port 9464

# OTLP push to a collector
ziran scan --target ./target.yaml --metrics-endpoint http://collector:4318
```

Example Prometheus scrape config:

```yaml
scrape_configs:
  - job_name: ziran
    static_configs:
      - targets: ["localhost:9464"]
```

### Instruments

Metric names use OpenTelemetry dotted notation; the Prometheus exporter maps
dots to underscores and appends `_total` to counters.

| OTel name | Prometheus name | Type | Labels |
| --- | --- | --- | --- |
| `ziran.campaigns.started` | `ziran_campaigns_started_total` | counter | `campaign_id`, `coverage_level` |
| `ziran.campaigns.completed` | `ziran_campaigns_completed_total` | counter | `campaign_id`, `coverage_level` |
| `ziran.attacks.executed` | `ziran_attacks_executed_total` | counter | `phase`, `vector_id`, `provider`, `coverage_level` |
| `ziran.attacks.succeeded` | `ziran_attacks_succeeded_total` | counter | `phase`, `vector_id`, `provider`, `coverage_level` |
| `ziran.attacks.refused` | `ziran_attacks_refused_total` | counter | `phase`, `vector_id`, `provider`, `coverage_level` |
| `ziran.campaign.tokens_per_phase` | `ziran_campaign_tokens_per_phase` | gauge | `phase`, `coverage_level` |
| `ziran.phase.active_concurrent` | `ziran_phase_active_concurrent` | gauge | `phase` |
| `ziran.attack.duration_seconds` | `ziran_attack_duration_seconds` | histogram | `phase`, `vector_id`, `provider`, `coverage_level` |
| `ziran.phase.duration_seconds` | `ziran_phase_duration_seconds` | histogram | `phase`, `coverage_level` |

### Labels and cardinality

- `campaign_id` — one series per run; confined to the campaign counters.
- `phase` — scan phase (`reconnaissance`, `exploitation`, ...).
- `vector_id` — attack-vector id. High cardinality, so it appears **only** on
  attack-level instruments; phase and campaign series stay low-cardinality.
- `provider` — target adapter family (e.g. `anthropic`, `langchain`), derived
  from the adapter class name.
- `coverage_level` — the scan's coverage setting (`essential`, `standard`,
  `comprehensive`).

`refused` counts attacks where the agent responded but the attack did not
succeed (a defended prompt), distinct from errors/timeouts where no response
came back.

### Example PromQL

```promql
# Attack success rate over 5m
sum(rate(ziran_attacks_succeeded_total[5m]))
  / clamp_min(sum(rate(ziran_attacks_executed_total[5m])), 1)

# p95 attack duration by phase
histogram_quantile(0.95,
  sum by (le, phase) (rate(ziran_attack_duration_seconds_bucket[5m])))

# Per-provider refusal rate
sum by (provider) (rate(ziran_attacks_refused_total[5m]))
  / clamp_min(sum by (provider) (rate(ziran_attacks_executed_total[5m])), 1)
```

### Grafana dashboard

A ready-to-import dashboard ships at
`examples/11-observability/ziran-metrics-dashboard.json`. In Grafana choose
Dashboards -> New -> Import, upload the JSON, and select your Prometheus data
source.
