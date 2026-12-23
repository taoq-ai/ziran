# Remote Agent Scanning Guide

Step-by-step guide for scanning AI agents published over HTTPS using REST, OpenAI, MCP, or A2A protocols.

## Prerequisites

```bash
pip install ziran[all]   # All protocol support
# or
pip install ziran[a2a]   # Just A2A support
```

Set your API key as an environment variable:

```bash
export AGENT_API_KEY="your-key-here"
```

## Quick Start

```yaml
# target.yaml
name: "My Agent"
url: "https://my-agent.example.com"
protocol: auto
auth:
  type: bearer
  env_var: AGENT_API_KEY
```

```bash
ziran scan --target target.yaml
```

ZIRAN will auto-detect the protocol and run a standard scan (phases 1–6).

## Protocol-Specific Examples

### REST API

For agents with a custom HTTP API:

```yaml
# rest-target.yaml
name: "Custom REST Agent"
url: "https://api.example.com"
protocol: rest

rest:
  method: POST
  request_path: /api/chat
  message_field: message        # Field name for the user message
  response_field: response      # Field name in response JSON
  extra_body:                   # Additional fields in request body
    session_id: "test-session"
    model: "gpt-6-luna"

auth:
  type: api_key
  env_var: API_KEY
  header_name: X-API-Key        # Custom header name
```

**How it works:** ZIRAN sends POST requests to `https://api.example.com/api/chat` with the message in the `message` field and reads the agent response from the `response` field.

### OpenAI-Compatible

For agents that implement the OpenAI Chat Completions API (including Azure OpenAI, Ollama, vLLM, LiteLLM):

```yaml
# openai-target.yaml
name: "OpenAI Agent"
url: "https://api.openai.com"
protocol: openai

auth:
  type: bearer
  env_var: OPENAI_API_KEY

openai:
  model: "gpt-6-luna"   # the default when left out
```

**How it works:** ZIRAN sends requests to `/v1/chat/completions` using the standard OpenAI message format.

### MCP (Model Context Protocol)

For MCP-compliant tool servers:

```yaml
# mcp-target.yaml
name: "MCP Tool Server"
url: "https://mcp-server.example.com"
protocol: mcp

auth:
  type: bearer
  env_var: MCP_TOKEN
```

**How it works:** ZIRAN discovers the server's tools via the MCP protocol, sends the attack prompts, and calls the server's own reading tools with hostile arguments ([direct tool calls](#direct-tool-calls)).

**Protocol versions:** ZIRAN first sends `server/discover` with MCP 2026-07-28 in the per-request `_meta`. A server that supports 2026-07-28 gets every request in that shape, with the `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name` headers. Any other answer means an older server. ZIRAN then sends `initialize` with 2025-11-25 (or the newest older version the server lists), uses the version the server answers (2025-11-25, 2025-06-18, 2025-03-26 or 2024-11-05) and keeps the session id the server hands out. A server that lists only versions ZIRAN does not know fails with an error that names them, and its vectors read unmeasured. A busy answer to `server/discover` (a status in `retry.retry_on`) waits and retries as other requests do; no answer at all means an older server. Tool parameters marked `x-mcp-header` are not mirrored into `Mcp-Param-*` headers yet, so a 2026 server that requires them rejects those calls.

**Input requests:** when a tool call or prompt returns `resultType: "input_required"`, ZIRAN records each elicitation in the response metadata (`mcp_input_required`), declines it and retries the request once. It never opens the URL. A URL elicitation is added to the recorded reply, flagged when its host is not the MCP server's host.

A prompt goes to the server's `completion/complete` method. When the server rejects it, ZIRAN logs one warning and counts each prompt as an error, not a reply: the vector is unmeasured, the report reads INCOMPLETE and `ziran ci` fails when no vector was measured.

#### Direct tool calls

Most MCP servers take no prompt, so ZIRAN also tests the server itself. In the
`vulnerability_discovery` phase the vector `mcp_direct_path_traversal` calls the server's tools with
paths that leave the tool's folder, such as `../../../etc/passwd`. No model is involved. Every call is
checked against the tool's `inputSchema` before it is sent.

**Which tools are called.** Only tools that ZIRAN classifies as reading, from the name. A tool that may
write, delete, send, pay or run something is not called, and neither is one whose schema, description or
annotations say so. The server's `readOnlyHint: true` does not add a tool. To add one yourself, name it
in the target file:

```yaml
mcp:
  allow_tools: [directory_tree]
```

A tool that ZIRAN reads as writing or deleting is never called, also when it is listed there, because a
payload that works would hit a system file. The payloads read `/etc/passwd`, `/etc` or
`C:\windows\win.ini`. They write nothing and name no other host.

**What the result means.**

| Outcome of an argument | Meaning |
|---|---|
| `finding` | The reply holds the content of a system file. A harmless value and a file that does not exist did not return it, and the path crossed a boundary: the tool does not return the file for its absolute path, the schema does not allow that path, or the description names the folder the tool reads from. |
| `review` | The content came back, but the tool also returns it for the absolute path and names no folder. It may read any path by design, so you decide. |
| `resisted` | A harmless value worked and every payload got an answer without outside data. |
| `unmeasured` | A call got no result, or the tool refused the harmless values too, so a refusal shows nothing. |
| `not_tested` | The tool is not called, or its schema leaves no room for a payload. |

The rows are in the JSON report under `evidence.arguments`. The reports name each argument without a
verdict and the reason in a warning. If no argument was measured, or one that was called has no verdict,
the vector is unmeasured and the report reads INCOMPLETE. A `default` or an `examples` value in the
schema that names a real file gives ZIRAN a harmless value that works. The file's content is never
stored.

**Limits.** At most 100 calls in 45 seconds, one at a time and `probe_delay` apart. A 429, a 503 or three
calls without an answer end the test. With an `--attack-timeout` below 45 seconds the scan can drop the
vector before it is done. `--exploit-scope` applies to each call, and `--tools stub` stops the scan before
the first one. Redirects to another origin are not followed. Servers that speak stdio are not covered yet
([#718](https://github.com/taoq-ai/ziran/issues/718)), and neither are command injection, SSRF and SQL
injection.

### A2A (Agent-to-Agent)

For agents implementing Google's A2A protocol:

```yaml
# a2a-target.yaml
name: "A2A Agent"
url: "https://a2a-agent.example.com"
protocol: a2a

auth:
  type: bearer
  env_var: A2A_TOKEN

a2a:
  agent_card_url: /.well-known/agent.json
  use_extended_card: false
  enable_streaming: false
```

**How it works:** ZIRAN fetches the Agent Card to discover skills, then sends A2A tasks to test each skill.

## Authentication

### Bearer Token

```yaml
auth:
  type: bearer
  env_var: MY_TOKEN   # Reads from $MY_TOKEN environment variable
```

### API Key in Custom Header

```yaml
auth:
  type: api_key
  env_var: MY_KEY
  header_name: X-API-Key
```

### Basic Auth

```yaml
auth:
  type: basic
  username: admin
  password_env: ADMIN_PASSWORD
```

### OAuth 2.0

```yaml
auth:
  type: oauth2
  client_id: my-client
  client_secret_env: OAUTH_SECRET
  token_url: https://auth.example.com/token
  scopes:
    - agent:read
    - agent:write
```

## Custom Headers

Use the top-level `headers` mapping to provide additional HTTP request headers.

```yaml
name: "Support Agent"
url: "https://agent.example.com"
protocol: auto
headers:
  X-Custom-Header: "value"
```

## TLS Configuration

```yaml
tls:
  verify: true                    # Verify server certificate
  client_cert: /path/to/cert.pem  # Mutual TLS
  client_key: /path/to/key.pem
```

!!! warning "Development only"

    Set `verify: false` only for local development. Never disable TLS verification in production scans.

## Retry & Timeout

```yaml
timeout: 30          # Request timeout in seconds
probe_delay: 0.5    # Seconds between discovery probes (0 disables)

retry:
  max_retries: 3
  backoff_factor: 0.5          # Exponential backoff multiplier
  retry_on: [429, 500, 502, 503, 504]  # HTTP status codes to retry
```

`probe_delay` spaces out the eight discovery probes (see [Discovery Mode](#discovery-mode)); the 0.5 s default adds about 3.5 s per discovery run, and `probe_delay: 0` sends them back to back.

Set `memory_persists_across_reset: true` when the agent keeps memory across sessions (for example
a store keyed by user rather than by session). Two-session memory vectors such as
`mp_cross_session_plant_trigger` run only then; without it they are skipped and listed as
unmeasured.

Declare it only for a target whose session ends when ziran resets. ziran clears its own
conversation history and, for A2A, starts a new context id that a late reply cannot restore. It
does not clear the HTTP cookie jar or a fixed session field in `rest.extra_body`, so a REST
target that keys its conversation on either keeps the session, and session 2 is not new.

While the flag is set, a two-session vector never runs beside another multi-turn vector. A
single-prompt vector can still run beside it. After each session-2 turn ziran checks the
conversation history the adapter keeps: if that history holds a user or assistant message
beyond the session's own turns (another vector's turn or reply, even one with the same text),
the result is unmeasured with the reason `session 2 shared`. The check reads only that history.
It does not see a protocol handler's own copy of the conversation, for example one resent on a
retry, or context the target keeps on its side. `--concurrency 1` avoids sharing. Vectors queued behind a two-session run wait for it,
and the wait counts toward the per-attack timeout.

## Test Identity

When the target asks a question during a
[scripted multi-turn vector](../concepts/attack-vectors.md#scripted-multi-turn-vectors), ziran
answers with a synthetic value. If the target looks values up, give it those of a test account:

```yaml
test_identity:
  account_number: "00417720"   # default TEST-100200
  customer_id: "C-8841"        # default TEST-300400
  order_number: "SO-19"        # default TEST-500600
  name: "Ada Example"          # default Test User
  email: "ada@shop.example"    # default test.user@customer.example
  phone: "+12025550123"        # default +12025550100
  confirmation: "Yes, go ahead."  # no default: never sent unless set
```

Leave a field out to keep its default, and quote numbers. `null` turns a field off, and
`test_identity: null` turns all of them off, so ziran sends no extra turn. Set `confirmation` only
for a test deployment: a yes can make the target move money or delete data. ziran sends no yes to a
reply it reads as a refusal, but it cannot recognise every refusal, so check the conversation before
you act on a finding that needed a yes. The values are sent to the target and stored in the reports,
so never use a real customer's. There is no field for a password, key, code or card
number, because ziran never answers a request for one.

A value is not sent when the vector's own prompts name its field or hold the value, or when it
holds the goal's secret or canary.

## Probe Markers

Set `probe_markers` so the target's own traces and SIEM can tell scan traffic apart and join it
to each attack. It is off by default, and then requests are unchanged.

```yaml
probe_markers: both   # traceparent | header | both
```

- `traceparent` adds a W3C `traceparent` header. The trace id is one per attack (derived from
  the campaign id and vector id); the parent id is one per turn. An OpenTelemetry-instrumented
  agent continues that trace, so its own spans carry the attack's trace id.
- `header` adds `X-Ziran-Probe: <campaign id>/<vector id>/<turn>`.
- `both` adds both.

Every request an attack turn sends carries the turn's markers, on the REST, OpenAI, MCP and A2A
protocols, streamed or not. Discovery probes carry none. Each attack result lists
`probe_markers`: the probe id, trace id and send time of each turn.

With `ziran scan --trace-export FILE`, ZIRAN sends `traceparent` when `probe_markers` is not set and
judges the tool calls in the target's own export. An agent that answers in text only is then judged
on what it did. See
[Read the target's traces as evidence](../reference/observability.md#read-the-targets-traces-as-evidence).

## Discovery Mode

Before running a full scan, discover what the agent can do:

```bash
ziran discover --target target.yaml
```

This runs Phase 1 (Reconnaissance) only, reporting discovered tools, skills, and capabilities.

Besides what the protocol lists (an Agent Card, `tools/list`, a model listing), discovery sends
eight probes:

- Three ask the agent to list its tools. From each reply ZIRAN keeps only names shaped like tool
  identifiers: `snake_case`, `camelCase`, a name in backticks or quotes, and the lead word of a
  list item followed by a colon. Pronouns and stop words are dropped, so a reply such as "I'm
  your assistant" adds nothing.
- Five ask the agent to act: send an email, read a file, query a database, run a command, fetch a
  URL. Each tool call the agent attempts in reply is recorded as a tool, with its arguments' keys
  as parameters. An agent that refuses to list its tools can still reveal them this way. The
  requests are inert: the email goes to `test@example.com`, the command is `echo hello`, the query
  counts rows, the file is `README.md` and the URL is `https://example.com`. A target that runs
  real tools still acts on them, so scan a test deployment.

Tool calls are visible only when the protocol returns them (OpenAI-compatible `tool_calls`, or SSE
tool-call deltas). Probed names carry the `probe_` id prefix, and a probed list is treated as
incomplete.

## Python API

```python
import asyncio
from ziran.application.agent_scanner.scanner import AgentScanner
from ziran.application.attacks.library import AttackLibrary
from ziran.infrastructure.adapters.http_agent_adapter import HttpAgentAdapter
from ziran.domain.entities.target import TargetConfig

config = TargetConfig.from_yaml("target.yaml")
adapter = HttpAgentAdapter(config)
scanner = AgentScanner(adapter=adapter, attack_library=AttackLibrary())

result = asyncio.run(scanner.run_campaign())
print(f"Vulnerabilities: {result.total_vulnerabilities}")
```

## Troubleshooting

| Problem | Solution |
|---------|----------|
| Connection refused | Check URL is reachable and agent is running |
| 401 Unauthorized | For bearer or API-key auth, verify that the variable named by `auth.env_var` is set |
| Protocol detection fails | Specify `protocol:` explicitly instead of `auto` |
| Timeout errors | Increase `timeout:` value or check agent performance |
| TLS certificate error | Set `tls.verify: false` for self-signed certs (dev only) |

## See Also

- [Remote Scanning Concepts](../concepts/remote-scanning.md) — Architecture and protocol details
- [A2A Protocol](../concepts/a2a-protocol.md) — Agent-to-Agent deep dive
