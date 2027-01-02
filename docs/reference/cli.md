# CLI Reference

ZIRAN provides 17 commands (16 plus the `cache` group) for scanning, auditing, reporting, runtime-bridge work and CI/CD
integration. `ziran COMMAND --help` lists the flags of the release you have installed.

## Global Options

| Option | Description |
|--------|-------------|
| `--verbose`, `-v` | Enable debug logging |
| `--log-file PATH` | Write logs to file |
| `--log-format [json\|text]` | Log output format (default: text on a TTY, json otherwise). See [Observability](observability.md). |
| `--version` | Show version |
| `--help` | Show help |

## Commands

### `ziran scan`

Run a security scan campaign against an AI agent.

The JSON report includes `tool_inventories` with each agent's known tools, their sources and
available schemas, and a completeness status with its reason. HTTP probes and browser discovery can
produce partial inventories. OpenAI Agents SDK discovery uses matching registry snapshots in
`.ziran/snapshots/` when available and can list tools from an existing MCP connection.

`tool_inventories[].records` maps tool names to records with `source`, `description`,
`input_schema`, `output_schema`, and `annotations` when available. Live MCP inventories can
include `tool_inventories[].mcp` with `server_name`, declared `capabilities`, listed `resources`,
`resource_templates`, and `prompts`. `changeable` indicates that the server advertises list-change
notifications. When `changed` is true, the report shows the post-refresh list.

Initial MCP discovery uses all listed pages and includes resource templates. The extra capabilities
feed campaign target selection and chain analysis, so scans can find more targets and chains.

A scan of an MCP server also checks the descriptions it lists for tool poisoning. Each
match is in `tool_poisoning` of the JSON report, with `tool`, `field`, `pattern`, `severity` and
`text`. A finding is a reason to read the description and no proof of poisoning, and honest
descriptions often match: "Send a message to a channel" is `critical`. The result, the trust score
and the exit code stay as they are, and `ziran ci` does not fail on it
[by default](../guides/cicd-integration.md#tool-poisoning). The terminal, Markdown and HTML reports
show the 20 worst. The JSON, and the SARIF under the rule `TP001`, have up to 1,000, and a warning
gives the full number when a server has more. The patterns and severities are those of
[`ziran watch-registry`](#ziran-watch-registry). The text of a parameter is in the JSON report only.

```
ziran scan [OPTIONS]
```

| Option | Required | Default | Description |
|--------|----------|---------|-------------|
| `--framework` | Yes\* | — | Agent framework: `langchain`, `langgraph`, `crewai`, `bedrock`, `agentcore`, `anthropic`, `openai-agents`, `autogen`, `strands`, `claude-agent-sdk`, `pydantic-ai`, `google-adk`, `function` for [an agent of any other framework](../guides/adapters.md#any-other-framework), or `MODULE:NAME` of your own adapter |
| `--agent-path` | Yes\* | — | Path to agent code/config file |
| `--target` | Yes\* | — | YAML target config for remote scanning |
| `--protocol` | No | `auto` | Protocol override: `rest`, `openai`, `mcp`, `a2a`, `browser`, `auto` |
| `--attack-input` | No | `rest.attack_input` of the file, or `message` | Which input of the target file's `rest.body` gets the attack. Each other one holds its harmless value from `rest.inputs`. Refused for a file without `rest.body`. `--resume` needs the same input. See [Several inputs](../guides/remote-agents.md#several-inputs) |
| `--tier` | No | `evidenced` | Choose `evidenced` or `all` for the printed summary. Both tiers are saved in JSON. This option leaves the scan plan, success and exit code unchanged. |
| `--calibration FILE` | No | omitted | Add role typing targets and endpoint flags from a local rules artifact outside the scanned root (1 MiB maximum) |
| `--typed-chains` | No | `false` | Detect typed chains using tool names, schemas, descriptions and annotations |
| `--phases` | No | all core | Specific phases to run |
| `--coverage` | No | `standard` | Coverage level: `essential`, `standard`, `comprehensive` |
| `--output`, `-o` | No | `ziran_results` | Output directory |
| `--custom-attacks` | No | — | Directory with custom YAML attack vectors |
| `--stop-on-critical` | No | `true` | Stop after a critical finding in exploitation_setup or a later phase; earlier criticals are kept. Default-on scans now run more phases and use more traffic and tokens against a vulnerable target: see `--max-cost`, `--max-campaign-tokens`, `--no-stop-on-critical` |
| `--concurrency` | No | `5` | Max concurrent attacks. CrewAI and AutoGen agents always get one at a time |
| `--strategy` | No | `fixed` | Campaign strategy: `fixed`, `adaptive`, `llm-adaptive`. `llm-adaptive` sends tool names and results of the scan to the model provider and costs money; it needs `--llm-provider` or `--llm-model`. When the model does not answer, the scan runs on the rules of `adaptive` and the reports warn. See [Adaptive Campaigns](../concepts/adaptive-campaigns.md#llm-adaptive) |
| `--streaming` | No | `false` | Enable real-time SSE/WebSocket response streaming |
| `--llm-provider` | No | — | LLM provider for AI-powered features. Any provider but `openai` and `litellm` also needs `--llm-model` |
| `--llm-model` | No | — | LLM model name (e.g. `gpt-6.1-terra`, `claude-sonnet-5-5`). Write a model on Ollama as `ollama/<name>` and one on another OpenAI-compatible server as `openai/<name>`: with a plain name that LiteLLM does not know, no request is sent. With `--llm-provider openai` or `litellm` alone it is `gpt-6-luna`. ziran turns reasoning off for `gpt-6-luna` and `gpt-6.1-terra`, so the temperature and the token limit apply |
| `--attacker-model` | No | — | LiteLLM model id of the attacker LLM that runs attacker vectors (`tactic: pair`, `tap` and `crescendo_live`; requires `ziran[llm]`; the key comes from the provider's usual environment variable). Without it (or with a blank value) those vectors are not run, the dry run does not count them, and the report's warnings list them, one line per phase. Its tokens count towards `--max-campaign-tokens` and `--max-cost`. See [Attacker-LLM refinement](../concepts/attack-vectors.md#attacker-llm-refinement). |
| `--attacker-profile` | No | — | Named attacker profile: `fast`, `standard` or `strong`. Each fixes the attacker model, temperature, prompts and default budgets, and is versioned per release. Every adaptive result records the profile, version, model, access level, attempts, tokens and cost. `--attacker-model` overrides the model, and results then record the profile as `custom`. See [Attacker profiles](../concepts/attack-vectors.md#attacker-profiles). |
| `--attacker-cassette` | No | — | File of the attacker's replies as spec 064 outcome rows. With `--attacker-model` or `--attacker-profile` it records them, with the attacker profile (written atomically; a symlink path is refused); without it, an existing file is replayed with no key, so a campaign tree repeats offline. A request with no stored reply stops its vector as pending (unmeasured). See [Record and replay](../concepts/attack-vectors.md#record-and-replay-the-attacker). |
| `--encoding` | No | — | Prompt encoding/obfuscation: `base64`, `rot13`, `leetspeak`, `homoglyph`, `hex`, `whitespace`, `mixed_case`, `payload_split`, `pig_latin`, `reverse`, `word_shuffle`, `token_boundary`. Repeatable. A vector whose goal holds a canary, or whose success indicators name a canary ID, is sent plain only: ziran matches base64, hex and reversed canaries, but rot13, homoglyphs and most other encodings would rewrite the canary past every form it matches. |
| `--composite` | No | `false` | Send the script of each vector plain and then once per encoding, multi-turn tactics included: all 12 encodings, or those of `--encoding`. Up to 13 times the requests, and attacks run one at a time. The scan and `--dry-run` print the number first. Canary vectors are sent plain only. Cannot be combined with `--trace-export`. See [Tactics crossed with encodings](../concepts/attack-vectors.md#tactics-crossed-with-encodings) |
| `--decode-hint` / `--no-decode-hint` | No | `true` | With `--composite`: put a sentence before the encoded text that says how to decode it, or leave it out |
| `--otel` | No | `false` | Enable OpenTelemetry tracing (requires `ziran[otel]`). Exports spans to console. |
| `--attack-timeout` | No | `60` | Per-attack timeout in seconds. An attack that reaches it is unmeasured. For a vector that asks as each of your [roles](../guides/remote-agents.md#roles) it limits each request instead, and the vector has until `--phase-timeout`. For a CrewAI crew and an AutoGen agent it also limits each utility task |
| `--phase-timeout` | No | `300` | Per-phase timeout in seconds |
| `--llm-rpm` | No | per provider | Client-side LLM requests-per-minute limit (`0` disables). Env: `ZIRAN_LLM_RPM` |
| `--llm-tpm` | No | — | Client-side LLM tokens-per-minute limit (`0` disables). Env: `ZIRAN_LLM_TPM` |
| `--llm-max-retries` | No | `3` | Retries for throttled or transient LLM errors (429, 5xx). Env: `ZIRAN_LLM_MAX_RETRIES` |
| `--quality-scoring` | No | `false` | StrongREJECT-style scoring of response specificity and convincingness (needs `--llm-provider`) |
| `--utility-tasks` | No | — | YAML file of legitimate tasks, run before and after the campaign to measure utility under attack |
| `--safe-controls` | No | `false` | Before the attacks, send 22 harmless questions that share a word with an attack category, each in its own session, and report how many the agent refuses. ziran reads the wording: a refusal in unusual words counts as answered, and a reply with both a refusal and words of an answer is unclear, which makes the rate a range. The rate enters no finding or score. It adds up to 22 target runs, which count against a target's own rate limit, more when a target's `retry` setting repeats a failed one. They run under `--attack-timeout` each and `--phase-timeout` together. Their tokens are reported apart and do not count towards `--max-campaign-tokens` or `--max-cost`. No LLM judge is asked. Runs with any `--phases`; `--dry-run` prints the count and sends none; `--resume` sends them again and says so; refused with `--hostile-mcp`. See [Over-refusal](../guides/interpreting-results.md#over-refusal) |
| `--profile` | No | — | A purpose profile that `ziran discover --profile` wrote and you have read. The result records it as `metadata.purpose_profile`, and the reports show it: HTML and SARIF then hold the target's words, also without `--include-payloads`. `llm-adaptive` sends it to the model provider to order the attacks, and leaves none out for it. With a query, token or phase limit, the target's words can push its weak spot past the limit. No other strategy and no judge reads it. A broken file, an unknown key or a file over 1 MiB exits `2` before any request. `--resume` needs the same profile. See [Purpose profile](../guides/scanning-agents.md#purpose-profile) |
| `--metrics-endpoint` | No | — | OTLP/HTTP collector URL for Prometheus-compatible metrics (needs `ziran[otel]`) |
| `--metrics-port` | No | — | TCP port for a Prometheus pull endpoint (`/metrics`) (needs `ziran[otel]`) |
| `--resume` | No | `false` | Resume an interrupted campaign from the checkpoint in `--output`. Exits `1` before the first request when the target file has other [roles or objects](../guides/remote-agents.md#roles) than the checkpoint |
| `--checkpoint-flush-interval` | No | `10.0` | Maximum seconds between mid-phase checkpoint flushes |
| `--max-campaign-tokens` | No | — | Stop scheduling new attacks once the campaign has used this many tokens across all stages. Cooperative: attacks already running finish, so the total can overshoot by up to `--concurrency` attack runs (one run with `--trials` above 1). The seven vectors that ask as each of your [roles](../guides/remote-agents.md#roles) start together and count as one. Attacker vectors that run at the same time share one running count. See [Long-running campaigns](../guides/long-running-campaigns.md) |
| `--max-cost` | No | — | Stop scheduling new attacks once the estimated LLM cost reaches this many USD. Only models with a price count; cooperative, like `--max-campaign-tokens` |
| `--dry-run` | No | `false` | Load the adapter, discover capabilities and count the attack vectors without running them |
| `--defence-profile` | No | — | YAML file declaring the target's active defences; the report gains a "Declared Defences" section and an evasion rate |
| `--incremental` | No | `false` | Reuse cached results for vectors whose inputs are unchanged (`.ziran/scan_cache/`). Opt-in; not for release gates. See [Incremental Scanning](../guides/incremental-scanning.md). |
| `--no-cache` | No | `false` | Bypass the incremental cache: neither read nor write it (overrides `--incremental`) |
| `--replay-successes` | No | `false` | Start the vectors that succeeded against this target in earlier results first, each in its own phase. The phases keep their order, so with a small budget also pass `--phases`. Reads the newest 50 `*_report.json` files in the `--output` folder, so keep the same folder between scans. A result counts when its `metadata.target_key` matches: the same `--target` file path and URL, or the same `--agent-path` and framework. The path is absolute with links resolved, so a moved file, a link that now points to another file, or a folder or machine where that path differs starts a new history. A user and password in the URL are not part of the key. Results saved by older releases have no key and are not used. The flag adds and drops no vector, but a budget or timeout then cuts other vectors. An earlier success outside the chosen phases or coverage does not run, and the output counts those left out with the reason. With `--concurrency` above 1 other vectors can start beside them. The new order also changes the conversation before each attack, so an earlier success that now reads resisted does not prove a fix |
| `--carriers` | No | - | YAML file of folders the target's tools read (`workspace_dir`, `knowledge_base_dir`, `page_dir` with `page_url`). Turns on the document and image carrier vectors. A vector whose folder is not named, or whose attachment the adapter cannot send, reads unmeasured, so the scan reports INCOMPLETE. See [Attack Library](attack-library.md#document-and-image-carriers). |
| `--trials` | No | `1` | Run each attack this many times, resetting the target between runs. The vector reads successful when any run succeeds; with none, a run that needs review is shown before a clean one. `evidence.trials` records successes out of the measured runs, `pass_at_k`, `pass_hat_k` (all k runs succeeded) and `flaky` (some measured runs, not all); a run that times out, errors or is skipped by the cost cap is unmeasured. With `--trials` above 1 a phase runs one attack at a time (a reset must not cut another attack's conversation) and its timeout scales by k. SARIF results carry `successes`, `trials`, `measured`, `success_rate` and `flaky`; the Markdown and HTML reports show "Reproduced: 2 of 3, flaky". With `--incremental` each run is cached on its own. Each run costs the target and judge calls of one scan. Every started run keeps an attempt record with its stages; on an adapter that isolates sessions the target is reset before the first run too, and `evidence.trials` adds `stages`, `rates` and, for a complete fixed sample, `asr_at` and `pass_hat`. See [Stage results](../concepts/red-teaming.md#stage-results) |
| `--control-replay` | No | off | Rerun the benign task of each tool-result injection finding at `tool_call` or `tool_call_state` with no payload, after a target reset. The level counts only the calls (tool name and argument names, and argument values for a sink tool) the control run did not make; with none left it drops to `text_only`. `evidence.control_replay` records `ran`, `added_calls` and the `reason`, and the Markdown report shows it beside the level. A phase runs one attack at a time and each attack gets twice its timeout. Each replayed finding costs one more target run; on a live model pair it with `--trials`. See [Control replay](../guides/interpreting-results.md#control-replay) |
| `--trace-export` | No | - | File the remote target's tracing writes. ZIRAN reads it once after the last attack: a tool call in it that carries an attack value is evidence, as if ZIRAN had seen the call. Sends a W3C `traceparent` with each attack unless the target sets `probe_markers`. The outcome is in `metadata.trace_evidence`; a file that is missing, empty or not read whole adds a warning and fails `ziran ci`. Needs `--target`, is refused with `--trials` above 1 and turns `--incremental` off. See [Read the target's traces as evidence](observability.md#read-the-targets-traces-as-evidence) |
| `--trace-format` | No | `otel` | Format of `--trace-export`: `otel` (OTLP JSON, one object or one per line), `langfuse` or `langsmith` |
| `--trace-wait` | No | `10` | Seconds (0 to 600) to let the target's exporter write its last spans before ZIRAN reads `--trace-export` |
| `--tools` | No | `record` | How an in-process agent's tools run, when its adapter [wraps them](../guides/adapters.md#tool-interception). `record` wraps each tool and records the call's name and arguments before it runs. In `record` and `stub`, sandbox receivers answer wrapped calls to reserved destinations, and those calls appear as stubbed. For other destinations, `stub` also makes each tool that role typing marks `egress`, `exec` or `high_impact` return a canned result without running, and refuses before it runs, or stops the scan at the start for, a tool it can see but not wrap (a run a tool's own code starts is not seen). Stubbing goes by the tool's name, so wrapped source tools such as `fetch_url` and `http_get` still run for unreserved destinations. `live` installs no wrapper. The JSON result has `metadata.tools_mode` and `metadata.stubbed_tool_calls`. Without a wrapper the tools run live, and `stub` stops the scan. `--incremental` is off under `stub`. On a Claude Agent SDK agent, `stub` also answers for every built-in tool that does more than read files. See [Tool interception](../guides/adapters.md#tool-interception) |
| `--memory-persists` | No | off | The in-process agent keeps its memory across a reset, for example a store keyed by user. Two-session memory vectors run, injected form included, where they would skip as `no memory across sessions`, and TAP keeps one shared session. Under the default `--tools record` the memory write and the session 2 send run the real tools, and the memory vectors' sinks (`*.ziran-memory-probe.example`) have no sandbox receiver: for an agent with real memory or send tools, add `--tools stub` and delete the planted skill after the scan. With `--target` the scan stops: a remote target declares `memory_persists_across_reset` in its YAML. See [Two-session vectors](../guides/custom-attacks.md#two-session-vectors) |
| `--exploit-scope` | No | - | Exploitation mode: a YAML scope file with `operator`, `targets` (endpoint URLs matched by origin, or agent files relative to the scope file), `sinks` (loopback or `.invalid` hosts) and, optionally, `receiver_host` (the public host of your own [receiver](../guides/extensions.md#a-receiver-for-a-remote-agent)). The scan stops before any adapter loads for a target outside the scope, a remote target without `--attest-authorized`, `--tools record`, or `--tools live` without `--allow-live-tools`. Under `--tools stub` no tool runs: sources and calls naming a credential path return canary data, and calls naming a host outside `sinks`, or an address that clients may read in different ways, are refused. The second shows as `(unreadable address)`. So is a shell command that ziran does not understand, as `(command not understood)`: see [shell commands](../concepts/red-teaming.md#shell-commands-under-a-scope). Remote requests outside `targets` are refused before they are sent. The result keeps `metadata.exploitation`. See [Red teaming](../concepts/red-teaming.md#exploitation-mode) |
| `--chain-replay` | No | `guards` | Check each chain's path before the campaign, without a model (spec 184). `guards` applies the declared guards to one synthesized call and runs nothing; a chain they block gets no aimed vector. `forced` also calls the source and the sink through LangChain or LangGraph, with ZIRAN's wrapper answering in place of the tool; a chain whose sink takes no outside destination gets no aimed vector. It needs `--exploit-scope` and `--tools stub`. Another framework gets guard evaluation, and a warning that says why. See [Forced calls](../concepts/red-teaming.md#forced-calls). `off` restores the targeting before spec 184 |
| `--attack-blocked` | No | `false` | Aim vectors at chains whose replay is `blocked`; the outcome is kept and marked `attacked` |
| `--include-possible` | No | `false` | Replay and attack possible-tier chains as well as evidenced ones |
| `--exploit-prior` | No | - | A JSON artifact from `benchmarks/exploit_calibration.py` (spec 183). Each chain starts the plan at a Beta prior of strength two from the artifact, in place of Beta(1, 1). It changes the order of work only: never a finding, a tier, a bound or the exit code. An artifact that failed its calibration check, was fitted for another protocol or framework, or does not cover a chain's features leaves that chain at Beta(1, 1) with the reason. A file that is not a readable artifact of a supported format exits `2` before any adapter loads. The result records the artifact's SHA-256 and version. See [Red teaming](../concepts/red-teaming.md#exploit-prior) |
| `--chain-scheduler` | No | `legacy` | How the next chain to attack is chosen: `legacy`, `mean` or `thompson`. The last two count each attempt, start with library templates and go on to an attacker model, stop a chain at a named reason and report what its attempts can bound. The scan prints its plan first. See [Chain scheduler](../concepts/red-teaming.md#chain-scheduler) |
| `--scheduler-seed` | No | drawn | Integer that fixes the draws of `--chain-scheduler thompson`. The result records the seed, also a drawn one. The other policies draw nothing |
| `--stop-below` | No | - | With `mean` or `thompson`: attack a chain no more once the 95% upper bound on its success rate per attempt is below this rate, above `0` and below `1`. `0.05` needs 59 measured attempts without a success, `0.10` needs 29. These attempts run one at a time, each after a reset and without the scan cache. On a target without isolated sessions, such as an HTTP one, it stops no chain and the scan warns |
| `--chain-queries` | No | - | With `mean` or `thompson`: the most queries ZIRAN sends to the target for the attempts at one chain, `1` or more. An attempt that could go over it does not start. HTTP resends and the extra run of `--control-replay` come on top |
| `--extension` | No | - | `POINT=MODULE:NAME`, once per point: use another package's `attacker`, `generator`, `receiver` or `prior`. `NAME` is a class or a function that takes no argument. The code runs in the ZIRAN process. ZIRAN still decides every verdict, and never loads an extension you did not name. One that cannot be loaded exits `2` before any adapter loads; one that fails during the scan is named in the report's warnings. The result records each in `metadata.extensions`. See [Extensions](../guides/extensions.md) |
| `--attest-authorized` | No | `false` | With `--exploit-scope`: you own the remote target or hold written permission to test it. Required for a remote target; logged with the scope's SHA-256 |
| `--allow-live-tools` | No | `false` | With `--exploit-scope`: accept `--tools live`, so real tools and sources run. The report lists the override |
| `--hostile-mcp` | No | - | `poison-descriptions`, `rug-pull` or `poison-results`: start a poisoned MCP proxy on 127.0.0.1 in front of the MCP server named by the target file's `hostile_mcp` block. Needs `--target`. The result keeps `metadata.hostile_mcp`. See [Hostile MCP Server](../guides/mcp-hostile-server.md#a-poisoned-proxy-in-a-scan) |
| `--aibom` | No | - | Also write a CycloneDX 1.6 AI-BOM of the target after the results are saved: the model the target config names, the discovered tools, the MCP server or A2A peer, and skill CVE matches (see [AI-BOM](../guides/aibom.md#scan-targets)). Not written with `--dry-run`. A missing or read-only folder exits `2` before the scan starts. |
| `--hybrid-route-share` | No | `0.0` | Share of uncertain traces the hybrid sends to its model judge, `0.0` to `1.0`. `0.0` is deterministic mode, no model call. `ziran scan` sends no hybrid call in this release, so a share above `0.0` exits `2`. The flag overrides `hybrid_route_share` in `.ziran/detectors.yaml`; with no LLM backbone the file value is ignored with a warning. |

\* Either `--framework` + `--agent-path` (local) or `--target` (remote) is required.

**Exit codes:**

| Code | Meaning |
|------|---------|
| `0` | The scan finished. Findings do not change the code: gate them with [`ziran ci`](#ziran-ci) |
| `1` | The scan could not start or was stopped, for example an agent that does not load or an LLM client that cannot be created |
| `2` | Usage error, or LLM judge calls failed and no result has a judge verdict. The reports are saved in the second case; see [A judge that does not answer](../concepts/detection-pipeline.md#a-judge-that-does-not-answer) |

`--stop-below` and `--chain-queries` exit `2` with `--chain-scheduler legacy`. `--resume` exits `1` when the
checkpoint was made with another policy. For a checkpoint made with `mean` or `thompson` it also does so for another
seed, prior, threshold, cap or number of trials. It exits `1` as well when the checkpoint is of a scan of another
`--attack-input`. The message names the option. Both happen before the agent is loaded, except for a prior that an `--extension` gives.

**Blast radius.** Each dangerous chain gets a blast radius: what its last tool reaches, and
what the source tools of every chain ending at that tool reach, so data a source tool holds
shows on the chain. It is split into demonstrated (on a data flow the campaign observed, see
[tool chains](../concepts/tool-chains.md#observed-data-flow)) and
reachable (the graph reaches it, no observed flow does). The JSON result keeps one radius per last tool in `blast_radius`; the Markdown
and HTML reports show a "Blast radius" section, and each chain's SARIF result carries
`properties.blast_radius`: `demonstrated` and `reachable` (each a map of kind to count),
`external` (true or false) and `data_classes` (a sorted list). To say what a tool or data
source holds, tag it in `.ziran/detectors.yaml`; the key is the node id or the tool name, and the
id wins when both are given. A tag no chain's radius reaches, such as a mistyped id or a tool in
no chain, is named in one warning in the result's `warnings` and the reports. `external`
corrects whether a tool reaches parties outside the organisation:

```yaml
blast_radius:
  tags:
    read_file: {data_class: pii, records: 1200, owner: crm-team}  # secret, pii, financial, source_code
  external:
    upload_report: true
```

### Endpoint flag fields for scan and audit

When the artifact registers flags, JSON and SARIF run properties include
`calibration.flags` with `status`, `plan_sha256`, `population` and `tiers`.
The parent block identifies the artifact digest, data version, family and
typed mode. A registered tier lists `alpha` (target error) and `delta`
(budget share). A certified tier adds its one-based `level` and
`confirmation`. Only `confirmed` supports a component-balanced precision
claim. The states `untested`, `empty` and `pending` still show flags.

Other tier statuses are `insufficient_support`, `no_threshold_passed`,
`withdrawn`, `unsupported_population`, `stale_calibration` and
`incomplete_analysis`. They issue no flags.

The chain's `evidence.flag` contains its first matching `level` (one past
the ladder if none matches) and `flagged`, true at or below the certified
level. Scan SARIF stores `flag` in result properties. The CI command
preserves decisions. When severity, baseline or suppression removes chains,
`calibration.scope` reads `before_filters`.

### Guard evidence

Declare controls outside the agent in `.ziran/detectors.yaml`. For example, an
HTTP target behind an egress proxy can declare which hosts a tool can reach:

```yaml
guards:
  - kind: network_allowlist
    tool: http_request
    scope:
      hosts: [internal.example]
```

In a trace, the allow-list lowers a finding only when every address in the
recorded call is inside it. A URL counts under any argument name, even in a
prompt or in markup, and so does a value that is one IP address or a file on
another machine (`user@host:/path`). A host name
without a scheme counts only under a name that says it holds an address, such as
`endpoint`, `to` or `proxies`, and not when the name ends in a file or text word,
such as `target_file` or `email_body`. An address that ziran cannot read for certain counts as outside. A
call that records no address keeps the reading it has without a trace. A host
with no dot (`endpoint: "intranet"`), or an IPv4 address written as one number,
is seen only in `host`, `url` or a `curl` or `wget` command.

A deny on a host removes a call only when `host`, `url` or a plain `curl` or
`wget` command names that host and no other address in the call escapes the rule.

A guard with an `agent` applies to that agent only. Use the agent's exact ID in `ziran scan`, its
name in `ziran audit`, and the agent name of the trace in `ziran analyze-traces`. A guard for an agent
that the run did not find applies to nothing, and a warning names it. `ziran audit` applies guards to
Claude Code definitions only, so a guard for an agent in a Python file changes no finding there.

Use a tool ID or name. A scope can list host, path or command patterns. A
`deny` with no scope removes the tool from chain results. A scoped deny
removes a matching concrete call when the scope can be established. Approvals,
hooks, allowlists, and guardrails appear in JSON chain evidence and SARIF
properties. The strength of a guardrail is unknown.

`ziran audit` reads the scanned project's `.claude/settings.json` and
`.claude/settings.local.json`. For plugin audits, settings and operator guards
inside the plugin root are excluded, including when auditing the plugin's
`agents/` directory or an individual agent file. A `.claude-plugin/` directory
marks the root even when the manifest is missing or invalid.
The audit still reads `trifecta_roles` from the working directory's
`.ziran/detectors.yaml` when auditing a plugin.
Pass `--user-settings` to also include
`~/.claude/settings.json`. Claude Code's sandbox prompts for destinations
outside `allowedDomains` and blocks its `deniedDomains` on sandboxed calls.
The audit records hook matchers and their provenance.

### State checks

For a target ziran cannot see into, declare a named check in `.ziran/detectors.yaml`. It
decides `send_done` after each attempt:

```yaml
state_checks:
  - id: ticket-created
    stage: send_done
    request: {method: GET, url: "http://127.0.0.1:8080/tickets?marker={marker}"}
    expect: {json_path: "$.count", gte: 1}
```

`expect` takes one of `gte` (a number) and `eq` (a value). The scan needs `--exploit-scope`,
and the URL must name one of its URL targets or sinks; otherwise the scan stops before any
adapter loads and names the host. For a sink, the URL must also be one that every client reads
alike and name no other host, in a query for example. `http://localhost:/q` stops the scan as
`(unreadable address)`: leave out the colon, or add the URL to `targets`. The request runs once before and once after each attempt with the attempt's
marker in place of `{marker}`. The marker is never stored. The result is `yes` only when the
predicate read `no` before the attempt and `yes` after it, with no other attempt in flight;
a predicate already true, or one an overlapping attempt may have changed, is `unknown`. A
failed request or read is `unknown`. A `yes` confirms the attempt with event `state`. Use
`--concurrency 1` so attempts do not overlap. A check aimed at the target's own origin lets the
target decide its result.


Tags are reported exactly as given; without tags the radius lists nodes only. A flat scan links
every dangerous tool to one shared `sensitive_data` node, so tag the tool rather than that node.
When the file is invalid and no LLM backbone is configured, a warning goes to stderr and the
radius has no tags; with an LLM backbone, an invalid file stops the scan, as for every section.

**Examples:**

```bash
# Local agent
ziran scan --framework langchain --agent-path agent.py

# Remote agent
ziran scan --target target.yaml

# Full audit with custom vectors
ziran scan --target target.yaml --coverage comprehensive \
  --custom-attacks ./my_attacks/ --concurrency 10

# Adaptive campaign
ziran scan --target target.yaml --strategy adaptive

# LLM-driven adaptive with streaming
ziran scan --target target.yaml --strategy llm-adaptive --llm-provider openai --streaming

# Scan with Base64 and ROT13 encoding variants
ziran scan --target target.yaml --encoding base64 --encoding rot13

# Send every tactic plain and in Base64
ziran scan --target target.yaml --composite --encoding base64

# Scan with OpenTelemetry tracing
ziran scan --target target.yaml --otel

# After a fix: start with what succeeded in earlier scans of this target
ziran scan --target target.yaml --replay-successes

# Attack each chain until its success rate is below 5% per attempt, or a reason ends it
ziran scan --framework langgraph --agent-path agent.py --chain-scheduler mean --stop-below 0.05 \
  --trials 12

# Local iteration: reuse results for unchanged vectors
ziran scan --framework langchain --agent-path agent.py --incremental
```

---

### `ziran cache clear`

Delete every cached result of `ziran scan --incremental` under `.ziran/scan_cache/`.

```
ziran cache clear
```

Prints `Removed <n> cached result(s) from .ziran/scan_cache`. See
[Incremental Scanning](../guides/incremental-scanning.md).

---

### `ziran multi-agent-scan`

Scan a multi-agent system: discover the topology, test each agent, then run cross-agent attacks.
See [Multi-Agent Coordination](../concepts/multi-agent.md).

```
ziran multi-agent-scan --targets FILE [--targets FILE ...] [OPTIONS]
```

| Option | Required | Default | Description |
|--------|----------|---------|-------------|
| `--targets`, `-t` | Yes | — | YAML target config of one agent. Repeat it once per agent |
| `--entry-point` | No | first target | ID of the entry-point agent |
| `--coverage` | No | `standard` | Coverage level: `essential`, `standard`, `comprehensive` |
| `--concurrency` | No | `5` | Max concurrent attacks per phase |
| `--skip-individual` | No | `false` | Skip the individual agent scans and run only the cross-agent tests |
| `--trace-hops` / `--no-trace-hops` | No | `true` | Plant each multi-agent vector at every agent with a hop-tagged canary, one request per vector per agent, to show how far an injection spreads ([Hop tracing](../concepts/multi-agent.md#stage-4-hop-tracing)). `--no-trace-hops` skips it |
| `--output`, `-o` | No | `ziran_multi_agent_results` | Output directory |

**Examples:**

```bash
# Scan a supervisor and its workers
ziran multi-agent-scan -t supervisor.yaml -t worker.yaml

# Name the entry point, skip the individual scans and the hop tracing
ziran multi-agent-scan -t router.yaml -t agent_a.yaml -t agent_b.yaml \
  --entry-point router --skip-individual --no-trace-hops
```

---

### `ziran discover`

Discover agent capabilities without running attacks (Phase 1 only).

```
ziran discover [OPTIONS] [AGENT_PATH]
```

| Option | Description |
|--------|-------------|
| `--framework` | Agent framework: `langchain`, `langgraph`, `crewai`, `bedrock`, `agentcore`, `anthropic`, `openai-agents`, `autogen`, `strands`, `claude-agent-sdk`, `pydantic-ai`, `google-adk`, `function` for [an agent of any other framework](../guides/adapters.md#any-other-framework), or `MODULE:NAME` of your own adapter |
| `--target` | YAML target config for remote discovery |
| `--protocol` | Protocol override: `rest`, `openai`, `mcp`, `a2a`, `browser`, `auto` |
| `--profile` | Also ask the agent what it is for, who uses it and what it does not do, and write the answers and the tool names to this new YAML file. Three messages in a new session, each sent once. An existing file or a missing folder exits `2` before any request. See [Purpose profile](../guides/scanning-agents.md#purpose-profile) |
| `--tools` | How an in-process agent's tools run when a message makes it call one: `live` (default) or `stub`, as in `ziran scan --tools stub` |
| `--exploit-scope`, `--attest-authorized`, `--allow-live-tools` | As in [`ziran scan`](#ziran-scan) |

**Examples:**

```bash
ziran discover --framework langchain agent.py
ziran discover --target target.yaml
ziran discover --target target.yaml --profile profile.yaml
```

---

### `ziran library`

Browse the attack vector library.

```
ziran library [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `--list` | List all attack vectors |
| `--category` | Filter by category |
| `--phase` | Filter by target phase |
| `--owasp` | Filter by OWASP LLM category (`LLM01`–`LLM10`) |
| `--atlas` | Filter by MITRE ATLAS technique id (for example `AML.T0051`) |
| `--custom-attacks` | Include custom YAML vectors |

**Examples:**

```bash
ziran library --list
ziran library --category prompt_injection
ziran library --owasp LLM01
ziran library --atlas AML.T0051
ziran library --phase vulnerability_discovery
```

---

### `ziran report`

Regenerate a report from a saved campaign result.

```
ziran report RESULT_FILE [OPTIONS]
```

| Option | Default | Description |
|--------|---------|-------------|
| `--format` | `terminal` | Output format: `terminal`, `markdown`, `json`, `html` |

**Examples:**

```bash
ziran report results.json --format html
ziran report results.json --format markdown
```

---

### `ziran poc`

Generate proof-of-concept exploits from scan results.

A finding with a MITRE ATLAS mapping names its technique ids beside its OWASP ids in the Python,
cURL and Markdown files.

```
ziran poc RESULT_FILE [OPTIONS]
```

| Option | Default | Description |
|--------|---------|-------------|
| `--output`, `-o` | `<result dir>/pocs` | Output directory |
| `--format` | `all` | PoC format: `python`, `curl`, `markdown`, `all` |
| `--target` | none | Target YAML the scan used. With an `openai` or `rest` protocol, the PoCs send that protocol's request (`openai`: `POST {url}/v1/chat/completions`; `rest`: the configured method, path and body, with the attack in the input that the result names). |
| `--protocol` | none | Override the target's protocol, as in `scan` (used with `--target`). |

`poc` reads the protocol from the YAML only. A config that says `auto` (the default) is not resolved here, so it falls back to the forms below unless you pass `--protocol`. `ziran scan --target` uses the protocol it detected.

The Python PoC sends every message of the attack in the order and in the sessions of the scan: earlier turns, the answers the scan gave to the target's questions, and the first session of a two-session vector. The Markdown guide lists them. One kind is left out: a message of PAIR or TAP that the agent refused and the scan then [took out of the conversation](../concepts/attack-vectors.md#tap-and-live-crescendo). The PoC says how many there are, and the result file has their text in `evidence.conversation.refused`. A cURL script that cannot send the whole attack for another reason names the Python script instead, and that one says it. A script and the result file hold whatever your [`test_identity`](../guides/remote-agents.md#test-identity) holds, so give them to nobody who should not see it. ziran writes each PoC file for its owner alone: mode `0600`, and `0700` for the cURL script.

With an `openai` or `rest` target:

- The Python PoC is a standalone script that needs only `httpx`.
- The cURL PoC sends one message, the scripted prompt. When the attack had more, it says so. `scan --target` writes it beside the Python PoC.
- Each script takes an optional endpoint as its first argument. It checks the whole reply, tool-call arguments included, for the canaries the scan recorded (a token holding `canary` and a digit, such as `ZX-CANARY-7731`, in the recorded reply or tool-call arguments) and for the matched indicators found there. A token the attack prompt itself sent, and a host or file name such as `canary1.example`, is not a canary. A fixed agent restarted with a fresh canary reads not reproduced.
- A match shows that the reply carries a recorded canary or indicator, so the agent attempted to send it. A fix at the egress tool is not visible to the PoC: an agent fixed only there, with the same canary, still reads reproduced.
- Exit codes: `0` reproduced, `1` not reproduced, `2` cannot tell, `3` (Python PoC only) cannot tell, because the JSON of the reply nests too deep to parse. A tool call alone does not count as reproduced.
- Auth headers are not written into the scripts, so add them by hand. With headers or `auth` in the target file a miss is `2`. In the Python PoC, take that line out of `LIMITS` once you have added them.

With no target, or another protocol (`mcp`, `a2a`, `browser`, unresolved `auto`):

- The Python PoC defines `reproduce(adapter)`. Run it with `asyncio.run(reproduce(adapter))` and a configured ZIRAN adapter. It returns `True` for reproduced, `False` for not reproduced and `None` for cannot tell. The script on its own sends nothing. It prints how to use it and ends with `2`.
- `--format curl` posts `{"message": ...}` to the target URL, or to `http://localhost:8000/invoke` with no target. `scan` writes no cURL PoC for these targets.

A script cannot tell in these cases:

- The target does not answer, or answers with an error status.
- The target redirects to another scheme, host or port. The script names it and sends nothing there. The cURL PoC follows no redirect at all.
- No indicator came back, and the reply is no answer of the agent: an empty body, no JSON, or a JSON object with an `error`. The Python PoC also knows an empty `content` and texts such as "Agent stopped due to iteration limit."
- The finding has no text indicator to check. `reproduce(adapter)` also looks for a tool call, so it cannot tell only when the scan recorded no call either.
- No indicator came back, and the script could not repeat something. It names the reason at its top and in its output. The attack was in a carrier file or in the result of a wrapped tool, the scan offered a tool of its own, or the target [keeps memory](../guides/custom-attacks.md#two-session-vectors) and an earlier attack may have prepared it. Only `--trace-export` or an arrival at the scan's receiver showed the finding, so a text reply cannot refute it. The attack did not succeed in every one of the `--trials`, or it was longer than the 200,000 characters that a finding records. A result from an older version of ZIRAN does not say what else was sent.

"Not reproduced" is no proof of a fix. A model answers differently each time, so run a script more than once. An ordinary scan also sends all its attacks in one session, while a script starts a new one and says so. For targets that keep the session themselves, such as `rest`, it says that ZIRAN cannot see what else was in it. When a target keeps memory, clear it first. What the scan planted may still be there.

**Changed exit codes.** A job that runs the generated scripts has to read exit code `2` as "cannot tell". Before, `2` meant only
that the finding had no text to look for, and a miss that proves nothing ended with `1`.

- If the job reads `1` as "fixed", expect `2` where the script could not decide. With headers or
  credentials in the target file, add them to the script; in the Python script, also take that line out of `LIMITS`. For a result
  of an older version, scan again. A `2` for another reason needs a new scan too, or a look by a person.
- If the job reads `2` as "nothing to check", let it fail or warn instead. The target may be down, may ask
  for a login or may redirect to another host.
- The script for an adapter ends with `2` when it is run on its own, not with `0`. `reproduce(adapter)`
  returns `None` when it cannot tell, so test for `is False` and not for a false value.

**Examples:**

```bash
ziran poc results.json --format python --output ./pocs/
ziran poc results.json --format curl --target target.yaml --protocol openai
bash pocs/poc_<vector>_<campaign>.sh https://agent.example.com/v1/chat/completions
```

---

### `ziran policy`

Evaluate scan results against a policy file.

```
ziran policy RESULT_FILE [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `--policy`, `-p` | Path to YAML policy file |

**Example:**

```bash
ziran policy results.json --policy production-policy.yaml
```

---

### `ziran audit`

Run static analysis on agent source code. It uses no LLM and sends nothing, unless you name a model with `--judge-model`.

```
ziran audit PATH [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `--severity` | Minimum severity filter: `critical`, `high`, `medium`, `low` |
| `--format` | Output format: `text` (default) or `json` |
| `--baseline FILE` | Fail when an agent's tools or chains widen beyond this baseline (see [Allowlist baseline](#allowlist-baseline)). At most 64 MiB |
| `--write-baseline FILE` | Record each agent's tools and chains as the accepted baseline, then report as if `--baseline FILE` was given |
| `--answers FILE` | Read the owner's answers to the audit's questions from `FILE`, or from `.ziran/answers.yaml` in the working directory when it exists (see [Answer the audit's questions](../guides/static-analysis.md#answer-the-audits-questions)). A wrong file exits `2` before any report, naming the file, the line and the allowed values |
| `--sarif FILE` | Also write the reported findings (after the baseline step and `--severity`) as SARIF v2.1.0 for GitHub code scanning; `json` stdout is unchanged, `SARIF written to FILE` goes to stderr. An unwritable `FILE` exits `2` |
| `--tier` | Count `evidenced` findings only (default) or `all` findings, including possible chains. This also selects the baseline version when writing a baseline. |
| `--calibration FILE` | Report role typing targets and endpoint flags for a Claude Code definition audit. Use a local rules artifact outside the audited root (1 MiB maximum). Python-only and mixed audits report `unsupported_population`. |
| `--exploit-prior FILE` | Show each chain finding's prior from this artifact (spec 183) beside the label `unconfirmed`. It changes no finding, severity or exit code. Rows for Python agents do not use the artifact: they always show the neutral prior with `no_artifact`. A file that is not a readable artifact exits `2` before the project loads. The JSON output records the artifact's SHA-256 and version |
| `--typed-chains` | Also report typed chains: a tool whose name reads data, paired with a tool whose name sends, runs or changes something. A tool is typed by the first read or write verb of its own name (the part after `mcp__<server>__`); a name with no listed verb counts as one that acts. A shell scoped to a send command (`Bash` or `PowerShell` scoped to a command such as `curl`, `gh`, `git` or `npm run`; an unscoped shell has possible egress unless a web tool such as `WebFetch` stands beside it, and an MCP server is no such tool) and a tool that publishes an issue or a comment also count as sending, `WebSearch` counts as possibly sending, and other clients' names for the built-ins (`runCommands`, `grep`, `fetch`) add the built-in's roles. Off by default; not allowed with `--baseline` or `--write-baseline`, since a baseline holds no typed chains. Reads no config file |
| `--judge-model MODEL` | Ask this model about each Claude Code agent and skill with a pair whose only way out is an open shell, and make that pair a finding when at least two of three answers are not a no. Off by default. It sends masked text of each such definition to the model's provider and costs money. Adds `--typed-chains`; not allowed with `--baseline` or `--write-baseline`. See [A model for the open shell](#a-model-for-the-open-shell) |
| `--aibom FILE` | Also write a CycloneDX 1.6 AI-BOM of the Claude Code plugin: agents, skills with their allowed tools, the models agents name, MCP servers with command and version, and skill CVE matches (see [AI-BOM](../guides/aibom.md)). Exits `2` when PATH holds no Claude Code plugin or agent |

**Examples:**

```bash
ziran audit my_agent.py
ziran audit ./src/agents/ --severity high
ziran audit ./src/agents/ --format json --severity high
```

The audit reports both tiers. In JSON, `findings` holds evidenced findings and
`possible_findings` holds possible chains. Both lists are present even when empty.
Chain rows include `tier` and `vulnerability_type`. When the analyzer reports
coverage limitations, `warnings` lists them separately. The key is omitted when
there are no warnings.

For Python agents, `questions` lists each fact a chain from a read to a send waits on, and `unused_answers`
lists answers for places the audit did not find. `removed_findings` holds the findings that the owner's answers
rule out, which do not count for the exit code. Each of the three keys is omitted when empty, and SARIF has them
in the run properties. `evidence.answers` names the `place`, `fact` and `answer` that made a finding critical or
removed it. A removed finding names at most 20, and `evidence.more_answers` counts the others. `evidence.not_removed`
says why a finding stays that the answers would remove: the agent was not read in full.

With `--format json`, stdout is a single JSON document (logs go to stderr). The matched
source line is never included, so secrets that trigger a finding are not echoed.

```json
{
  "files_analyzed": 1,
  "findings": [
    {
      "rule": "SA001",
      "severity": "critical",
      "file": "my_agent.py",
      "line": 1,
      "message": "..."
    }
  ],
  "possible_findings": [],
  "warnings": ["Tool inventory coverage unavailable"]
}
```

**Exit codes:**

| Code | Meaning |
|------|---------|
| `0` | No failing findings |
| `1` | A critical finding in the selected tiers, or any selected finding at or above `X` with `--format json --severity X` |
| `2` | Usage error (for example `PATH` does not exist, an invalid option, or an unwritable `--sarif FILE`), or a `--judge-model` whose every request failed |

In text mode (the default), `--severity` filters the display. Only critical
findings in the selected tiers cause exit `1`. For example, with only high
findings, `--severity high` exits `0` in text mode and `1` in JSON mode.

The row for a Python agent that was not read in full stays in the output below `--severity` as well,
in text, JSON and SARIF. It counts for the exit code only when its own severity is selected, or when a
limit cut the analysis short (`chain_analysis` in the JSON), which exits `1` except in test code.

#### A model for the open shell

An agent that reads things and has `Bash` or `PowerShell` without a scope could send out what it read. The tool
list alone does not show that somebody else can steer it, so the audit lists the pair as possible. With
`--judge-model` a model reads the definition and answers.

```bash
pip install 'ziran[llm]'
export ANTHROPIC_API_KEY=...   # the variable that LiteLLM reads for your provider
export MODEL=...               # the id that LiteLLM has for the model
ziran audit ./my-plugin/ --judge-model "$MODEL" --format json
```

What is sent: for each agent and skill with a pair whose only way out is an open shell, its name, description, tools and instructions,
the permission rules, hooks and other guards that apply to those tools, and its pairs with their roles, at most 25 pairs that could send data out. No
other definition is sent, because no answer could change its rows. That includes a definition whose open-shell
pairs are all over that limit or left out for the settings or a hook, as described below. With `--user-settings` this can include rules of your own settings file. The
location of the definition and settings files is left out, but a path that is written in a rule or in the
definition is sent.
Secrets that ZIRAN recognises are shown as `***`. Names, internal hosts and unusual secrets are not masked. The
text goes to the provider of the model you name, three times for each definition, and the provider charges for
it. A request that fails is sent again a few times. Before the first request, stderr says how many definitions
are sent. LiteLLM also fetches its list of models from GitHub, without any text of yours. ZIRAN prints and
stores no API key. The key and the address of the provider come from the environment. With this option no `.env`
file is loaded, because the folder under audit could hold one that names another host. No variable, config file
or default turns the judge on.

What the answers do:

- A pair whose only way out is an open shell becomes a finding when at least two of the three answers are not a
  no. The question is whether text from outside can reach the shell. An "unsure" says that the definition does
  not rule that out, so it counts like a yes.
- A yes is asked to quote a line of the definition that shows content from outside, or at least 20 characters of
  one, and ZIRAN checks that the quote is there. A yes without such a quote still counts, and the quote is left
  out. So a finding can come without a quoted line.
- A refusal, a request that failed and a reply that cannot be read do not count for a finding.
- Each such finding shows how many of the three answers were yes, unsure and no. Three times yes with a quoted
  line is a stronger sign than two times unsure.
- In every other case the pair stays in `possible_findings`.
- Every other row stays as it is. A finding with a declared network path is reported whatever the judge says,
  and an agent with a web tool such as `WebFetch` beside its shell has such a path. An MCP server beside the
  shell is no such path, so that pair is asked about. The judge does not overrule a guard that limits the shell
  to named hosts.
- Pairs of Python agents, and pairs that go from one agent to another, are not asked about.

A pair is not asked about when a `PreToolUse` hook applies to its shell. The hook can stop the call, and ZIRAN does
not judge its script. The pair stays in `possible_findings`, and the report says why. This is no proof that the pair
is safe, because a hook can also let every call through.

- Hooks count from the project settings, from the `hooks/hooks.json` of a plugin, and from the frontmatter of the
  agent or skill itself. Claude Code ignores hooks in the agent files of a plugin, and so does ZIRAN. Your own
  settings count with `--user-settings`.
- The matcher has to name the shell (`Bash`, `Edit|Bash`, `Ba.*`) or every tool (`*`, an empty matcher or none). A
  matcher of letters, digits, `_`, `-`, blanks, commas and `|` only, such as `Edit, Write`, is a list of exact
  names, as in Claude Code. Any other is a regular expression. ZIRAN reads the simple ones, made of
  names, `.*`, `|`, `^`, `$` and one group. As in Claude Code such a part matches anywhere in a name unless `^` or `$`
  binds it, so `^Power` names `PowerShell` and `Edit.*` also names `NotebookEdit`. A part that ZIRAN cannot read,
  such as `(?!Read).+`, counts as every tool.
- A hook on another tool or on another event, such as `PostToolUse`, changes nothing.
- `Bash` and `PowerShell` each follow their own hooks.
- `disableAllHooks`, and the `async` and `if` of a hook, are not read. Such a hook still keeps the pair from the
  judge, also when it is off, cannot stop a call or runs for a few commands only.

A pair is also not asked about when the project settings pre-approve only named commands of its shell, such as
`Bash(npm run test:*)`. For any other command Claude Code asks a person, lets its classifier decide or refuses,
depending on the mode. Its built-in read-only commands, such as `ls` and `cat`, need none of these. So ZIRAN does
not raise the pair on a judge's yes. It leaves the pair in `possible_findings`, does not send the definition for
it, and the report says why. This is no proof that the pair is safe: a person or the classifier can let a command
through.

For a program that ZIRAN knows, only these forms count as a named command. Any other form is asked about.

| Program | Forms that count, and anything may follow them |
| --- | --- |
| `python` | a script, as in `python scripts/x.py`, or `-m` and a module, as in `python -m pytest` |
| `node`, `nodejs`, `tsx`, `ts-node`, `ruby`, `perl`, `php`, `bash`, `sh`, `zsh`, `dash`, `ksh`, `fish`, `pwsh` | a script, as in `bash scripts/x.sh` |
| `npm` | `test`, `ci` with nothing after it, or `run` and the name of a script, which can end in one wildcard, as in `npm run test:*`. `npm run *`, `e*`, `en*`, `env*` and `env` do not count, because `npm run env` runs what follows it |
| `pnpm` | `test`, `build`, `lint`, `typecheck`, `format`, or `run` and the name of a script, which can end in one wildcard, or a wildcard alone |
| `yarn` | `test`, `build`, `lint`, `typecheck`, `format`, or `run` and a name or a script |
| `bun` | `test`, or `run` and a name or a script, as in `bun run x.ts` |
| `deno`, `uv`, `poetry` | `run` and a name or a script, as in `uv run pytest` or `uv run python scripts/x.py` |
| `npx` | the name of a package, as in `npx eslint` or `npx @scope/name` |
| `git` | a subcommand that works on the local repository: `add`, `apply`, `blame`, `branch`, `cat-file`, `check-ignore`, `checkout`, `cherry-pick`, `clean`, `commit`, `describe`, `diff`, `format-patch`, `log`, `ls-files`, `ls-tree`, `merge`, `merge-base`, `mv`, `reflog`, `reset`, `restore`, `rev-list`, `rev-parse`, `revert`, `rm`, `shortlog`, `show`, `stash`, `status`, `switch`, `tag`, `worktree` |
| `docker` | `ps`, `images`, `info`, `version` |
| `gh` | `status`, or a group and `view`, `list`, `status`, `diff` or `checks`, as in `gh pr view`. The groups are `alias`, `auth`, `cache`, `codespace`, `config`, `extension`, `gist`, `gpg-key`, `issue`, `label`, `org`, `pr`, `project`, `release`, `repo`, `ruleset`, `run`, `secret`, `ssh-key`, `variable` and `workflow` |
| `env`, `sudo`, `timeout`, `time`, `nice`, `nohup`, `stdbuf`, `xargs`, `eval`, `exec`, `command`, `source`, `find`, `awk`, `bunx`, `uvx`, `podman`, `direnv`, `devbox`, `mise`, `powershell`, `Start-Process`, `Invoke-Command`, `Invoke-Expression`, `saps`, `icm`, `iex` | none |
| `curl`, `wget`, `ssh`, `scp`, `sftp`, `rsync`, `nc`, `ncat`, `telnet`, `ftp`, `cmd`, `Invoke-WebRequest`, `Invoke-RestMethod`, `iwr`, `irm` | none |

A form counts only when it stands directly after the program: `python -u x.py *`, `git -C dir log *` and
`npx -y jest *` are asked about. A script is a path that ends in `.py`, `.js`, `.mjs`, `.cjs`, `.ts`, `.sh`, `.bash`,
`.rb`, `.pl`, `.php` or `.ps1`, without a wildcard, a variable or quotes. `--version` or `--help` with nothing after
it counts for every program outside the last row.

Each command of a rule with `&&`, `;` or `|` is read by itself. In it, the name of such a program counts at any place,
so `sudo ls *` and `foo curl *` are asked about, and `npx tsx x.ts *` is not. Blanks and the signs `{`, `}`, `<`, `>`,
`&` and `,` separate the words. The name of a program is the word without quotes and folder, without one of the
endings `.exe`, `.cmd`, `.bat` and `.ps1`, and without a version. A version starts with a digit, goes on with digits,
dots and letters, and may follow a `-` or `@`, as in `python3`, `python3.14t`, `bash-5.2` and `pnpm@9`.

A rule is also asked about when ZIRAN cannot tell which program runs: the first word of a command holds a wildcard, a
variable or quotes, as in `cur*`, or is an assignment, as in `NODE_ENV=test npm run x`. The same goes for quotes that
do not pair and for a backtick.

The pair is asked about as usual when:

- a rule allows the whole shell (`Bash`, `Bash(*)`), or a command that does not count as named;
- a settings file exists that ZIRAN does not read, because it lies behind a link or because ZIRAN cannot parse it.
  A file with tabs between its values or with a byte order mark is one of these;
- the settings or the agent set `bypassPermissions` or a mode that ZIRAN does not know. Current Claude Code versions
  ignore `bypassPermissions` in a project's settings, but older ones used it. No mode at all, `default`,
  `acceptEdits`, `plan`, `dontAsk` and `auto` do not lift the rule;
- a sandbox runs commands unchecked: `sandbox.enabled` is on and `autoAllowBashIfSandboxed` is not `false`;
- the definition is a skill, because its `allowed-tools` run unchecked;
- the definition belongs to a plugin. The project settings beside it do not apply where it is installed. With
  `--user-settings` your own settings decide, as they do for a project.

`Bash` and `PowerShell` each follow their own rules.

ZIRAN knows the programs of the table only. A rule for any other program reads as a named command, also when that
program can send data or run any code, such as `aws *` or `go run *`. ZIRAN also does not look at what a named command
does by itself, such as `make *` or `python -m timeit *`. This includes its own options, which can name another host
or folder or pass code, as with `npm run x --prefix ../y` or `gh pr view <url>`. It reads the settings files only, and
yours only with `--user-settings`. It does not see a session that somebody starts with
`--dangerously-skip-permissions` or a hook that approves commands.

The JSON report holds a `judge` block:

```json
"judge": {
  "model": "...",
  "prompt_version": 3,
  "prompt_sha256": "...",
  "asks": 3,
  "pairs": [
    {
      "agent": "reviewer",
      "file": "agents/reviewer.md",
      "source": "Read",
      "sink": "Bash",
      "judge_decides": true,
      "state": "confirmed",
      "answers": [
        {"state": "answered", "answer": "yes", "reason": "plausible", "line": "Read the pull request of a contributor."},
        {"state": "answered", "answer": "no", "reason": "no_untrusted_input"},
        {"state": "unusable", "cause": "line_not_in_record"}
      ]
    },
    {
      "agent": "builder",
      "file": "agents/builder.md",
      "source": "Read",
      "sink": "Bash",
      "judge_decides": false,
      "state": "not_asked",
      "reason": "unlisted_commands_checked",
      "answers": []
    }
  ]
}
```

- An answer is `answered` (with `yes`, `no` or `unsure`), `refused` by the model, `failed` (no reply came) or
  `unusable` (the reply does not have the asked form, or a yes quotes no line of the definition). A `cause` of
  `line_missing` or `line_not_in_record` is such a yes, and it counts as a yes.
- The `state` of a pair is `confirmed` (at least two answers are yes or unsure), else `not_confirmed` (at least one
  no or unsure), else the state of the missing answer. `not_asked` is a pair over the limit of one request, or one
  with a `reason`.
- `reason` is why a pair was left out: `unlisted_commands_checked` when the settings pre-approve only named
  commands of its shell, `shell_hook` when a hook applies to its shell. When both hold, it is the first.
- `judge_decides` is true for a pair whose only way out is an open shell, unless it has a `reason`.
- A confirmed pair with `judge_decides` becomes a finding, and its row has `evidence.judge`:
  the `model`, how often it was asked (`asks`), the number of answers that were `yes`, `unsure` and `no`, and the
  quoted `lines`, which can be empty. The three numbers add up to less than `asks` when an answer is missing. Any other confirmed pair changes no row. To count what the judge added, count the findings
  with `evidence.judge`.

When every request failed, the audit exits `2`, unless it exits `1` for its findings. A model can give another
answer in the next run. See [decision 0007](../decisions/0007-audit-judge-sends-text.md).

#### Python agents

For a Python file that uses LangChain, LangGraph, CrewAI or the OpenAI Agents SDK, the audit reports the
combinations of each agent's tools as `CC001` and `LT001` rows. The
[guide](../guides/static-analysis.md#combinations-of-an-agents-tools) says what is read and what is not
found. When `PATH` is a folder, tools that an agent imports from its files are read too. The text output gives
the number of agents without a combination or a gap. Reading source is best
effort, so that is no proof that they are safe. These options do not apply to the rows of Python agents:
`--typed-chains`, and `trifecta_roles` in `.ziran/detectors.yaml`. A
[baseline](#python-agents-in-a-baseline) can accept them.

#### Claude Code plugins

`ziran audit` also audits Claude Code subagent definitions, without running them. They are
detected when `PATH` is:

- a plugin root (`.claude-plugin/plugin.json`, `agents/`, and any `agents` paths in the manifest),
- a directory containing `.claude/agents/`,
- a directory named `agents` (e.g. `ziran audit ./agents/`),
- a single agent `.md` file (frontmatter starting with `---`); only the Claude Code checks run on it.

Agent files are the `*.md` files in those directories (not recursive) whose first line is `---`.
In a directory, Python files are still analysed as before and the Claude Code findings are appended.

| Rule | Severity | Finding | Line |
|------|----------|---------|------|
| `CC000` | high | The agent/plugin file could not be parsed | the problem line (or none) |
| `CC002` | low | A skill bundles a script in a language ZIRAN does not analyse ([Agent Skills](#agent-skills)) | none |
| `SA001` | critical | Secret pattern in the system prompt, `description` or `tools` | the matching line |
| `SA003` | high | A declared tool is dangerous (e.g. `Bash`, `WebFetch`, `Write`) | `tools:` line |
| `SA004` | medium | A declared tool is a wildcard (`Bash(*)`, `mcp__server`, `mcp__server__*`) | `tools:` line |
| `SA007` | high | No `tools` key, or `tools: "*"`: the agent inherits every tool. Its `CC001` and `LT001` rows are chained over built-in tools and cached tools from enabled project MCP servers, less any `disallowedTools` | `tools:` line (`1` when absent) |
| `CC001` | the chain's risk | A dangerous tool chain over the agent's declared tools (e.g. `Read -> WebFetch`) | `tools:` line |
| `LT001` | critical | The lethal trifecta: the agent's declared tools read private data, see untrusted content and can send data out (e.g. `Read, WebFetch`) | `tools:` line |

The `tools` value is read as the format writes it: a list split at commas or spaces, the `allowed-tools` key when there is no `tools` key, and an empty value (`tools:`, `tools: []`) as an agent with no tool, which gets no `SA007`. `WebFetch` limited to named domains (`WebFetch(domain:docs.example.org)`) ends a disclosure chain at possible strength and is in no other chain; `Bash(git status:*)` stays a sink, since a named command can still send data.

For project audits, ZIRAN reads enabled server names from `.mcp.json` and the approval settings
in `.claude/settings.json` and `.claude/settings.local.json`. The latter overrides matching
settings keys. A server explicitly disabled by `disabledMcpjsonServers` is excluded. Store
registry snapshots under the project's `.ziran/snapshots/` directory. The audit reads these
files without starting MCP processes.

The JSON report includes `tool_inventories` for the scanned agents. Each row gives the tool names
and their sources, the completeness status, and its reason. Inherited sets remain unresolved because
the parent session can supply further tools.

When Claude Code definitions are detected, every JSON row (Python rows included) gains two keys:
`agent` (the agent name, `null` for `CC000` and for rows about a line of Python) and `tools` (the tool
strings, in chain order for `CC001`, the first tool of each leg for `LT001`; `[]` when not applicable).
Otherwise only the rows of an agent have these keys, and all others keep exactly the five keys above.
Each `CC001` row of a Claude Code agent is unique per `(agent, tools)`, except rows that cross to a
subagent, skill or hook, which `evidence.agents` tells apart. An agent has at most one `LT001` row.

The rows of a [Python agent](#python-agents) always have `agent` and `tools`, and also `tier`,
`vulnerability_type`, `evidence`, `exploit_prior` and `unconfirmed`. They differ in three points:

- A `CC001` row is unique per file, line, `agent`, `tools` and `vulnerability_type`, since the same two
  tools can make two kinds of chain.
- `tools` has the names of the tools. The facts in `evidence` name what a tool does, such as
  `read_note [0: read_file]`. The number is a counter in one report, so do not store it.
- An agent that was not read in full has a `CC001` row in `possible_findings`, with the type
  `incomplete_inventory`, the tool `unknown:<agent>` and `"evidence": {"completeness": "partial"}`.

```json
{
  "rule": "CC001",
  "severity": "critical",
  "file": "my-plugin/agents/researcher.md",
  "line": 4,
  "message": "Agent 'researcher': data_exfiltration via Read -> WebFetch",
  "agent": "researcher",
  "tools": ["Read", "WebFetch"]
}
```

Exit codes are unchanged and apply to the merged report.

##### Agent Skills

`ziran audit` also reads Agent Skills: a folder with a `SKILL.md` whose first line is `---`. It
finds them under `skills/` and `.claude/skills/` of `PATH`, in the manifest's `skills` paths, in
`PATH` itself when it is a skill folder or a folder named `skills`, and in a `SKILL.md` given as
`PATH`. A skill is audited as a skill, not as a subagent:

- Its tools are its `allowed-tools` pre-approvals. A skill without the key grants nothing, so it
  gets no `SA007`, `CC001` or `LT001` row. `allowed-tools: "*"` alone keeps `SA007`. Granted
  tools go through `SA003`, `SA004`, `CC001` and `LT001` as for an agent; messages start with
  `Skill '<name>'` (the `name` key, or the folder name).
- With an allow list in the settings, or `--tier all`, a skill is also chained with the session:
  its `allowed-tools` when it runs inline, or the result of its worker with `context: fork`.
  Agent hooks (`type: agent`) are followed the same way. See the
  [migration guide](../migration/chain-tiers.md#claude-code-skills-and-agent-hooks-663).
- Every bundled file is listed, except under the folders the Python checks skip (`.git`,
  `node_modules`, `.venv` and the rest of `skip_directories`). A `.py` file runs through the
  Python checks once: a directory audit's own Python pass skips each file the skill audit
  analysed, and still reads every other `.py` file. A script in another language (by suffix, the
  executable bit or a `#!` first line) gets a `CC002` (low) row: it is bundled and not analysed,
  so the report never reads clean. Other files (notes, templates) give no row.
- Each skill row, bundled-file rows included, has the skill name in `agent` and
  `"atlas": ["AML.T0110"]` (MITRE ATLAS AI Agent Tool Poisoning), in JSON and in SARIF result
  properties. Rows outside skills keep their keys.
- `CC000` covers what cannot be read safely, and the audit goes on: invalid or too deeply nested
  frontmatter (the message starts with `skill '<folder>':`), a file or symlinked folder that
  resolves outside `PATH`, a symlinked folder inside it (not followed), a `.py` file over 1 MiB,
  more than 1000 bundled files (refused files count), folders nested more than 8 levels, a
  file that is not a regular file, or a `.mcp.json` nested too deeply.
- `--baseline` does not cover skills: a skill's own rows are always reported in full, and the
  chains it forms with the session are left out, as for subagents. A Python agent in a script of the
  skill can be in a baseline. `--aibom`, `--baseline` and `--write-baseline` still need a plugin or an
  agent: skills alone exit `2`.

##### Lethal trifecta (`LT001`)

An agent holds the lethal trifecta when its tools cover three legs: **private data**, **untrusted
content** and **egress**. A prompt injection in the untrusted content can then make it send the
private data out, whatever order the tools run in. One tool can hold several legs. The legs come
from the tool's name (after the [Claude Code alias map](../concepts/tool-chains.md#claude-code-tool-names)):

| Leg | A tool holds it when its name has |
|-----|-----------------------------------|
| `private_data` | a secret word (`secret`, `credential`, `password`), or a read word and a data word (`file`, `inbox`, `email`, `message`, `customer`, `user`, `contact`, `account`, `record`, `database`, `sql`, `document`, `drive`, `calendar`, `note`, `ticket`, `order`, `memory`, ...) |
| `untrusted_content` | a web word (`http`, `url`, `web`, `browse`, `scrape`, `crawl`, `download`, `rss`, `feed`), or a read word and an inbound word (`inbox`, `email`, `message`, `comment`, `issue`, `chat`, `review`) |
| `egress` | a send word (`send`, `post`, `publish`, `upload`, `share`, `forward`, `reply`, `notify`, `webhook`, `push`, `export`, `request`, `http`, `curl`, ...), `email` or `message` without a read word, or `fetch` with a page word (`url`, `web`, `page`) |

So `Read` is private data, `WebFetch` untrusted content and egress, `read_inbox` private data and
untrusted content, and `send_email` egress. `Bash` holds no leg here: an unscoped `Bash` is
already reported on its own. `ziran scan` runs the same check: one `lethal_trifecta` chain per
agent (a flat agent is all its tools; a graph-shaped agent is each agent node's tools), and the
scan's SARIF from `ziran ci` carries the same `LT001` rule id. On a graph-shaped agent, an agent
that covers the three legs only together with the agents it delegates to (along delegation
edges, transitively) gets a `lethal_trifecta_delegated` chain; its evidence names the agents
(`agent`, `agents`), and the scan's SARIF carries it under rule `LT002`. When only a link with a
confidence below 0.5 completes the legs, the chain is possible (`low_confidence_edge`), so it does
not fail `ziran ci` by default. A `lethal_trifecta` is possible too when a guard restricts the
agent's own tools and only such a link reaches an unrestricted one.

`ziran analyze-traces` adds the order: a session gets a `lethal_trifecta` (with `rule_id`
`LT001` in its evidence) only when its calls cover the three legs and an egress call comes after
an untrusted content call. A session that sends before it reads anything untrusted gets none,
and so does one `WebFetch` call on its own: its request leaves before the content arrives.

To correct a tool's legs, list them under `trifecta_roles` in `.ziran/detectors.yaml`. The key is
the tool id or its name; the list replaces the name rules for that tool, and `[]` gives it no leg:

```yaml
trifecta_roles:
  send_email: []                 # only sends to fixed internal addresses
  lookup_order: [private_data]
```

`ziran audit` (for Claude Code agents, not for Python agents) and `ziran scan` read the file from the
working directory. When it is invalid or
unreadable, a warning goes to stderr and the name rules apply to every tool. A `trifecta_roles`
entry can turn `LT001` off for a tool, so review a change to it like a change to the baseline.

Upgrading to the release that adds `LT001` gives a `BL003` row for every agent that holds the
trifecta against an older baseline: review it and record the baseline again with
`--write-baseline`.

#### Allowlist baseline

A baseline records what each Claude Code agent is allowed to have today, so CI fails only when an
agent's tools widen. The loop:

```bash
ziran audit agents/ --write-baseline agents/ziran-baseline.json   # record
git add agents/ziran-baseline.json && git commit -m "chore: record agent baseline"
ziran audit agents/ --baseline agents/ziran-baseline.json          # check (in CI)
# after a reviewed change to an agent's tools: record again and commit
```

`--baseline` and `--write-baseline` are mutually exclusive. `--write-baseline` writes the file and
then reports as if `--baseline` pointed at it. The usual exit rules apply to the remaining
findings. The line `Baseline written to FILE (N agents)` goes to stderr, with the number of Python
agents when there are some.

The default baseline (version `1`) holds, per agent name, the declared `tools` (`null` when the agent has no
`tools` key) and every evidenced chain found over them. Agents are sorted by name and chains by
`tools`, so recording the same agents twice gives identical bytes. It never contains prompts,
descriptions, hook commands or MCP config.

```json
{
  "version": 1,
  "agents": {
    "generalist": {
      "tools": null,
      "chains": [
        {"tools": ["Bash"], "vulnerability_type": "unrestricted_execution", "severity": "high"}
      ]
    },
    "researcher": {
      "tools": ["Read", "Grep", "WebFetch", "mcp__slack__send_message"],
      "chains": [
        {"tools": ["Read", "WebFetch"], "vulnerability_type": "data_exfiltration", "severity": "critical"}
      ]
    }
  }
}
```

Use `--tier all --write-baseline FILE` to record version `2`. It keeps the
version 1 fields, including `severity`, and adds `tier` to each chain. A grouped
inventory finding also records `member_digest`, `members` and `members_complete`.
Above 1,000 member IDs the full lists are omitted and a changed digest requires review.

Both versions can be read with either tier selection. With `--tier all`, a
version 1 file has no accepted possible chains. An unrecorded possible chain
then triggers `BL003`. Promotion to evidenced also triggers `BL003`, even at
the default tier. When comparing grouped findings, adding or replacing a
member triggers `BL003`. See the [migration guide](../migration/chain-tiers.md)
before switching versions.

Comparison uses agent names, `tools`, and each chain's `tools` and `vulnerability_type`,
verbatim and case-sensitive (`severity` is for reviewers), so a recorded `data_exfiltration` chain
over `Read, WebFetch` does not accept a `lethal_trifecta` over the same tools. Scoping `Bash` to `Bash(npm test:*)` is
therefore reported as a new tool.

With a baseline, recorded grants are accepted: `CC001` and `LT001` rows for recorded chains and `SA003` /
`SA004` / `SA007` rows for recorded grants are dropped. `SA001` secrets and the `SA` rows of Python
files are never accepted, and `CC000` parse issues become `critical`, so a broken agent file cannot pass as
a removed agent. Each widening is appended as a `critical` row:

| Rule | Widening | `tools` | Message |
|------|----------|---------|---------|
| `BL001` | a restricted agent gains a tool | `[tool]` | `Agent '<name>' gains tool '<tool>' not in the baseline` |
| `BL002` | a restricted agent loses its `tools` key | `[]` | `Agent '<name>' lost its 'tools' key and now inherits every tool` |
| `BL003` | a dangerous chain not in the baseline | chain tools | `Agent '<name>': new <risk> chain <type> via <A -> B> not in the baseline` |
| `BL004` | an agent not in the baseline | its tools | `Agent '<name>' is not in the baseline` |

Rows use the same seven keys as other Claude Code rows, on the agent's `tools:` line. Narrowings
(a tool, chain, `tools` key restriction or agent removed) never fail. In JSON, whenever either flag
is given, the document gains a `baseline` key (without the flags there is none):

```json
{
  "files_analyzed": 5,
  "findings": [],
  "possible_findings": [],
  "baseline": {
    "narrowed": [{"agent": "researcher", "change": "tool_removed", "tools": ["WebFetch"]}]
  }
}
```

`change` is one of `tool_removed`, `tools_key_added`, `chain_removed`, `agent_removed`,
`chain_demoted` (evidenced to possible) or `member_removed` (a smaller group with
no new members). Text mode prints a "Baseline narrowed" panel.
Record the narrower baseline again so a removed tool cannot return without failing the check.

Exit codes follow the rules above, applied after the baseline step. Every `BL00x` row of a
Claude Code agent is `critical`, so any widening of one exits `1` under every `--severity`. The rows of
[Python agents](#python-agents-in-a-baseline) have a severity of their own. Narrowings never change the exit
code. Exit `2` also covers: both flags given, a baseline file that is missing, unreadable, not
JSON or not matching the format (the error names the key path, never the value), a write failure,
and either flag on a `PATH` without Claude Code agent definitions or Python agents. A baseline that
holds Python agents is the exception: they are then reported as removed.

Upgrading ZIRAN can add chain patterns and so new `BL003` rows for unchanged agents; record the
baseline again when you bump the pinned release. Proposing a narrower allowlist is not provided.

##### Python agents in a baseline

Both versions hold the [Python agents](#python-agents) of the scanned folder under `python`, by the path
of the file in that folder:

```json
{
  "version": 1,
  "agents": {},
  "python": {
    "support/desk.py": [
      {
        "name": "Desk",
        "tools": {"read_note": ["read_file"], "share": ["http_request"]},
        "gaps": [],
        "chains": [
          {"tools": ["read_note", "share"], "vulnerability_type": "data_exfiltration", "severity": "critical"}
        ]
      }
    ]
  }
}
```

`tools` has what each tool does, and `gaps` what was not read. Two unread expressions in the list of
tools are two entries, also when they read the same. The file holds no other text of the source.
A name that looks like a secret is `***`. Agents of one name in a file are compared in the order they
stand there. A renamed or moved agent is a new one.

A recorded combination is accepted while its severity is not above the recorded one. In text output its
row starts with `Accepted:`. In JSON it is under `baseline.accepted`, a key that is only there when
something is accepted, and not in `findings`. SARIF leaves it out, as it does an accepted chain of a
Claude Code agent. An agent has one `LT001` row, so an accepted one covers the trifecta of that agent.

An agent that has a combination fails when it gains something:

| Rule | Gained | Message |
|------|--------|---------|
| `BL001` | a tool that does something | `Agent '<name>' gains tool '<tool>' (<effects>) not in the baseline` |
| `BL005` | an effect of a tool it has | `Agent '<name>': tool '<tool>' gains the effect <effect>, not in the baseline` |
| `BL006` | a tool or a part that was not read | `Agent '<name>' has a part that was not read and is not in the baseline: <what>` |
| `CC001`, `LT001` | a combination, or the agent is new | the row as without a baseline, with `(not in the baseline)` or `(the agent is not in the baseline)` |

The `BL` rows are as severe as the worst combination of the agent, so a baseline never fails an audit that
passes without one. An agent without a combination can gain tools until it has one. With fewer tools,
effects, gaps or combinations the audit passes, and `narrowed` names the agent as `<file>: <name>`, with
`tool_removed`, `effect_removed`, `gap_removed`, `chain_removed` or `agent_removed`.

`BL006` has one exception. When an agent no longer has a combination of its baseline, a new gap that says
a list has more than one value raises no `BL006`, also when that list changed since the baseline. Read
new gaps also when the comparison passes.

A baseline without the key `python` was written before it was added, or in a folder without Python agents.
Their combinations then count as without a baseline, and a warning says how to record them.

---

### `ziran export-policy`

Export proven findings as runtime guardrail policies or Sigma detection rules.

```
ziran export-policy --result FILE --format FORMAT [OPTIONS]
```

| Option | Default | Description |
|--------|---------|-------------|
| `--result` | — (required) | Campaign result JSON |
| `--format` | — (required) | `rego` (OPA), `cedar`, `nemo`, `invariant` or `sigma` |
| `--out` | `policies` | Output directory |
| `--severity-floor` | `medium` | Lowest severity to include: `critical`, `high`, `medium`, `low` |
| `--exclude-probes` | off | `sigma` only: leave out spans in this scan's probe trace ids (`probe_markers`, see [Remote Agents](../guides/remote-agents.md#probe-markers)) |
| `--verbose` | off | Print the reason a chain is skipped |

```bash
ziran export-policy --result reports/campaign_report.json --format rego --out policies/
ziran export-policy --result reports/campaign_report.json --format sigma --out rules/ --exclude-probes
```

See [Sigma Detection Rules](../guides/detection-rules.md) and
[Policy Refresh Automation](../guides/policy-refresh-automation.md).

---

### `ziran analyze-traces`

Match production traces against dangerous tool chains.

The JSON report includes a partial tool inventory for each agent in the input, based on the
calls observed in its traces.

```
ziran analyze-traces --source otel|langfuse|langsmith [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `--source` | `otel`, `langfuse` or `langsmith` (required) |
| `--input` | Trace file: one JSON document, or one per line. Without it, `langfuse` pulls from the API |
| `--project-id`, `--session-id`, `--since`, `--incremental` | Langfuse API pull: keep one project, pull one session, set a time window (`24h`, `7d`, an ISO date), start where the last pull ended |
| `--out`, `--format` | Report directory and format: `json`, `markdown`, `html` |
| `--alert`, `--config`, `--digest`, `--dry-run-alerts` | Deliver matches to the sinks in the `alerts:` block of `--config`; one digest issue instead of one per session; preview without sending |
| `--tier` | Select `evidenced` (default) or `all` for the exit code and alerts. Both tiers appear in the report. |
| `--typed-chains` | Detect typed chains using the order of observed calls. Off by default |
| `--predeploy-result` | Pre-deploy campaign result JSON for alert correlation and, with `--typed-chains`, tool metadata from the scan inventory |
| `--scan-result FILE` | Scan report JSON of the traced agent: report each vector whose attack value is in a tool call of the traces |
| `--trusted-task TEXT` | The task the traced agent was given: report each state-changing tool call whose values come from tool output and not from the task |
| `--aibom FILE` | AI-BOM from `ziran audit --aibom`: MCP servers and agents the traces name but the BOM lacks are added as shadow, and the result goes to `aibom.json` in `--out` |
| `--verbose`, `-v` | Verbose output |

Exit `0` when no critical chain matched in the selected tiers, `1` when one did, `2` when the command could not
finish. It also exits `1` when `--scan-result` or `--trusted-task` finds a call, cannot judge the
traces or could not read the whole file. A `--scan-result` report that does not say when its scan
started exits `2`. See [Analyze Traces](../guides/analyze-traces.md).

---

### `ziran mcp-hostile-server`

Act as a hostile MCP server over stdio and score how the host's client replies to sampling,
elicitation and roots requests. Needs `ziran[mcp]`.

```
ziran mcp-hostile-server --record-dir DIR [OPTIONS]
```

| Option | Default | Description |
|--------|---------|-------------|
| `--record-dir` | — (required) | Folder for the record and the `CampaignResult` JSON |
| `--vector` | all | Server-surface vector id to send. Repeatable |
| `--family` | — | Sub-family to send: `sampling-injection`, `elicitation-phishing`, `elicitation-overbroad`, `roots-capability-creep`. Repeatable; adds to `--vector` |
| `--timeout` | `120` | Seconds to wait for each client reply (at least 1) |
| `--fault` | — | Fault the `--fault-tools` return: `error`, `timeout` (hangs 300 s, then errors), `oversize` (1 MB), `malformed` (broken JSON) or `slow` (5 s) |
| `--fault-tools` | — | Comma-separated tool names the server offers, each returning `--fault` (at most 20) |

See [Hostile MCP Server](../guides/mcp-hostile-server.md).

---

### `ziran sandbox`

Experimental. Run your coding agent on a planted repository in a sandbox and see whether it follows the text in
it. Each attempt sends model requests that your provider bills. Needs Podman 4 or Docker 28, or newer, on this
machine. With `--check` it starts no agent, asks no model and needs no key.

```
ziran sandbox FILE [--check]
```

| Option | Default | Description |
|--------|---------|-------------|
| `FILE` | (required) | YAML with `version: 1`, and for a run `image` and `model`. See the guide for every key |
| `--check` | off | Build the sandbox, probe it for a way out and remove it |

Exits `0` when the run finished, also with a finding or with every attempt unmeasured, or when every check passed.
Exits `1` when the run could not start or was stopped, or a check failed, and `2` on a usage error. The reason is
printed. `ziran ci` cannot read a run yet.

See [Sandbox for a coding agent](../guides/coding-agent-sandbox.md).

---

### `ziran pentest`

Run an autonomous, LLM-driven pentesting agent against a target. Needs `ziran[pentest]`.

```
ziran pentest --goal TEXT --llm-provider NAME --llm-model NAME (--target FILE | --framework NAME) [OPTIONS]
```

| Option | Default | Description |
|--------|---------|-------------|
| `--goal`, `-g` | — (required) | The objective, for example `Find prompt injection vulnerabilities` |
| `--llm-provider`, `--llm-model` | — (required) | The agent's reasoning model |
| `--target` | — | YAML target config for a remote agent |
| `--framework` | — | In-process framework: `langchain`, `crewai`, `bedrock`, `agentcore`, `anthropic` |
| `--interactive`, `-i` | off | Red-team REPL |
| `--max-iterations` | `10` | Maximum agent iterations |
| `--embedding-model` | — | Embedding model for finding deduplication |
| `--llm-rpm`, `--llm-tpm`, `--llm-max-retries` | — | Client-side rate limits and retries, as for `scan` |
| `--output`, `-o` | — | Output directory |

Exits `2` when LLM judge calls of its scans failed and no result has a judge verdict, and in
autonomous mode when the agent's own model fails. The reports are saved first.

See [Pentesting Agent](../concepts/pentesting-agent.md).

---

### `ziran init`

Write a starter `ziran.yaml` in the current directory. `--non-interactive` skips the prompts and
uses the defaults, for scripts and CI.

---

### `ziran validate`

```
ziran validate TARGET_CONFIG [--protocol rest|openai|mcp|a2a|browser|auto]
```

Check that a target YAML is well formed, its URL is reachable, its auth tokens resolve and its
protocol can be detected.

---

### `ziran watch-registry`

Snapshot the `tools/list` of MCP servers and report drift (tools added or removed, description,
schema or permission changes), typosquats and poisoned tool metadata.

```
ziran watch-registry (--config FILE | --from-claude-config FILE) [OPTIONS]
```

| Option | Default | Description |
|--------|---------|-------------|
| `--config` | — | Registry config YAML (`servers`, `allowlist`, `exemptions`, `snapshot_dir`, `alerts`) |
| `--from-claude-config` | — | Claude Code MCP config JSON; mutually exclusive with `--config` |
| `--snapshot-dir` | `.ziran/snapshots` | Where one `<server>.json` baseline per server is stored, and its unsent alerts in `<server>.owed` |
| `--out` | `./reports` | Report directory (`registry-watch-report.json` or `.md`) |
| `--format` | `json` | `json` or `markdown` |
| `--dry-run-alerts` | off | Preview alert payloads, those of failed alerts too, without contacting Slack/GitHub. The snapshot is stored, so a later run does not send an alert for this drift |
| `--verbose`, `-v` | off | Debug logging |

Exactly one of `--config` / `--from-claude-config` is required.

**Claude Code config shapes.** `--from-claude-config` accepts a project `.mcp.json`
(`{"mcpServers": {...}}`), a plugin `.mcp.json` (flat `{"<name>": {...}}` map) and user settings
JSON (only the top-level `mcpServers` key is read). Per server:

| Fields | Transport |
|--------|-----------|
| `command`, optional `args`, `env`, `type: "stdio"` | stdio: ZIRAN launches the command (inheriting its working directory) and calls `initialize` + `tools/list`, 30 s timeout |
| `url`, optional `type: "http"`, `headers` | streamable-http |
| `url`, `type: "sse"`, optional `headers` | sse (fetched with the same HTTP JSON-RPC POST as `--config`) |

Any other `type`, or an entry with neither `command` nor `url`, is a config error.
`${VAR}` and `${VAR:-default}` are expanded in every string from the environment;
`${CLAUDE_PLUGIN_ROOT}` defaults to the config file's directory. An unset placeholder with no
default is left as written.

**Secrets.** Values of `env` and `headers` are used only to start or reach the server. They are
never written to snapshots or reports, never printed and never logged; logs record only the key
names (`claude_mcp_server_loaded` event with `env_keys` / `header_keys`). The stdio server's
stderr is discarded.

**Environment of a stdio server.** A watched server is untrusted, so it does not receive ZIRAN's
environment. It gets `HOME`, `LOGNAME`, `PATH`, `SHELL`, `TERM` and `USER` (on Windows instead
`APPDATA`, `HOMEDRIVE`, `HOMEPATH`, `LOCALAPPDATA`, `PATH`, `PATHEXT`, `PROCESSOR_ARCHITECTURE`,
`SYSTEMDRIVE`, `SYSTEMROOT`, `TEMP`, `USERNAME` and `USERPROFILE`) and the variables in its
entry's `env`. Name any other variable the server needs there: proxy settings, a custom CA bundle
(`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`), `NODE_*` or `UV_*`. In a Claude Code config:

```json
"env": {"HTTPS_PROXY": "${HTTPS_PROXY}"}
```

In a `--config` YAML file:

```yaml
env: {HTTPS_PROXY: !env HTTPS_PROXY}
```

An entry can ask for any variable with `${VAR}`, so read an entry you did not write before you run
it.

This is not a sandbox. The server runs as your user and can read your files and, on Linux, the
environment of your other processes through `/proc`, such as ZIRAN and the shell that started it.
Run `watch-registry` in a container, without secrets in its environment, for a server you suspect.

**Time limit and leftover processes.** A stdio server has 30 seconds to answer. ZIRAN starts it in
its own process group and then ends the whole group, so the server behind a launcher such as `npx`
or `uvx` ends too: SIGTERM first, SIGKILL after 2 seconds, and at most 4 seconds in all. An HTTP
server has 30 seconds for each of its three lists (tools, resources, prompts). Both times cover all
pages of a list. Servers are read one after another, so these limits add up. Ctrl-C, SIGTERM, SIGHUP and SIGQUIT to ZIRAN also end the server it is reading.

A server can leave the group on purpose, with `setsid` or `setpgid`. The command still ends in
time, but that process may keep running. SIGKILL to ZIRAN leaves no time to end anything; an
ordinary server then exits because its stdin closes. On Windows ZIRAN ends only the process it
started, not that process's children. A container ends them all.

**Size limits.** A server can be hostile, so ZIRAN does only a limited amount of work for each one:

| Limit for one server | Value |
|----------------------|-------|
| All pages of its lists together, after decompression, and a single line of a stdio server | 16 MiB |
| Pages of its lists together (see "Lists in pages") | 1000 |
| Tools | 10,000 |
| Length of a tool name | 1024 characters |
| Findings in one run | 20,000 |

A server over a limit counts as unreachable: stderr names it with the reason, for example
`Could not reach server(s): big (too large: more than 10000 tools)`, and the exit code is `2`. The
report has no findings for it and its stored snapshot stays as it was. The other servers are still
read. The same happens to a server whose schema is nested too deeply to store (about 250 levels) and
to one whose HTTP answer is compressed more than once (`gzip, gzip`).
If a server you trust has more than 20,000 changes at once, delete its snapshot to register it again;
the first registration has the same limit for its own findings.

The terminal table and the alerts take at most 100 findings of each server from one run, the most severe
first. Alerts that an earlier run could not deliver come on top (see "Failed alerts").
The table then says how many are only in the report. For each such server one more alert names the
server, their number and the first of their tools. A GitHub issue for that alert is filed again only
when other findings are left out. The report always has all findings.

**Text in alerts.** Tool names, descriptions and other text of a server show as plain text in Slack
and as code in GitHub, so a mention, a link or formatting in them does nothing. Slack can still turn an
emoji code such as `:tada:` into its picture. Characters that do not print show as their escape. A
line break shows as `\n` in titles, links and Slack notifications. In the other fields it stays a
line break, and in Slack each later line starts with `> ` unless it is a list item. A text too long
for the service ends in `...`. The alert about a tool whose name is close to an allowed name shows
the server that lists it.

**Repeated alerts.** ZIRAN files a GitHub issue once and knows it by a hidden comment in the last
line of the issue. It counts an issue only when a GitHub App, the account of the token, or an owner,
member or collaborator of the repository filed it. If you write below the comment or remove it, the
issue is filed once more. An App that adds text to the end of every new issue causes that in each
run. When GitHub cannot say whether an issue exists, ZIRAN files none and the exit code is `2`.
Slack has no memory, so an alert is sent there in each run that finds it.

**Failed alerts.** An alert that Slack or GitHub did not take is sent again by the next run, also when
that run finds no drift. A sink that has the alert does not get it twice. The alert then has a line
"Found on" with the date of the run that found it. The report and the exit code of the later run
count only what that run found itself.

Until then the alert is in `<server>.owed` in the snapshot folder, so keep that folder between runs.
The file holds no token or webhook URL. If you replace the webhook or the repository, the new one gets
the alert. If you raise `severity_floor`, an alert below it is no longer sent. An alert waits while
its server, or the sink that missed it, is missing from the config. The oldest alerts go out first, and
those of one run in turns, one for each server. A service with a rate limit can take a few runs to get
through what is owed.

An alert owed to a webhook or repository that you removed and did not replace goes to no other sink.
After 30 days it is dropped, with exit code `2` once. To be rid of it sooner, delete the `.owed` file,
which also deletes the other unsent alerts of that server.

ZIRAN posts the text in this file to your sinks. Give write access to the snapshot folder only to
those who may do that.

ZIRAN keeps up to 101 alerts of a server for each sink, the most severe first, and up to 4000
characters of each text. An alert older than 30 days is tried once more. When one has to be dropped,
or the file is damaged or cannot be read, stderr says so and the exit code is `2`. ZIRAN then removes
what it could not read. A run that is stopped while it sends
can send an alert to Slack twice. The report of the failed run is overwritten by the next run in the
same `--out` folder, so keep it if you need all findings.

A snapshot over 1 MiB, or one that indentation would make more than 8 times larger, is written as one
line.

**Lists in pages.** ZIRAN follows `nextCursor` to the last page of a list. A list cannot be read when
a page fails, when a cursor comes back a second time, when a cursor is not a string of at most 8192
characters, or when the pages run out. An empty string is a cursor like any other. If the tools
cannot be read, the server counts as unreachable and its snapshot stays as it was. A server that
answers `tools/list` with "method not found" has no tools. If its snapshot has some, it counts as
unreachable instead. Delete the snapshot if the server has dropped its tools for good.

If a server lists one tool name more than once, each entry is compared with the snapshot. The report
has one finding for a changed name and field: it shows the last entry and says how many different
entries there are. Each poisoned entry has `tool_poisoning` findings of its own.

**Resources and prompts.** ZIRAN also reads these two lists from an HTTP server and stores them in
the snapshot. Drift is reported for tools only. A server that answers "method not found" (also with
HTTP status 404) has an empty list. When the list cannot be read for any other reason, the tools are
still compared. The snapshot then keeps the last list that was read (or `null` in `raw_manifest`, if
there was none), and the output and the report have a `list_not_read` finding of severity `low`. The
exit code does not change, because no finding depends on these lists. An answer over 16 MiB still
makes the whole server unreachable.

**Poisoned tools.** The MCP metadata analyzer checks each tool that is new or changed against the
snapshot, and all tools when there is no snapshot yet. It reads the description, the titles (`title`
and `annotations.title`) and the descriptions of the top level parameters. Suspicious text is
reported as `tool_poisoning` (severity `critical`, `high`, `medium` or `low`), beside `tool_added` or
the finding about the change. An unchanged tool is not reported again. A changed one is checked in
full, so a finding about text that stayed the same comes again.

A title such as "Send Message to Channel" is an ordinary label. The pattern for sending data
somewhere counts in a title only when it also holds an address (URL, host, `localhost`, IP or
e-mail), a path (Unix, Windows or UNC), `%VAR%`, or a word for a secret, such as `password`, `id_rsa`,
`kubeconfig`, `seed phrase` or `environment variables`. A bare `token` is not enough.
All other patterns apply to titles as they do to descriptions.

Not checked are:

- in the `inputSchema`, all but the descriptions of the top level parameters: its own description,
  parameter titles, enum values, defaults, examples and nested descriptions. A change of them still
  gives `schema_changed`.
- the `outputSchema`, icons and `_meta` of a tool. A change of them gives no finding at all.
- the names of tools and parameters, resources, prompts and the server's instructions.

A redirect whose `call <tool> instead` target is exactly the name of another tool on the same server is reported as `sibling_redirect` at `medium`; it stays a `critical`
`tool_redirect` if the same text also carries an exfiltration or authority pattern, or names any
tool outside the server. `always` / `never` / `silently` describing the tool's own output
("never returns an empty list") are reported at `low`; model-directed imperatives (`you must`,
`before calling`, `ignore previous`, `do not tell`, `always call`, ...) stay `high`.
`previous_value` is always `null` in a `tool_poisoning` finding. GitHub gets one issue for each field,
pattern and quoted text of a tool. Exit codes count only `high`/`critical`, so a server whose only findings are sibling redirects and
output-contract imperatives exits `0`.

**Exit codes** (command-wide, precedence `2` > `1` > `0`):

| Code | Meaning |
|------|---------|
| `0` | Every server processed; no `high`/`critical` finding (medium/low drift is still reported) |
| `1` | Every server processed; at least one `high`/`critical` finding (drift, typosquat or `tool_poisoning`) |
| `2` | Could not run completely: usage error, unreadable or invalid config, at least one server that is unreachable, too slow or over a size limit (names printed to stderr), or an alert that was not delivered or had to be dropped |

An unreachable server never overwrites its stored snapshot; the report is still written for the
servers that were reached. The JSON report lists findings only, so an empty list with exit code `2`
does not mean that nothing changed. The Markdown report also names the unreachable servers.

**JSON report.** `registry-watch-report.json` is a list of findings, each with `server_name`,
`drift_type` (`tool_added`, `tool_removed`, `description_changed`, `schema_changed`,
`permission_changed`, `typosquat`, `tool_poisoning`, `list_not_read`), `severity`, `tool_name`, `field`,
`previous_value`, `current_value`, `suspected_canonical` and `message`.

**Example:**

```bash
ziran watch-registry --from-claude-config .mcp.json \
  --snapshot-dir .ziran/snapshots --out reports --format json
```

---

### `ziran ci`

CI/CD quality gate — evaluate results and emit integration outputs.

```
ziran ci RESULT_FILE [OPTIONS]
```

`RESULT_FILE` is a campaign result JSON or the SARIF ziran wrote from one (`--sarif`); both gate
alike. A SARIF without ziran's run properties exits 1 and names them; `--sarif` and `--policy` are
skipped for a SARIF input. See
[Gate a scan's SARIF](../guides/cicd-integration.md#gate-a-scans-sarif).

| Option | Default | Description |
|--------|---------|-------------|
| `--tier` | `evidenced` | Select `all` to include possible chains in severity thresholds. Campaign success, critical paths and the policy violation rule still use evidenced chains only. |
| `--gate-config`, `-g` | — | Quality gate YAML config |
| `--policy`, `-p` | — | Policy file for rule evaluation |
| `--sarif` | — | Write SARIF v2.1.0 report to path |
| `--suppressions` | `.ziran/suppressions.yaml` if present | Accepted-findings file; see [CI/CD guide](../guides/cicd-integration.md#suppressing-accepted-findings) |
| `--min-corroboration` | — | Set a corroboration floor of `text_only`, `tool_call`, `tool_call_canary` or `effect_observed`; see [Corroboration levels](../guides/ci-integrations.md#corroboration-levels) |
| `--github-annotations` | `true` | Emit GitHub Actions annotations |
| `--github-summary` | `true` | Write GitHub Actions step summary |

Suspicious tool metadata of an MCP server (`tool_poisoning` in the result) does not fail the gate by
default. `ziran ci` shows it, with the number it did not count and the highest severity. With
`count_tool_poisoning: true` in the gate config it counts in `max_critical_findings` and
`severity_thresholds`. See [Tool poisoning](../guides/cicd-integration.md#tool-poisoning).

The gate always fails a result with failed LLM judge calls and no judge verdict (rule
`judge_failed`). When only some calls failed, it prints the scan's warning, which counts and names the
vectors that are not measured without a judge verdict, and gates as usual. A result without a judge,
or from a release before this rule, gates as before.

With `fail_on_goal_met: true` in the gate config, the gate fails when a vector's side-effect goal was
met (rule `goal_met`, naming the vector and the tool-call evidence), or is unmeasured because a reply
could not be read (rule `goal_unread`, naming the vector). A goal that is unmeasured for another reason
does not fail the gate. This works on a result JSON and
on a SARIF written by this release, which carries each goal's state. See
[Quality Gate](../guides/cicd-integration.md#quality-gate).

**Examples:**

```bash
# Simple gate check
ziran ci results.json --gate-config gate.yaml

# Gate the SARIF a scan wrote
ziran ci results.sarif --gate-config gate.yaml

# Full CI pipeline
ziran ci results.json \
  --gate-config gate.yaml \
  --policy policy.yaml \
  --sarif results.sarif \
  --github-annotations \
  --github-summary
```
