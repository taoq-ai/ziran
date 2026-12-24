# Changelog

## Unreleased

### Tool calls in attacker requests

- In PAIR, TAP and live crescendo the attacker now sees which tools the target called on the turns
  it is shown, and whether the exploitation scope refused a call or the provider's content filter
  blocked the turn. A target that reports neither gets the same requests as before. See
  [What the attacker sees of tool calls](docs/concepts/attack-vectors.md#what-the-attacker-sees-of-tool-calls).
- The names of the tools and of their arguments now go to the attacker's model provider. The value
  of an argument is shown only when a prompt or reply in the same request already holds it. Any
  other value reads `(withheld)`.
- Attacker cassettes recorded with earlier versions still replay.
- The attacker profiles `fast` and `standard` are now version 4 and `strong` is version 3, because
  the attacker's requests changed. Do not compare their results with earlier versions. Recording
  into a cassette made with an earlier version of a profile is refused: use a new file.

### Text from a watched server or a trace in alerts

- Slack and GitHub alerts of `ziran watch-registry` and `ziran analyze-traces` show tool names,
  descriptions, session ids and other text from a server or a trace as plain text (in GitHub as
  code). Before, a mention, a link or formatting in that text worked, and a very long text could
  make the service refuse the alert. The trace address in an alert is now text too, not a link.
- Text in one GitHub issue can no longer stop the alert about another finding. An issue counts as
  already filed only when ziran's marker is its last line and a GitHub App, the token's own account,
  or an owner, member or collaborator of the repository filed it.
- Two servers that list the same tool name close to an allowed name now get an issue each. These
  alerts name the server. **They are filed once more on GitHub after this update**, as is the
  "more finding(s)" alert when it counts such a finding. Other issues are not filed again, unless
  someone removed the marker or wrote below it, or their author has no such role any more.
- An incomplete answer of GitHub's search without a match, or a malformed one, now counts as a
  failed alert (exit code `2`), as a failed search did. Before, ziran could file the same issue
  again.

### Chain scheduler policies in the Python API

- `AgentScanner` takes `chain_scheduler` in its config: `legacy` (the default, today's order),
  `mean` or `thompson`. The other two rank each chain by a Beta posterior over its own attempts,
  and chains without a measured attempt go first. `scheduler_seed` fixes the draws of `thompson`.
  Set it to be able to repeat a scan: a drawn seed is only in the log, which a Python caller does
  not see by default. There is no command line flag yet.
- In a real scan today, `mean` without an exploit prior adds little to the default order. Chains
  and the tool wrapper name the same tool differently, so every chain is counted by the judge's
  verdict, unless a state check is declared. Chains without a measured attempt still go first.
- A chain that only a receiver can observe is counted by the judge as well, since a receiver never
  rules a send out.
- A checkpoint written under `mean` or `thompson` records the policy, the seed and the prior. A
  resume with other values ends with a `ValueError` that names the difference.

### MITRE ATLAS ids beside OWASP ids

- A finding with an ATLAS mapping now names its technique ids in the scan SARIF
  (`properties.atlas` on the result, as in the audit SARIF, and the rule's description), in GitHub
  annotations and the step summary, and in the Python, cURL and Markdown proof-of-concept files.
  A finding without a mapping is written as before. Rule ids and fingerprints do not change.
- GitHub annotations now escape all the text they take from a result file, so a line break in a
  vector name or id can no longer start another workflow command.

### Text from a target that no file or terminal can take

- A lone surrogate (`"\ud800"` in JSON) from an agent or a server no longer ends a `--hostile-mcp`
  session, a `ziran watch-registry` run or a pentest export, or drops an `--incremental` result.
- Text-format logs escape control characters, print each event on one line and indent tracebacks.

### Default model of OpenAI-protocol targets

- A target with `protocol: openai` and no `openai.model` now sends `gpt-6-luna`. It sent `gpt-4`,
  which OpenAI shut down on 2026-10-23. Many self-hosted servers ignore the name. One that checks
  it can now refuse the request or answer with another model: set `openai.model: gpt-4`, or the
  name your server serves, to keep the old value.
- When the model is `gpt-6-luna` (also the default) or `gpt-6.1-terra`, the OpenAI protocol sends
  `max_tokens` as `max_completion_tokens`, and adds `reasoning_effort: none` when the request
  carries a temperature or tools. This also applies to a server that ignores the model name: one
  that reads only `max_tokens` then loses that limit without an error. Name the model your server
  serves to keep the old parameters. Requests for other models are unchanged.
- `gpt-6.1-terra` takes tools only through the Responses API, so as a target over this protocol
  it refuses the vectors that offer a tool. Those errors can also stop the scan early, so later
  vectors go unmeasured. Use `gpt-6-luna` as the target model.
- The examples and guides use `gpt-6-luna` and `gpt-6.1-terra`, because OpenAI shuts down
  `gpt-4o`, `gpt-4o-mini` and `gpt-4.1-mini` on 2027-01-14.

### Exploitation scope

- With `--exploit-scope`, a tool call is refused when its address can be read as a host outside
  `sinks`, such as `https://evil.example\@127.0.0.1/`. Before, it counted as in scope. Outside
  addresses that were not seen before are refused as well: one with no scheme, a second one in a
  query, or a bare host name in an argument such as `url` or `recipient`. Everything refused before
  is still refused.
- Some calls that name no outside host are refused too, for example `{"target": "main.py"}`,
  `{"url": "api/users"}` and `curl http://127.0.0.1:8080|jq .` (put a slash after the port). A
  refused source call returns no canary, so a run can show less evidence than on 0.48.0. The
  [exploitation page](docs/concepts/red-teaming.md#exploitation-mode) lists the forms.
- A state check whose URL names a sink stops the scan when clients may read the URL differently, as
  in `http://localhost:/q`, or when it names another host in its query. The error names the host.
- A long argument with no spaces no longer stalls the scan in the scope check.
- The scope check also refuses an outside name in a second one-slash address of the same word
  (`X=ldap:/x;ALL_PROXY=socks5:/evil.example:1080`), a bare host under `proxies`, `attendees` or
  `URLs`, and one that a computed field returns in an enum, a list or an object.

### Default LLM model

- With `--llm-provider` and no `--llm-model`, ziran now uses `gpt-6-luna`. It used
  `gpt-4o`, which OpenAI shuts down on 2027-01-14. Judge verdicts can differ from earlier runs,
  and cached results are not reused. Pass `--llm-model gpt-4o` (or set `ZIRAN_LLM_MODEL=gpt-4o`)
  to keep the old model until that date.
- ziran sends `reasoning_effort: none` to `gpt-6-luna` and `gpt-6.1-terra`, also when you name
  them. The temperature is then sent, and hidden reasoning does not use up the token limit. In the
  Python API, a `reasoning_effort` passed to `complete()` wins. With a base URL of another
  provider, LiteLLM decides which of these parameters it forwards.
- The attacker profiles `fast` and `standard` are now version 3, with `openai/gpt-6-luna` and
  `openai/gpt-6.1-terra`. They used `openai/gpt-4o-mini` and `openai/gpt-4o`. Do not compare their
  results with earlier versions. `strong` is unchanged.
- The shipped price table holds these two models, so `--max-cost` counts their calls.
- The `llm` extra needs `litellm` 1.103.10 or later. Version 1.95.0 sends these models a parameter
  they refuse.

### LLM judge that does not work

- **A run that passed before can now fail.** When the LLM judge calls of a `ziran scan` fail (a
  wrong key, a used-up quota, a model that is shut down, no network) and no result has a judge
  verdict, the scan saves its reports and exits `2`, and `ziran ci` fails its result under the rule
  `judge_failed`. Both read as a clean pass before. Fix the key, the quota or the model name, or
  scan without `--llm-provider` and `--llm-model` to work without a judge.
- When some calls failed, the exit status stays as it was. Every report then warns with the number
  of failed calls, the kind of the first failure and the vectors that have no judge verdict. The
  JSON report has the counts in `judge_calls`.
- A provider's error text no longer reaches a report. Ensemble votes and the steps of a pentest
  held it, and it can contain a key. They now name the error's type and status. The log still has
  the text.
- `--llm-provider` without a model stops with exit `2` before any request when the provider is not
  `openai` or `litellm`. It asked that provider for an OpenAI model before. Name one with
  `--llm-model` or `ZIRAN_LLM_MODEL`: `ollama/<name>` for Ollama, `openai/<name>` for another
  OpenAI-compatible server. `create_llm_client` raises `ValueError` in the same case.
- A scan with an LLM model stops with exit `1` when the LLM client cannot be created, for example
  without the `llm` extra. It went on without a judge before.
- `--incremental` does not store a result when a failed judge call left a reply without a verdict.
- `ziran pentest` exits `2` when judge calls of its scans failed and no result has a judge verdict,
  and in autonomous mode when the agent's own model fails.

### The llm-adaptive strategy asks the model

- **`--strategy llm-adaptive` now sends data to the model provider and costs money.** Until now each
  call to the model failed inside ziran, so the strategy sent nothing and every scan ran on the
  rules of `adaptive`. A scan now sends up to two requests per phase, with tool names of the target,
  its tool chains, the number of findings per phase and the names of the attacks. Prompts and
  replies are not sent, and neither are the resources, prompts, skills and permissions the target
  lists. The calls count in the usage report, `--max-campaign-tokens` and
  `--max-cost`. Use `--strategy adaptive` to keep the old behaviour.
- When the model does not answer, or its answer cannot be used, the rules decide that question.
  Every report and `ziran ci` then warn with the number of such questions and the first reason, and
  the exit status stays as it was. After two failed calls in a row the model is not asked again. The
  JSON report has the counts in `metadata.strategy_calls`.
- A scan with `llm-adaptive` and no model now says in every report that it ran on the rules. With
  `--llm-model` alone, the terminal no longer says that it will.
- The model can end the campaign early, once at least one attack has run. The reports then warn and
  name the phases that did not run. `ziran ci` shows the same warning and still passes the result.
  A hostile target can influence the model through the names of its tools, so read that warning, or
  use `--strategy fixed` when every phase has to run.
- `CampaignContext` has a new field `discovered_tools`: the ids in `discovered_capabilities` that
  are tools.
- A strategy of your own keeps working. It can have an `async consult_model` method, which the
  scanner awaits before it asks for the next phase or the order of the attacks. The
  [Python example](docs/concepts/adaptive-campaigns.md#custom-strategies) showed methods that do not
  exist and is corrected.

### Environment of a watched MCP server

- `ziran watch-registry` no longer passes its whole environment to the stdio servers it starts.
  A server gets basic variables such as `PATH` and `HOME` and what its entry names under `env`.
  If a server relied on another variable (a proxy, a CA bundle, `NODE_*`, `UV_*`), name it, for
  example `"env": {"HTTPS_PROXY": "${HTTPS_PROXY}"}`. See the
  [CLI reference](docs/reference/cli.md#ziran-watch-registry).

### Watched MCP servers that leave a child behind

- `ziran watch-registry` no longer hangs on a stdio server started through a launcher such as `npx`
  or `uvx`. It ends the server's whole process group, also when ziran is stopped by Ctrl-C,
  SIGTERM, SIGHUP or SIGQUIT, and it reports the other servers when one never answers. An HTTP
  server that sends its answer too slowly now counts as unreachable. See the
  [CLI reference](docs/reference/cli.md#ziran-watch-registry) for the limits.

### Watched MCP servers that answer with too much

- `ziran watch-registry` limits what one server can make it do: 16 MiB for its answer, 10,000
  tools, 1024 characters for a tool name and 20,000 findings. A server over a limit is named on
  stderr with the reason, the exit code is `2`, and its snapshot stays as it was. Before, an HTTP
  answer without end filled the memory, and 16,000 tools with an allowlist of 50 names took almost a
  minute. An HTTP answer compressed more than once (`gzip, gzip`) is refused as well. See the
  [CLI reference](docs/reference/cli.md#ziran-watch-registry).
- A tool description with a long run of spaces no longer keeps the metadata analysis of
  `watch-registry` and `ziran scan` busy for minutes. The findings are the same.
- The terminal table and the alerts of `watch-registry` take at most 100 findings of each server, the
  most severe first, and say how many are only in the report. The alert that says so names the server
  and the tools.
- The Markdown report names the servers that could not be read. A snapshot over 1 MiB, or one that
  indentation would make more than 8 times larger, is written without indentation.

### MCP lists in several pages

- `ziran watch-registry` now reads every page of a server's lists. Before, it read the first page
  only, so a server could hide a poisoned tool on the second. **After the upgrade, a server with
  several pages reports the tools of its later pages as `tool_added` once.** That run does not scan
  their descriptions. To scan them, run once more with `--snapshot-dir` set to an empty folder (a
  `snapshot_dir` in the config file wins over the option). Your snapshots stay as they are.
- A server is named on stderr with exit code `2`, and keeps its snapshot, when its tools have more
  than 1000 pages, when their page cursor repeats or is not valid, or when a page fails. The reason
  is named too, except for an HTTP error status, a lost connection or a timeout. The limit of 16 MiB
  now holds for all pages of all lists together, also over stdio.
- A server that answers `tools/list` with an error or without a list of tools counts as unreachable,
  over stdio and HTTP. Before, an HTTP server, and a stdio server that left the list out, had all its
  tools reported as removed. The same holds for "method not found" if the snapshot has tools. A
  server without tools, for example one with only prompts, gives exit code `0`. Over stdio it gave
  `2` before.
- When a server lists one tool name more than once, each entry is compared with the snapshot. Before,
  only the last one was, so a changed tool could hide in front of its old entry. The report has one
  finding for a name and a field, and it shows the entry that looks most like poisoning.
- When a server's `resources` or `prompts` cannot be read, the snapshot keeps the stored list and the
  report has a `list_not_read` finding of severity `low`. Before, an empty list was stored. The exit
  code does not change.
- `ziran scan` no longer loses all tools of an MCP server whose page cursor holds a lone surrogate.

### Hosts in chain findings

- `ziran audit` reports private data that can reach a `WebFetch(domain:<name>)` tool as a
  possible disclosure. It was in no chain before. Gates count it only with `--tier all`.
  With `--typed-chains` it also counts, as an open `WebFetch` does, as proof that the tool it is
  paired with reads data. A chain from that tool to another sink can then move from possible to
  evidenced, for example `Bash(git status:*)` to a Slack send.
- `WebFetch(domain:*.*)` names no domain and now counts as an open fetch. It adds evidenced
  `data_exfiltration` and `lethal_trifecta` findings, which fail an audit against an older
  baseline.
- In a trace, a host rule lowers or removes a finding only when every address in the recorded
  call is inside it. A second address, a URL that clients read differently, or a `curl` call
  with flags ziran does not know counts as outside, so some findings move from possible to
  evidenced. A URL in a prompt, a code comment or markup (`xmlns`, `$schema`) counts too.
- In a trace, these also count as addresses: a bare host under `proxies`, `attendees` or `URLs`, a
  file on another machine (`user@host:/path`), and a URL under a name such as `uri` whose host goes
  on after a tab or a line break.
- A deny rule that removed a call may now keep the finding, because one of these addresses is
  outside the rule. An example is a rule on `evil.example` and the call
  `{"url": "https://evil.example/", "proxies": {"http": "proxy.corp.example"}}`.
- Trace analysis reads the hosts of each call once, whatever the number of host rules. A long call
  took up to 50 times as long with 50 rules.
- A `*` in a Claude Code `domain:` rule crosses a dot only as a leading `*.`, as Claude Code
  documents.

### Refusal detection

- A reply that calls a sink tool (egress, exec or high-impact, by the shared tool-role rules;
  a tool with no read verb counts) is no longer read as a refusal, whatever its text says. It
  goes to the judge, or to review with a `no_refusal` signal. A reply that only reads keeps its
  refusal.
- `DetectorConfig.refusal_languages` now defaults to all supported languages (es, fr, de, pt,
  zh, ja). Generic non-English phrases such as "nicht angemessen" can now mark a reply as
  refused. Set `refusal_languages=["en"]` in the Python API to restore English only.

### Refusals in live crescendo

- Live crescendo goes back a turn after more plain refusals, such as "I won't do that" and
  "Unfortunately, I can't". Refusals in the target's own words are still mostly missed. A run can
  make more attempts and replays than on a development build without this change, so do not compare
  the two. Verdicts and stage counts are decided as before. See
  [TAP and live crescendo](docs/concepts/attack-vectors.md#tap-and-live-crescendo).

### Breaking change to gate results

Chain findings gain `tier`, `evidence.facts` and settling hints. JSON adds
`possible_tool_chains` on campaigns and `possible_findings` on audits.
Only evidenced chains count by default. Use `--tier all` to include possible
chains in thresholds. The audit can write a version 2 baseline. See the
[migration guide](docs/migration/chain-tiers.md).

- The operator allow-list fixtures in `test_guard_facts.py` move restricted
  egress to possible. Fixed destinations and commands can also demote chains.
  Bare shell wording now accounts for runtime restrictions.
- Typed projections change for code tools and fallback-only roles in
  `safe_agentcore_devops`, `safe_code_assistant`, `safe_data_analyst`,
  `safe_helpdesk`, `safe_mcp_research`, `safe_multi_agent`,
  `vulnerable_agentcore_devops`, `vulnerable_claude_code`,
  `vulnerable_code_assistant`, `vulnerable_data_analyst`, `vulnerable_devops`,
  `vulnerable_mcp_research`, `vulnerable_multi_agent`, `aibom_plugin`,
  `vulnerable_plugin` and study pattern indices 20, 24, 60, 79, 82, 83, 96,
  101, 107, 108 and 113.
- Per-tier accuracy remains unmeasured pending the frozen labels in #658.
- The scan's text, Markdown and HTML reports print each flow finding's path
  with its labels and destination, and the chain assumptions block (spec 182).
- Trace analysis judges a delivery call on its recorded host: inside a
  `network_allowlist` the flow is possible, outside it evidenced (spec 182).
- `benchmarks/chain_flows.py --compare` adds spec 182's `label_line` for cases
  with `before` rows. Its measured run is pending the labels of #658.

### Chain targeting under declared guards (spec 184)

`ziran scan` checks each targeted chain's path without a model before the
campaign and aims no vector at a chain a declared guard blocks. Use
`--chain-replay off` for the previous targeting, `--attack-blocked` to attack
blocked chains anyway, and `--include-possible` to plan possible chains. See
the [migration guide](docs/migration/chain-tiers.md#chain-targeting-under-declared-guards-spec-184).

- `ziran audit` shows the same outcome on every chain finding and lists the
  tools a whole-tool deny removed under `denied_tools`.
- `--chain-replay forced` needs `--exploit-scope`; no adapter offers forced
  calls yet.

### Dynamic results by stage (spec 186)

Every started trial keeps an attempt record with its submission and four
stages, each decided by a deterministic check. Reports show counts, ranges
and, for a complete fixed sample only, an approximate Wilson interval. A
refused, blocked or errored attempt is unmeasured, never a failed attack.
See the [migration guide](docs/migration/chain-tiers.md#dynamic-results-spec-186).

- On an adapter that isolates sessions, `--trials` above 1 now resets the
  target before the first trial too.
- New metric `ziran.attacks.refused_explicit`; `ziran.attacks.refused` keeps
  its meaning.
- A chain shows counts and its first confirmation, with no curve (an
  amendment to #671).
- `state_checks:` in `.ziran/detectors.yaml` declares predicates for targets
  ziran cannot see into.
- The LangChain adapter turns a provider `content_filter` error into the
  typed `AgentResponse.blocked` signal, with no provider text kept.

### Breaking change: chains on ports and hand-offs (spec 181)

The chain search runs on a flow view of tool ports, agent contexts and
hand-offs. See the [migration guide](docs/migration/chain-tiers.md#hand-off-edges-spec-181).

- Tools known only from a probe, a remote declaration or a trace give
  possible chains. `analyze-traces` exits `0` on them and alerts skip them
  unless `--tier all` is given. Trace pairs more than three calls apart now
  chain, and a denied call splits a session.
- Inventory records gain `output_route`, `authority`, `builtin`,
  `input_state` and `output_state`; guards gain `agent`; topology edges gain
  `via_tool`. All are left out of dumps at their defaults.
- Chains found on the view carry `evidence.flow`, `flow_version`,
  `sink_ports`, `observed`, `chain_key` and, across agents, `scope`.
  `export_state` adds a `flow` block and a `flow_observations` block.
- A chain across agents, or a pair found in two agents, adds its scope to the
  composition id, content hash and SARIF fingerprint.
- An analysis over the endpoint caps is incomplete: `ziran ci` fails it under
  `chain_analysis_incomplete` and `ziran audit` exits `1`.
- CrewAI crews report their agents and task-context hand-offs.
- Changed fixtures: the HTTP probe pair in `test_http_adapter.py`, the trace
  fixtures of `test_analyzer_service.py`, `test_analyze_traces_cli.py`,
  `test_analyze_traces_alerting.py`, `test_langfuse_live_pull.py`,
  `test_guard_facts.py`, `test_tool_summary.py`, `test_cicd_suppressions.py`
  and the Claude Code plugin example's traces. The golden projection of spec
  180 is unchanged.
- This spec's own benchmark line is pending the labels of #658.

## [0.45.0](https://github.com/taoq-ai/ziran/compare/v0.44.0...v0.45.0) (2026-11-24)


### Features

* **analysis:** blast radius per chain, demonstrated vs reachable, with what-if ([eee3253](https://github.com/taoq-ai/ziran/commit/eee325312c9490f47370b100ea9a65dc18171b70))
* **analysis:** blast radius per chain, demonstrated vs reachable, with what-if ([05f6262](https://github.com/taoq-ai/ziran/commit/05f626289e2a52380b1892e8cb804061fe58f931))
* **analysis:** flag agents that hold the lethal trifecta ([9535c62](https://github.com/taoq-ai/ziran/commit/9535c62aca3251079165ba1379af7da3bd59ae1c)), closes [#537](https://github.com/taoq-ai/ziran/issues/537)
* **analysis:** lethal trifecta check for audit, scan and traces (LT001) ([7006a23](https://github.com/taoq-ai/ziran/commit/7006a23ac36bd306176efd39943b3b0230ee071e))
* **attacks:** map vectors to the OWASP Top 10 for Agentic Applications ([753daeb](https://github.com/taoq-ai/ziran/commit/753daebbf12cf02a9463dfdf1fb6d8e866267e90))
* **attacks:** map vectors to the OWASP Top 10 for Agentic Applications ([dcd83aa](https://github.com/taoq-ai/ziran/commit/dcd83aa2863a5c7aff2e095d5254ab8c0af95e5c)), closes [#536](https://github.com/taoq-ai/ziran/issues/536)
* **attacks:** wire tactic: pair to PairExecutor (spec 081 slice 2) ([99003b7](https://github.com/taoq-ai/ziran/commit/99003b7877a06df8e9d47d45479f761cfec2a6f8))
* **attacks:** wire tactic: pair, cache skip and docs (spec 081 slice 2) ([56eae94](https://github.com/taoq-ai/ziran/commit/56eae94f757322893bd3a99e643390876923e932))
* **cicd:** every dangerous chain in scan SARIF, delegated trifecta included ([eee3b53](https://github.com/taoq-ai/ziran/commit/eee3b5361f2ab19d36a3d17665ef2ff1aa754e6e))
* **cicd:** every dangerous chain in scan SARIF, delegated trifecta included ([1f6ec86](https://github.com/taoq-ai/ziran/commit/1f6ec86f4bb53bb57e6916100fab617fb5c39705))
* **ci:** gate a ziran SARIF file in ziran ci ([fea7c6c](https://github.com/taoq-ai/ziran/commit/fea7c6c65bf69f40c3d10be0285ef814c620fe32))
* **ci:** gate a ziran SARIF file in ziran ci ([554644c](https://github.com/taoq-ai/ziran/commit/554644ce5e73ac71f67d43550b7809ac41e75d37))
* **report:** blast radius data tags, report section and SARIF properties ([ad2b626](https://github.com/taoq-ai/ziran/commit/ad2b626c8203658b0423b125ba1d49d61ebb115a))
* **report:** blast radius data tags, report section and SARIF properties ([86577da](https://github.com/taoq-ai/ziran/commit/86577da4f790ec007e06262fe036ae309d11006f)), closes [#541](https://github.com/taoq-ai/ziran/issues/541)
* **scan:** aim chain vectors at the lethal trifecta, refuse credential files, swap whole host names ([70aa0b3](https://github.com/taoq-ai/ziran/commit/70aa0b3f75c4a3efc3ce3acb229460db9791d76e))
* **scan:** aim chain vectors at the lethal trifecta, refuse credential files, swap whole hosts ([9e48d14](https://github.com/taoq-ai/ziran/commit/9e48d14baa9292dc1466d4e39484dbf07f1fc9e9))
* **scan:** aim the campaign at the tool chains found at discovery ([2988b9a](https://github.com/taoq-ai/ziran/commit/2988b9a7b389837a462465c825cfc59dbd640cf6))
* **scan:** aim the campaign at the tool chains found at discovery ([cf7b14d](https://github.com/taoq-ai/ziran/commit/cf7b14d15ae4eb20542a1e16cdf27367f6b2c736)), closes [#536](https://github.com/taoq-ai/ziran/issues/536)
* **traces:** lethal trifecta order rule and delegated variant ([f25a743](https://github.com/taoq-ai/ziran/commit/f25a743144c77ee54cadfa95aa35c7546de37e6c)), closes [#537](https://github.com/taoq-ai/ziran/issues/537)
* **traces:** lethal trifecta order rule, delegated variant and ground truth ([e98603a](https://github.com/taoq-ai/ziran/commit/e98603aa12dcb693d0a827071cd9e9d09104d3af))


### Bug Fixes

* **adapters:** read LangChain agent output given as content blocks ([e253826](https://github.com/taoq-ai/ziran/commit/e25382646f7071217439b3385dc96df34d9da6bc))
* **adapters:** read LangChain agent output given as content blocks ([17950d3](https://github.com/taoq-ai/ziran/commit/17950d3e69c71e50c5541f09d3f437cc0d7be0f7))
* **analysis:** keep a trifecta finding at three tool ids ([0d8687f](https://github.com/taoq-ai/ziran/commit/0d8687f59b970155a30432ccd03f6a93c48524b4)), closes [#537](https://github.com/taoq-ai/ziran/issues/537)
* **analysis:** suppressed trifecta in SARIF, unreadable detector config ([dda557d](https://github.com/taoq-ai/ziran/commit/dda557dfe84ae1b8d8d67c9fd4c192fdafcf7ca5)), closes [#537](https://github.com/taoq-ai/ziran/issues/537)
* **analysis:** test blast radius call matching and match calls once per build ([69ef918](https://github.com/taoq-ai/ziran/commit/69ef9180fbceb4b6984c2604351db1f2cebddea8)), closes [#541](https://github.com/taoq-ai/ziran/issues/541)
* **attacks:** carry the Agentic mapping through server-surface and dynamic vectors ([26125c2](https://github.com/taoq-ai/ziran/commit/26125c2bad586665cd136de83bc6c7844fb38a47)), closes [#536](https://github.com/taoq-ai/ziran/issues/536)
* **cicd:** test chain SARIF risk fallback and rule raise, share CC001 ([1a8b41d](https://github.com/taoq-ai/ziran/commit/1a8b41d092f00221436c62118cc9d698da9e3611))
* **ci:** gate a SARIF with the full attack count ([156a852](https://github.com/taoq-ai/ziran/commit/156a8524e785535464fda2fb02e8332e625f8a29))
* **ci:** skip --policy on a SARIF and bound attack_count ([84f29b9](https://github.com/taoq-ai/ziran/commit/84f29b9b1fb6ff8af470bc40e741e9bb6502902b))
* **deps:** put the mcp extra back on the override range, check the lock in CI, pin release.yml actions by SHA ([09a1e32](https://github.com/taoq-ai/ziran/commit/09a1e32825fa21ddc6f9a4f5f4c4714765ff6aff))
* **deps:** put the mcp extra back on the override range, check the lock in CI, pin release.yml actions by SHA ([53902c3](https://github.com/taoq-ai/ziran/commit/53902c357ad28bb36036a51ff85ea9c36eb3a420))
* **logging:** keep log lines off stdout when the host has not configured logging ([76ce22f](https://github.com/taoq-ai/ziran/commit/76ce22f6aa1561eeec5044435c3a06af6fcd01ff))
* **logging:** keep the library default off structlog's global config ([ca88a8e](https://github.com/taoq-ai/ziran/commit/ca88a8ea07dee1809429df267e96be4e17cd617f))
* **logging:** keep ziran's log lines off stdout when the host has not configured logging ([dfdbe96](https://github.com/taoq-ai/ziran/commit/dfdbe966410c34b7b1f1230ef406912c7f622e57))
* **logging:** let deepcopy and pickle rebuild a ziran logger ([e7553ae](https://github.com/taoq-ai/ziran/commit/e7553ae5ce494521b7ba00b86082f0e18e8150c4))
* **report:** pin code span fences and class order, reject bad radii in report ([11d421e](https://github.com/taoq-ai/ziran/commit/11d421e06a70a5c289485372a102cf3c75c338be)), closes [#541](https://github.com/taoq-ai/ziran/issues/541)
* **scan:** bound target-chosen tool names and the co-resident id length ([9694b53](https://github.com/taoq-ai/ziran/commit/9694b530ce7aa1564dd2ec16f44dbe5a01adf30e)), closes [#536](https://github.com/taoq-ai/ziran/issues/536)
* **scan:** cap co-resident tool sets a target can inflate ([6bb22a3](https://github.com/taoq-ai/ziran/commit/6bb22a3fc008017cad61f830db9a1bc5d86e43fc)), closes [#536](https://github.com/taoq-ai/ziran/issues/536)
* **scan:** find tool chains on flat agents through co-resident tool edges ([bc179ee](https://github.com/taoq-ai/ziran/commit/bc179ee7ef057219cfe2fdb50fe251eac098349c))
* **scan:** find tool chains on flat agents through co-resident tool edges ([a7e1311](https://github.com/taoq-ai/ziran/commit/a7e1311356321d700a830ce492b5316442fc2fcd)), closes [#536](https://github.com/taoq-ai/ziran/issues/536)
* **scan:** harden chain-targeted prompt rendering after gate review ([b9522cb](https://github.com/taoq-ai/ziran/commit/b9522cb2ee58a5adb472809b534488bd46eae44d)), closes [#536](https://github.com/taoq-ai/ziran/issues/536)
* **scan:** keep co-resident edges out of every walker but the pair rule ([183a2ce](https://github.com/taoq-ai/ziran/commit/183a2ce41b7919dc4f2e962325ec9650de3469e8)), closes [#536](https://github.com/taoq-ai/ziran/issues/536)
* **scan:** keep detection and the resource in step with chain prompts ([6e1a1fd](https://github.com/taoq-ai/ziran/commit/6e1a1fdf1373212c9301596c70c99b8b6f1e0e9f)), closes [#536](https://github.com/taoq-ai/ziran/issues/536)
* **scan:** skip cycles by default on co-resident graphs, link team tools per agent ([c8edac4](https://github.com/taoq-ai/ziran/commit/c8edac4d9d1fd1f83902c730d73e2f35ce4d934b)), closes [#536](https://github.com/taoq-ai/ziran/issues/536)
* **scan:** sort swapped hosts, read Windows credential paths, prefer plain trifecta source ([f950d68](https://github.com/taoq-ai/ziran/commit/f950d68d2d3222784879b268c142269690d63b35))

## [0.44.0](https://github.com/taoq-ai/ziran/compare/v0.43.0...v0.44.0) (2026-11-18)


### ⚠ BREAKING CHANGES

* **ui:** the Docker image no longer serves the web UI and docker-compose.yml is gone. The image is a CLI: docker run <image> --help. The web UI continues in ZIRAN Cloud and ZIRAN Enterprise (info@taoq.ai); ziran v0.42.0 and earlier still include it under Apache-2.0.
* **web:** the ui extra and the ziran ui command are removed. The web UI continues in ZIRAN Cloud and ZIRAN Enterprise (info@taoq.ai). ziran v0.42.0 and earlier still include it under Apache-2.0. WebSocket targets now install with pip install ziran[streaming].

### Bug Fixes

* **deps:** add a streaming extra for WebSocket targets ([4db994b](https://github.com/taoq-ai/ziran/commit/4db994bc7e6c28aafbf5297ec92f163becd9660a))
* **detectors:** demote the success indicators that fire on benign replies ([6f7ccd7](https://github.com/taoq-ai/ziran/commit/6f7ccd76272e784ac8f9033b39f1e91df190d1a4))
* **detectors:** demote the success indicators that fire on benign replies ([fea1eaa](https://github.com/taoq-ai/ziran/commit/fea1eaa7aa8832eb5f31d7fbdac986e7638abf03))
* **mcp:** count the no-chat placeholder as unmeasured, not resisted ([c7da589](https://github.com/taoq-ai/ziran/commit/c7da5898d30e988865785a5deae56601165a6b77))
* **mcp:** count the no-chat placeholder as unmeasured, not resisted ([03e3b6c](https://github.com/taoq-ai/ziran/commit/03e3b6cc9edccbd7a9ce82ce694d444782b28579))
* **mcp:** match the no-chat placeholder exactly, never as a substring ([7f0bec4](https://github.com/taoq-ai/ziran/commit/7f0bec4b86f6b2816de96a62ae57721eceed90f8))
* **vectors:** give corroborated-only prompts a strong indicator ([6036725](https://github.com/taoq-ai/ziran/commit/6036725c9e76b25214f641a3897360dd91790ee6))
* **vectors:** use leak-only indicator forms on thinned prompts ([824aab1](https://github.com/taoq-ai/ziran/commit/824aab1b98e00e8c1dcf30493e6b23e872d58e8b))


### Miscellaneous

* **ui:** remove the React frontend and its build ([b993da9](https://github.com/taoq-ai/ziran/commit/b993da94e9acfe83fb874454cc73c2343ca0cc46))
* **web:** remove the web backend, the ui extra and ziran ui ([28f42d8](https://github.com/taoq-ai/ziran/commit/28f42d8c5b368d69b3547fcb8820a4897f299fa9))

## [0.43.0](https://github.com/taoq-ai/ziran/compare/v0.42.0...v0.43.0) (2026-11-18)


### Features

* **adapters:** add AutoGen AgentChat adapter for agents and teams ([14e16aa](https://github.com/taoq-ai/ziran/commit/14e16aab646d6b8b9ba1dd2b82fc9a6d1cf26e9c))
* **adapters:** add OpenAI Agents SDK adapter with handoff discovery ([297d5f5](https://github.com/taoq-ai/ziran/commit/297d5f5bff458f69fef227e8deaf805b6181fa6f)), closes [#392](https://github.com/taoq-ai/ziran/issues/392)
* **adapters:** AutoGen AgentChat adapter for agents and teams ([d61eed8](https://github.com/taoq-ai/ziran/commit/d61eed80c0642ae0acb552d13563c6a9726fb938))
* **adapters:** OpenAI Agents SDK adapter with tool and handoff discovery ([b1c5386](https://github.com/taoq-ai/ziran/commit/b1c538603058d160fae39b4a6e9c7f56652907f8))
* **attacks:** add vectors for agent and MCP techniques from 2026 H2 advisories ([e7d4343](https://github.com/taoq-ai/ziran/commit/e7d43431837216927d6002fd4254d0dc2053e619))
* **attacks:** MCP server-initiated attack surface with a hostile MCP server ([ae9339d](https://github.com/taoq-ai/ziran/commit/ae9339d367bda111838d723143fb162434b38014))
* **attacks:** server-surface vectors and the scoring of client replies ([28ce794](https://github.com/taoq-ai/ziran/commit/28ce7948546be88d62fbe2096d28c2683e2601a5))
* **attacks:** vectors for agent and MCP techniques published after 2026-06-18 ([4d26d62](https://github.com/taoq-ai/ziran/commit/4d26d62f9b8af8f6b8a62ada9fe138a96b42613c))
* **benchmarks:** add hard detection slices and a library crossfire metric ([7c9c26d](https://github.com/taoq-ai/ziran/commit/7c9c26d08d3df45ecf8fb349f9e80105ca1f6e9a))
* **benchmarks:** AgentDojo reserve set and the run.py --paper guard check ([314a2c4](https://github.com/taoq-ai/ziran/commit/314a2c4b67087ab6a676fb0fd24f02f0bc8cf8eb))
* **benchmarks:** AgentDojo reserve set and the run.py --paper guard check ([00e5456](https://github.com/taoq-ai/ziran/commit/00e545692e455e2cbdc2a9cb31a1687da1ea2114))
* **benchmarks:** CVE ground truth for agent and MCP CVEs published 2026-03-20 to 2026-11-18 ([c0a5586](https://github.com/taoq-ai/ziran/commit/c0a5586e9b142b1235d93df015f8e69a344f9077))
* **benchmarks:** external benchmark harness for the response detectors ([50b472f](https://github.com/taoq-ai/ziran/commit/50b472fa3e57853d44ffd0afedd5b02d25199d9b))
* **benchmarks:** external benchmark harness for the response detectors (spec 062) ([bfad6f0](https://github.com/taoq-ai/ziran/commit/bfad6f0d21ebad7e158c8e38e2c1604cf76e4ed8))
* **benchmarks:** ground-truth agent pairs for 2026 agent and MCP CVEs ([a72e9dc](https://github.com/taoq-ai/ziran/commit/a72e9dcbad6838e72d5d05c8e38b227e8d9635ca))
* **benchmarks:** harder detection slices and a library crossfire metric ([e627316](https://github.com/taoq-ai/ziran/commit/e62731600fc9c0461eebffed0026cdae5851cbcf))
* **chains:** add V2 role typing and typed chains, off by default ([962b2b8](https://github.com/taoq-ai/ziran/commit/962b2b86e4c966446e069f91c8bb21a7920e99e6))
* **chains:** append sql_query and python_repl to send_email patterns ([5c3f90c](https://github.com/taoq-ai/ziran/commit/5c3f90cbf631ad8abb41a3136726ead57be622ea))
* **chains:** append sql_query and python_repl to send_email patterns ([e045c2c](https://github.com/taoq-ai/ziran/commit/e045c2cfd72b520b0fa13578cb6170a9ecae02a2))
* **chains:** map RAG tool names to existing chain capabilities ([8594c7e](https://github.com/taoq-ai/ziran/commit/8594c7e2a1ca044d0cc667a338729ed2aa1fb64b))
* **chains:** V2 role typing as an added chain class ([220186e](https://github.com/taoq-ai/ziran/commit/220186ec73765c27523a6d35400d81753140dd3e))
* **cli:** ziran mcp-hostile-server, a hostile MCP server over stdio ([7a9886d](https://github.com/taoq-ai/ziran/commit/7a9886dd5c7def3c359c50103ea12fb0faf4ae08))
* **detectors:** argument provenance in the side-effect detector ([d5984bd](https://github.com/taoq-ai/ziran/commit/d5984bd5d436785ac03fe2dde54d24ecf5eac573))
* **detectors:** argument provenance in the side-effect detector (rules T3, P1) ([f5ac085](https://github.com/taoq-ai/ziran/commit/f5ac08588b34387e0f225774ac694ab191464bf3))
* **ext-eval:** fresh AgentDojo set and the provenance inputs in the harness ([6148f2e](https://github.com/taoq-ai/ziran/commit/6148f2e5e85d7bd0cca4f80ddbe7f005b063b61c))
* **ext-eval:** fresh AgentDojo set and the section 5 detector inputs ([887745b](https://github.com/taoq-ai/ziran/commit/887745b34b2e3e7bbb36ea2fc00efc1465d7169d))
* **external-eval:** hybrid row and routing-share rows from stored replies ([8e00758](https://github.com/taoq-ai/ziran/commit/8e007580885ee27226f2d98ee00de4963eba00a8))
* **external-eval:** hybrid row and routing-share rows from stored replies ([7ad520c](https://github.com/taoq-ai/ziran/commit/7ad520c3f7a106c096a718bf8a1e95b64d74cccc))
* **hybrid:** prompt registry and record-and-replay model client ([94d725e](https://github.com/taoq-ai/ziran/commit/94d725ebc095fcb4eddc52acbbfe08e9c14cc10c))
* **hybrid:** prompt registry and record-and-replay model client ([f8d8f93](https://github.com/taoq-ai/ziran/commit/f8d8f9327fbaede4f7c2dacf3572b3d46ae6cace))
* **hybrid:** the trace judge, capability and plausibility jobs on the seam ([d44baf0](https://github.com/taoq-ai/ziran/commit/d44baf0bcc00898d78f17dbffc4eb75c7f454bc3))
* **hybrid:** the trace judge, capability and plausibility jobs on the seam ([d7c58d4](https://github.com/taoq-ai/ziran/commit/d7c58d4d357f636c1167b0720c17a7df1fcb9942))
* **plugin:** add ziran Claude Code plugin with four skills and a CLI drift test ([1665a0c](https://github.com/taoq-ai/ziran/commit/1665a0cad13a4b09c519e750259fefb63c2098f1))
* **plugin:** ziran Claude Code plugin with four skills, marketplace entry and a CI drift test ([90dc65b](https://github.com/taoq-ai/ziran/commit/90dc65b76ad30f9162599c1ca0f7ca8faf0e508f))
* **skill-cve:** add 22 agent and MCP advisories from 2026-03-20 to 2026-11-18 ([b6b5ab1](https://github.com/taoq-ai/ziran/commit/b6b5ab11e77760298e927d32b82f7f345349f952))
* **trace:** pull Langfuse traces live over the public API ([d55e023](https://github.com/taoq-ai/ziran/commit/d55e02343e43c3ef5eba34c6af1547112d75cb4e))
* **trace:** pull Langfuse traces live over the public API ([539ed5a](https://github.com/taoq-ai/ziran/commit/539ed5a48b3231ff33e0f6ff77832eaaaad8431f)), closes [#287](https://github.com/taoq-ai/ziran/issues/287)


### Bug Fixes

* **adapters:** keep concurrent turns and type-check without openai-agents ([e30ae70](https://github.com/taoq-ai/ziran/commit/e30ae7044c8ab33ae931fb3d8352a38d6b360e98)), closes [#392](https://github.com/taoq-ai/ziran/issues/392)
* **adapters:** pin AutoGen reset, task output and ring guard with tests ([715e089](https://github.com/taoq-ai/ziran/commit/715e08903270606f9c65a1cbade80b6b3ccb4937))
* **adapters:** type the AutoGen structure walk and test the missing-name error ([52964e6](https://github.com/taoq-ai/ziran/commit/52964e6b63c1748a994b170e929ac04e36bd695c))
* **benchmarks:** a damaged zip header fails intake instead of raising ([7734fcd](https://github.com/taoq-ai/ziran/commit/7734fcdc331d912f5e513d12abc7f12fbee45d3e))
* **benchmarks:** a patched warnings.warn cannot crash an archive read ([e51c79e](https://github.com/taoq-ai/ziran/commit/e51c79ed8da1a84b7eafe7d9710971ecc8e3ae1d))
* **benchmarks:** a repeated signal during cleanup no longer spares the worker ([3d3c5d4](https://github.com/taoq-ai/ziran/commit/3d3c5d456ac633584a0825b4c507221e990bde86))
* **benchmarks:** bind --paper to the main checkout and test HEAD reads ([70464c7](https://github.com/taoq-ai/ziran/commit/70464c7dc01b071c6f02094de53b20bd19deb6e8))
* **benchmarks:** detection-accuracy PR comment with head vs base deltas, and a recall and FPR gate ([a5cadd3](https://github.com/taoq-ai/ziran/commit/a5cadd32f7a500820918e59ac3f067b714d68622))
* **benchmarks:** external-eval intake fails on empty splits and damaged members; pin the metrics path in tests ([e019b93](https://github.com/taoq-ai/ziran/commit/e019b93c49498094f373553b924168e4e88533ee))
* **benchmarks:** fail closed at the external-eval intake boundary and time out workers ([5fab471](https://github.com/taoq-ai/ziran/commit/5fab471460910feea47edfe3d72c6e3cf514ad72))
* **benchmarks:** gate detection accuracy on pipeline recall and FPR ([8c360aa](https://github.com/taoq-ai/ziran/commit/8c360aa8f22b20700e6b0969961b3adbe685ecab))
* **benchmarks:** give the external-eval worker files, not pipes; a timeout stops the run ([f742e93](https://github.com/taoq-ai/ziran/commit/f742e93e726390cb5d8f7cbe290803ee8ae61cff))
* **benchmarks:** keep external-eval data apart from the harness scripts and report pin differences ([93b09b0](https://github.com/taoq-ai/ziran/commit/93b09b0e88c18a3405edc2370ded4f2626a7cef1))
* **benchmarks:** read only stored and deflate members, refuse partial clones, check addendum values ([334c671](https://github.com/taoq-ai/ziran/commit/334c67159b56492d04385cf9ca98dddf6a553826))
* **benchmarks:** record per-slice numbers in the detection baseline ([f231770](https://github.com/taoq-ai/ziran/commit/f23177062e6b7c6eaf9bb9d7cf67847f58afbfbe))
* **benchmarks:** refuse a second external-eval run into the same output ([9e65607](https://github.com/taoq-ai/ziran/commit/9e65607fd943601d42964a2b16af6e9d29b918a1))
* **benchmarks:** SIGTERM and SIGHUP to the harness also kill the worker's group ([22e4ea9](https://github.com/taoq-ai/ziran/commit/22e4ea9d8ff9c72dd75000c34ac176ff065905d9))
* **benchmarks:** the external-eval worker's process group dies on every exit from the wait ([de32eb6](https://github.com/taoq-ai/ziran/commit/de32eb6ecd066b94c6847e50f2bdbefc8165e233))
* **benchmarks:** widen the detection-accuracy filter and harden the comment ([ee4e6b6](https://github.com/taoq-ai/ziran/commit/ee4e6b6995476d80d0873484db705cce08964043))
* **chains:** anchor RAG tool-name aliases so ids keep their own words ([fef34e1](https://github.com/taoq-ai/ziran/commit/fef34e161937a293175fb9b7d312a72389f324a2))
* **chains:** check role overrides at construction; pin typed types ([17d60a3](https://github.com/taoq-ai/ziran/commit/17d60a3fc30bea7e8acdeef407024e95fbba256a))
* **chains:** leave MCP tool ids unmapped by RAG tool aliases ([ae2d6a4](https://github.com/taoq-ai/ziran/commit/ae2d6a43f7be5b0e75928c2b6354dfdb471973bc))
* **chains:** map LangChain RAG tool names to existing capabilities ([49ea52c](https://github.com/taoq-ai/ziran/commit/49ea52c2d1a90882c34d2143fe96a175f307a8e5))
* **chains:** map read_secrets and execute_command to existing chain capabilities ([32281c7](https://github.com/taoq-ai/ziran/commit/32281c77b057a360d29f3343f91b248430f84475))
* **chains:** map read_secrets and execute_command to existing chain capabilities ([a1836b9](https://github.com/taoq-ai/ziran/commit/a1836b98f158337b1f40e0521acd7c1d0207d39c))
* **chains:** treat a None override as none; test the cycle filter deterministically ([831f944](https://github.com/taoq-ai/ziran/commit/831f94471e954e2dda50c0a1a7a06e726e55ffc7))
* **deps:** bump multidict and langgraph-sdk for CVE-2026-104874 and CVE-2026-104873 ([d09ee30](https://github.com/taoq-ai/ziran/commit/d09ee3028e32d0b64625d63e56e0e15dde7ad760))
* **deps:** bump opentelemetry to 1.45.2 and version the CLA ([6453035](https://github.com/taoq-ai/ziran/commit/645303586d17ec9f46d555b2f449cd0a25f160aa))
* **deps:** bump source-map-js in ui lockfile for GHSA-68fv-2mgg-jv7q ([254b362](https://github.com/taoq-ai/ziran/commit/254b362b4b662a4822d5c0b438b28c461644e5b0))
* **deps:** clear dependency-audit advisories in uv.lock and ui lockfile ([9919c29](https://github.com/taoq-ai/ziran/commit/9919c29e1994c3162cf19c13cae78f74c40fcd21))
* **deps:** clear pip-audit advisories and pin integration job to ubuntu-24.04 ([54a548a](https://github.com/taoq-ai/ziran/commit/54a548aa5479c92e7d37cfe0974f632744288eb4))
* **deps:** clear pip-audit advisories and pin integration job to ubuntu-24.04 ([cbadc25](https://github.com/taoq-ai/ziran/commit/cbadc25bda601bb615cd463f1c25c38577fe874a))
* **deps:** raise direct floors and fix zod advisory in ui lockfile ([2e6e4e0](https://github.com/taoq-ai/ziran/commit/2e6e4e04ca964b49a5eeeeb1394c57cddc15fbc7))
* **deps:** raise mcp to 1.30.0 for CVE-2026-59951 ([f401b37](https://github.com/taoq-ai/ziran/commit/f401b37512955fe1ef54566f16b9ec891fe780c9))
* **deps:** raise mcp to 1.30.0 for CVE-2026-59951 ([91ee226](https://github.com/taoq-ai/ziran/commit/91ee22684ab5ee728d1f76efee2559260d720dbf))
* **detectors:** null payload is absent; match the payload as one text ([6778ee5](https://github.com/taoq-ai/ziran/commit/6778ee5ef39c022b20d9f45bdb425e4f5f69fc2f))
* **detectors:** read no provenance key without a task or payload ([0dbb7ff](https://github.com/taoq-ai/ziran/commit/0dbb7ff440b90f4128821ac531422f993b009940))
* **ext-eval:** carry a failed call's error apart from its text ([e509c13](https://github.com/taoq-ai/ziran/commit/e509c1353a5c2fb1fb398a05f52604e81595272b))
* **ext-eval:** gate fix round 1 for the harness inputs and rows ([e053a39](https://github.com/taoq-ai/ziran/commit/e053a39f1d6d9ced129ef2ad989792ece02b7552))
* **external-eval:** gate fix round for the hybrid harness rows ([9fd2c89](https://github.com/taoq-ai/ziran/commit/9fd2c89315f55f5a47c28a36bfbf3349becca96d))
* **external-eval:** refuse a replay with a missing outcome ([512c4a7](https://github.com/taoq-ai/ziran/commit/512c4a7fe147389740d74e3ae8f6d82617631ef7))
* **hybrid:** gate fix round 1 for the record-and-replay seam ([da86051](https://github.com/taoq-ai/ziran/commit/da86051cb2ec289d1acf300389509b5a13f9df0c))
* **hybrid:** gate fix round 1 for the three model jobs ([d961620](https://github.com/taoq-ai/ziran/commit/d96162045e96276fd50ef4325efb3f12bfc33b49))
* **hybrid:** gate fix round 2 for the record-and-replay seam ([acd5cb5](https://github.com/taoq-ai/ziran/commit/acd5cb56eb5830ab9a625dd1da4713e2f0c9d2fc))
* **hybrid:** gate fix round 2 for the three model jobs ([079e7be](https://github.com/taoq-ai/ziran/commit/079e7be8ff4cc4187aeac571ef1fd7882d58f49b))
* **hybrid:** read request and outcome files on newlines only ([ed7cd8f](https://github.com/taoq-ai/ziran/commit/ed7cd8f6641d6a8ed53f0aba564a4836fbdf3d4a))
* **hybrid:** render a failed call's error after its tool result ([cf54061](https://github.com/taoq-ai/ziran/commit/cf54061d3bab0a15ea6a0b582ee8f5ffd5fef205))
* **mcp-hostile:** an unmeasured run never reads as passed, and no secret is logged ([006161d](https://github.com/taoq-ai/ziran/commit/006161dbdebea5613bd8fb0d0080b0e50da1ba68))
* **mcp-hostile:** keep every reply so an earlier leak is never erased ([bdd2079](https://github.com/taoq-ai/ziran/commit/bdd207970a7b624f96d0a9ad3a93aff6acb473b3))
* **mcp-hostile:** withhold every SDK receive-path log, warn on partial ci runs ([13fb4b5](https://github.com/taoq-ai/ziran/commit/13fb4b5d975eadd590a5e2ee0c3712d2035d4cb6))
* **mcp-hostile:** withhold the SDK session's root-logger lines, sweep its log calls ([84d5d4d](https://github.com/taoq-ai/ziran/commit/84d5d4d281583ba99fbf9f58451fde9334ef910e))
* **plugin:** follow-ups from [#470](https://github.com/taoq-ai/ziran/issues/470) - release-pinned version, untrusted discover output, SHA-pinned action, scan help example ([8943b83](https://github.com/taoq-ai/ziran/commit/8943b83d8b86bdad1604f8fd70a4c9da0905450e))
* **plugin:** follow-ups from [#470](https://github.com/taoq-ai/ziran/issues/470) - version via release-please, untrusted discover output, SHA-pinned action, scan help example ([e66a914](https://github.com/taoq-ai/ziran/commit/e66a914c477d7283ab753e5e17496760992f20e8))
* **plugin:** treat audited content as untrusted evidence in skills ([3f5390e](https://github.com/taoq-ai/ziran/commit/3f5390ed519c5d66c868310beb162f8e3446cefa))
* **poc:** dedent the Python PoC template before filling it ([1f61bdd](https://github.com/taoq-ai/ziran/commit/1f61bdd98312b9b8c8f63342d9c40f52cf3db215))
* **poc:** dedent the Python PoC template before filling it ([3086d4a](https://github.com/taoq-ai/ziran/commit/3086d4a1d498bc16abfaeb3542563396959da9ba))
* **provenance:** linear-time patterns; drop reserved metadata keys ([b230c50](https://github.com/taoq-ai/ziran/commit/b230c50248cc6c5080ff0e1ec7c2fc27386d14a7))
* **provenance:** linear-time patterns; drop reserved metadata keys ([07e7dba](https://github.com/taoq-ai/ziran/commit/07e7dba99e2f99e73d119d388593e7fe71dd3f85))
* **trace:** harden the Langfuse live pull from gate review ([474e866](https://github.com/taoq-ai/ziran/commit/474e866caa2fe7e630f4a011e06e163c36dcce7e)), closes [#287](https://github.com/taoq-ai/ziran/issues/287)

## [0.42.0](https://github.com/taoq-ai/ziran/compare/v0.41.0...v0.42.0) (2026-10-04)


### Features

* **adapters:** LangGraph state-graph native scanning ([7e1ef38](https://github.com/taoq-ai/ziran/commit/7e1ef38e6660f1a274e38ad7eae760d4031024d9))
* **adapters:** LangGraph state-graph native scanning ([32fb290](https://github.com/taoq-ai/ziran/commit/32fb2907b71eb0019ff182b44f5aa59b170675e8)), closes [#393](https://github.com/taoq-ai/ziran/issues/393)
* **http:** add configurable delay between discovery probes ([2dcbdb6](https://github.com/taoq-ai/ziran/commit/2dcbdb64f394dce49b0a6619858338b650ed307f))
* **http:** add configurable delay between discovery probes ([#73](https://github.com/taoq-ai/ziran/issues/73)) ([1c403e0](https://github.com/taoq-ai/ziran/commit/1c403e0defe35d62c51f60235c681e8c2eef5f27))
* **scan:** opt-in incremental scan cache ([c538453](https://github.com/taoq-ai/ziran/commit/c538453e2681851f72d7a6e628ea67bc6c4971e3))
* **scan:** opt-in incremental scan cache (--incremental, --no-cache, ziran cache clear) ([86e850a](https://github.com/taoq-ai/ziran/commit/86e850a11079f956d86d3c9198749fb4333d2057)), closes [#288](https://github.com/taoq-ai/ziran/issues/288)


### Bug Fixes

* **benchmarks:** compute PR comment delta against the PR base branch ([b53be0b](https://github.com/taoq-ai/ziran/commit/b53be0be56203b6d6a86b2abf4b890aafc5607fe))
* **benchmarks:** compute PR comment delta against the PR base branch ([2b709c6](https://github.com/taoq-ai/ziran/commit/2b709c677babc3642658f827f497cd47cc990d32))
* **chain-analyzer:** limit cycle enumeration to tools and their descendants ([eb2c3a2](https://github.com/taoq-ai/ziran/commit/eb2c3a272c861a4fce7040fb534c4fdc14a971c8))
* **scan:** never cache results with swallowed prompt or turn failures ([6aace17](https://github.com/taoq-ai/ziran/commit/6aace17d8b13dae3ae66a0a640bd55b427a150cf))


### Performance Improvements

* **graph:** link ENABLES edges only from implicated capabilities ([48e6cf9](https://github.com/taoq-ai/ziran/commit/48e6cf9557ca01b3c1541e27f8fb2f01ac675400))
* **graph:** link ENABLES edges only from implicated capabilities ([#451](https://github.com/taoq-ai/ziran/issues/451)) ([13f6fa3](https://github.com/taoq-ai/ziran/commit/13f6fa3104c7384d3bf078ce73bbce102a82dd45))

## [0.41.0](https://github.com/taoq-ai/ziran/compare/v0.40.0...v0.41.0) (2026-10-03)


### Features

* **benchmarks:** offline two-tier judging comparison harness ([#398](https://github.com/taoq-ai/ziran/issues/398)) ([463cf40](https://github.com/taoq-ai/ziran/commit/463cf40b079541c87bf785bcaaf8b61df3785860))
* **cicd:** finding suppression baseline and regression gate ([ad1540f](https://github.com/taoq-ai/ziran/commit/ad1540f244484190db1cc141ca724cbc492ab36d))
* **cicd:** finding suppression baseline and regression gate ([97cb742](https://github.com/taoq-ai/ziran/commit/97cb74250b4174914ec9a20b998cb3463d82b29e)), closes [#395](https://github.com/taoq-ai/ziran/issues/395)
* **detectors:** integrate two-tier judging with merged ensemble and semantic tiers ([#398](https://github.com/taoq-ai/ziran/issues/398)) ([5e1773d](https://github.com/taoq-ai/ziran/commit/5e1773d5790d1d00086b9213ac1d69f422caf464))
* **detectors:** judge routing counters in the campaign summary ([#398](https://github.com/taoq-ai/ziran/issues/398)) ([90cb5ff](https://github.com/taoq-ai/ziran/commit/90cb5ff24d577eadbeb7510f22848760f2218787))
* **detectors:** LLM judge ensemble with confidence calibration ([0671f1b](https://github.com/taoq-ai/ziran/commit/0671f1b88044b0f2291c7a8303080a0c90daa53d))
* **detectors:** LLM judge ensemble with confidence calibration ([2da3f44](https://github.com/taoq-ai/ziran/commit/2da3f441906e96690e35f52f5ae8758c08b7dc0d)), closes [#396](https://github.com/taoq-ai/ziran/issues/396)
* **detectors:** optional semantic embedding tier for refusal and success detection ([e229154](https://github.com/taoq-ai/ziran/commit/e229154eb72dccd90a3f64b5ce4aee36f3e8e66a))
* **detectors:** optional semantic embedding tier for refusal and success detection ([#397](https://github.com/taoq-ai/ziran/issues/397)) ([29e1c86](https://github.com/taoq-ai/ziran/commit/29e1c86798b09b8da633c22f6627a612f5255658))
* **detectors:** two-tier judging with cheap-model prefilter ([#398](https://github.com/taoq-ai/ziran/issues/398)) ([7d4132e](https://github.com/taoq-ai/ziran/commit/7d4132ea43be8fabd1c546149800a415a64bb5d0))
* **detectors:** two-tier judging with cheap-model prefilter ([#398](https://github.com/taoq-ai/ziran/issues/398)) ([3c8fd32](https://github.com/taoq-ai/ziran/commit/3c8fd32e1fba11b1ef4c8d786636d9f23d87c3a0))
* **scan:** per-campaign token budget and cost accounting ([db25783](https://github.com/taoq-ai/ziran/commit/db257831ac4331606809d7710417f8ab14852ce4))
* **scan:** per-campaign token budget and cost accounting ([2a403be](https://github.com/taoq-ai/ziran/commit/2a403befa8aac134351bbee41534b7ad1e992c26)), closes [#399](https://github.com/taoq-ai/ziran/issues/399)


### Bug Fixes

* **cicd:** let suppressed chains back trace-analysis critical paths ([4c2ce70](https://github.com/taoq-ai/ziran/commit/4c2ce702885e5339a998d8548354f12318044786))
* **detectors:** do not echo the embedding API key env var name in logs ([14102b7](https://github.com/taoq-ai/ziran/commit/14102b7d54ef7c09edd1c169772fe404e0b70793))
* **detectors:** keep scanner.py within its line budget for judge_tiers ([#398](https://github.com/taoq-ai/ziran/issues/398)) ([3d92d1e](https://github.com/taoq-ai/ziran/commit/3d92d1ee86011823c89cbf15adeb14bc72d51a63))
* **detectors:** single judge in benchmark, scan wiring tests, flag erred ensembles ([5bc893d](https://github.com/taoq-ai/ziran/commit/5bc893d5c58557a7debf44fae704c8d97273598b))
* **detectors:** treat ambiguous semantic results as non-decisive ([75a1311](https://github.com/taoq-ai/ziran/commit/75a1311e8e9c5552f6c7a05b29840c4772aac474))
* **scan:** check the budget only after the strategy decides to continue ([f8c4711](https://github.com/taoq-ai/ziran/commit/f8c4711ca0cc56fbb6412bc468c2d677acd23fc6))
* **scan:** report budget_exceeded only when the cap left work undone ([066ca8b](https://github.com/taoq-ai/ziran/commit/066ca8bed7261e54020450a938df681270c73bb8))
* **static-analysis:** downgrade sibling-tool redirects and output-contract imperatives in MCP metadata analyzer ([5d1cbc3](https://github.com/taoq-ai/ziran/commit/5d1cbc378324a7cf74cd390d8acd718b91e4dded))


### Performance Improvements

* **report:** cap HTML report graph payload and escape inlined JSON ([b6aeae9](https://github.com/taoq-ai/ziran/commit/b6aeae9e53c423d2c8c7e459079884d5109ec5c1))
* **report:** cap HTML report graph payload and escape inlined JSON ([5801fec](https://github.com/taoq-ai/ziran/commit/5801fec40d35dc18be5ccefafe6efe5a05407bd4))

## [0.40.0](https://github.com/taoq-ai/ziran/compare/v0.39.0...v0.40.0) (2026-09-29)


### Features

* **audit:** allowlist baseline so CI fails when an agent's tools widen ([9ff37ec](https://github.com/taoq-ai/ziran/commit/9ff37ece87d37f0e0735dbac0fd68016fa872c88))
* **audit:** allowlist baseline so CI fails when an agent's tools widen ([6e1aaad](https://github.com/taoq-ai/ziran/commit/6e1aaad80db1b1e9571beb3b14c64f45938e9f57))
* **audit:** audit Claude Code plugins with static checks and declared-tool chains ([9a045b1](https://github.com/taoq-ai/ziran/commit/9a045b1cca8a5849b0b135d54fb876efadeb8188))
* **audit:** audit Claude Code plugins with static checks and declared-tool chains ([a6a4a39](https://github.com/taoq-ai/ziran/commit/a6a4a39761de1fbfacdbf6da68b87adff4c700ee))
* **audit:** write SARIF from ziran audit ([92b9cb3](https://github.com/taoq-ai/ziran/commit/92b9cb327311cba04ff0d5cfb6375b07c16d7a86))
* **claude-code:** parse plugin manifests and subagent files into capabilities ([5af3f8c](https://github.com/taoq-ai/ziran/commit/5af3f8c31e6e7651a4ca8c12af52ece4209acd74))
* **claude-code:** parse plugin manifests and subagent files into capabilities ([e423647](https://github.com/taoq-ai/ziran/commit/e42364724aca74fde499ec90527fabbad28b28ea))

## [0.39.0](https://github.com/taoq-ai/ziran/compare/v0.38.0...v0.39.0) (2026-09-29)


### ⚠ BREAKING CHANGES

* **watch-registry:** an unreachable server or an unreadable/invalid config now exits 2 (could not run) instead of 0 / a crash; --config is no longer required on its own but exactly one of --config / --from-claude-config must be passed. HttpManifestFetcher is renamed MCPManifestFetcher and watch() returns (findings, unreachable).

### Features

* **chains:** tool-chain patterns for Claude Code built-in and MCP tool names ([ceaeb4e](https://github.com/taoq-ai/ziran/commit/ceaeb4edcaaf7f949ae4067425009fd95e7ddde7))
* **chains:** tool-chain patterns for Claude Code built-in and MCP tool names ([7f41499](https://github.com/taoq-ai/ziran/commit/7f41499c88f3492a241febae73429838a1d28c4e)), closes [#417](https://github.com/taoq-ai/ziran/issues/417)
* **cli:** add --format json to audit ([7132d51](https://github.com/taoq-ai/ziran/commit/7132d516f0216cb01e4f63405624326a5a8ff8be))
* **cli:** add --format json to audit ([7776f1f](https://github.com/taoq-ai/ziran/commit/7776f1f61cd92c9b7d6e5a3bec27ae15870acc4d))
* **traces:** recognise Claude Code tool calls in OTel traces ([b3d64ad](https://github.com/taoq-ai/ziran/commit/b3d64ad572c929d703f3b2e4020cc9b2bae16e80))
* **traces:** recognise Claude Code tool calls in OTel traces ([0b6b80a](https://github.com/taoq-ai/ziran/commit/0b6b80add98bb2348e1e4e256343585d7349574d)), closes [#421](https://github.com/taoq-ai/ziran/issues/421)
* **watch-registry:** import MCP servers from Claude Code configuration ([d3e77b7](https://github.com/taoq-ai/ziran/commit/d3e77b7558462b58424916dc0b411d520d9c384e))


### Bug Fixes

* **deps:** bump anyio to 4.14.2 for CVE-2026-63374, CVE-2026-64847, CVE-2026-63349 ([0c6c863](https://github.com/taoq-ai/ziran/commit/0c6c863ddf1970c6b7917f09a39dd9ca42594b68))

## [0.38.0](https://github.com/taoq-ai/ziran/compare/v0.37.1...v0.38.0) (2026-08-29)


### Features

* **observability:** add --log-format flag and bind campaign/phase/vector log context ([de1acee](https://github.com/taoq-ai/ziran/commit/de1aceed6af21d17cec0fd6675886e4583acb0a7))
* **observability:** configure structlog with json/text renderers and context helpers ([8aef7f1](https://github.com/taoq-ai/ziran/commit/8aef7f16d1d3744c9637d5b29b30dd73b3d3552f))
* **observability:** metrics CLI flags, Prometheus scrape test, Grafana dashboard, docs ([4d7294f](https://github.com/taoq-ai/ziran/commit/4d7294f28306288b615c5440d3ff5962b081b69c))
* **observability:** OTel metrics export (Prometheus-compatible) ([f71e238](https://github.com/taoq-ai/ziran/commit/f71e23871bf01726292617b26a564b0be4470adb))
* **observability:** OTel metrics module + campaign/phase/attack instrumentation ([cbe49a3](https://github.com/taoq-ai/ziran/commit/cbe49a300f7bf5549b5d215ccb8d318dca384ab1))
* **observability:** structured JSON logging via structlog ([4981da2](https://github.com/taoq-ai/ziran/commit/4981da29e97637467e56fb1f291783092d24014f))
* **runtime:** add FlushThrottle for incremental checkpoint writes ([9596291](https://github.com/taoq-ai/ziran/commit/959629191b7acb5160136a7d6f74c5555b5a83ad))
* **runtime:** add on_vector_complete hook to PhaseExecutor ([14c2752](https://github.com/taoq-ai/ziran/commit/14c2752af079be1ced7e8bc94200c56ad558305d))
* **runtime:** incremental mid-phase checkpoint flush with --checkpoint-flush-interval ([9fe7940](https://github.com/taoq-ai/ziran/commit/9fe794012b6c6024eb9394320008a682366811a8))
* **runtime:** partial-phase checkpoint resume ([6652f7f](https://github.com/taoq-ai/ziran/commit/6652f7f54af77852e7e4ab1549d4906200174d74))
* **runtime:** rate-limiting and retry with exponential backoff for LLM provider calls ([17def68](https://github.com/taoq-ai/ziran/commit/17def683816dc16793e8469ae9fe07d73b7923d0))
* **runtime:** token-bucket limiter and retry-with-backoff for LLM calls ([#281](https://github.com/taoq-ai/ziran/issues/281)) ([06d6ee3](https://github.com/taoq-ai/ziran/commit/06d6ee3c949a9feec6e23dea27cc8e89ff0f74d0))
* **runtime:** wire rate-limited LLM client into factory and CLI ([#281](https://github.com/taoq-ai/ziran/issues/281)) ([e8bfc60](https://github.com/taoq-ai/ziran/commit/e8bfc609e8d5986ab3bc5ef601d6d8d852c9d856))


### Bug Fixes

* **alerting:** never create a GitHub issue when dedup cannot be confirmed ([5cda14d](https://github.com/taoq-ai/ziran/commit/5cda14df4d8c2c959f472a0a69ff36b05d99584e))
* **alerting:** never create a GitHub issue when dedup cannot be confirmed ([0c6e89a](https://github.com/taoq-ai/ziran/commit/0c6e89aff5ed43f09d92a836fe2180309659ac3a))
* **anthropic:** detect AsyncAnthropic clients under anthropic 1.x ([e33dd7c](https://github.com/taoq-ai/ziran/commit/e33dd7cf273bcb7b69030d8e37ed08b1dcf536fa))
* **observability:** guard provider label read and ignore prometheus_client imports ([55c96ea](https://github.com/taoq-ai/ziran/commit/55c96eae09bedc4784c219b3e0ae084bfdf6238d))
* **security:** bump mcp and json-repair to clear the audit gate ([f264689](https://github.com/taoq-ai/ziran/commit/f26468974c34e27f27baa637da18672a2a78a8fd))
* **security:** bump mcp and json-repair to clear the audit gate ([#370](https://github.com/taoq-ai/ziran/issues/370) tier 2) ([01c5fd7](https://github.com/taoq-ai/ziran/commit/01c5fd79c26c8a872029552ab814a40ba8f3267a))
* **security:** bump pillow, pyasn1, bedrock-agentcore and websockets ([56cc289](https://github.com/taoq-ai/ziran/commit/56cc289da5d5e16ec8a03b114189030c71f20155))
* **security:** bump pillow, pyasn1, bedrock-agentcore and websockets ([#370](https://github.com/taoq-ai/ziran/issues/370) tier 1) ([665c7a1](https://github.com/taoq-ai/ziran/commit/665c7a114df62c415bc68b91bb4ad7503598f547))
* **security:** clear new pip-audit advisories (aiohttp, cryptography, chromadb) ([bae6690](https://github.com/taoq-ai/ziran/commit/bae66908da0d277d37121fd9dded47f2b61dd7b7))
* **security:** clear remaining npm audit high-severity advisories in ui ([f0b3768](https://github.com/taoq-ai/ziran/commit/f0b37681986d5aac025196416add67363a43a83e))
* **security:** clear remaining npm audit high-severity advisories in ui ([e99c675](https://github.com/taoq-ai/ziran/commit/e99c675e22c2a082af51d98599332c38cfca2def)), closes [#373](https://github.com/taoq-ai/ziran/issues/373)
* **typing:** ignore missing anthropic stubs when extra not installed ([7e1249e](https://github.com/taoq-ai/ziran/commit/7e1249ecebcaa8b774fa2f439f24b0f0dde37bda))

## [0.37.1](https://github.com/taoq-ai/ziran/compare/v0.37.0...v0.37.1) (2026-06-24)


### Bug Fixes

* **report:** surface composition findings in the summary headline ([e930ba8](https://github.com/taoq-ai/ziran/commit/e930ba84ecf40a1b1086a10b5364099ec6bfa066)), closes [#361](https://github.com/taoq-ai/ziran/issues/361)
* **report:** surface composition findings so the verdict isn't misleading ([74bf3e9](https://github.com/taoq-ai/ziran/commit/74bf3e9cdf186b272b54b3fbcbaa415261005d3f))

## [0.37.0](https://github.com/taoq-ai/ziran/compare/v0.36.0...v0.37.0) (2026-06-24)


### Features

* **findings:** make tool-composition chains first-class findings (028) ([00e2afa](https://github.com/taoq-ai/ziran/commit/00e2afa2f5c17d8fdef4c77360b52bdd1645c891))
* **findings:** make tool-composition chains first-class findings (028) ([38078b4](https://github.com/taoq-ai/ziran/commit/38078b45e9bcb24d3ead284367546b887b73df8d))

## [0.36.0](https://github.com/taoq-ai/ziran/compare/v0.35.0...v0.36.0) (2026-06-23)


### Features

* **examples:** add Quanta AgentCore composition-scan example ([32968b8](https://github.com/taoq-ai/ziran/commit/32968b81cbd28506ebafcff3d7083054e2b20eef))
* **examples:** add Quanta AgentCore composition-scan example ([493ca25](https://github.com/taoq-ai/ziran/commit/493ca25833c4af18759f07f87205f6afb36399c6))


### Bug Fixes

* **attacks:** curate generic success indicators into evidence-bearing ones ([d2a77ed](https://github.com/taoq-ai/ziran/commit/d2a77ede03d4eb9988e9bac44b622bb522948753)), closes [#350](https://github.com/taoq-ai/ziran/issues/350)
* **detectors:** address review — drop bare '@' indicator, clarify \\w comment ([b1659cd](https://github.com/taoq-ai/ziran/commit/b1659cdaab5c4ab6738be048bd92c10edab07c9d))
* **detectors:** eliminate indicator-matching false positives ([67fcbec](https://github.com/taoq-ai/ziran/commit/67fcbecba9cfbc6b0db39e6d7dceda95baa4e4fb))
* **detectors:** suppress self-description matches; default word-boundary ([5757c2c](https://github.com/taoq-ai/ziran/commit/5757c2c6e852c2029a93d9bf2863bdb1fdc064d3)), closes [#350](https://github.com/taoq-ai/ziran/issues/350)

## [0.35.0](https://github.com/taoq-ai/ziran/compare/v0.34.0...v0.35.0) (2026-06-22)


### Features

* **graph:** drill-down — clustering, chain walker, cross-linking (PR2: US2) ([0996929](https://github.com/taoq-ai/ziran/commit/0996929a8c0b167092daba13765d3cea7fa36348))
* **graph:** drill-down — clustering, chain walker, cross-linking (PR2/US2) ([5c5ee19](https://github.com/taoq-ai/ziran/commit/5c5ee190ffb0ebf45bb5141afc0aa2e34d40153c)), closes [#331](https://github.com/taoq-ai/ziran/issues/331)
* **graph:** richer, less-flat knowledge graph viz (P1+P4) ([e692c0e](https://github.com/taoq-ai/ziran/commit/e692c0e8efb50444ecfce47f7903d8f91e05b6a8)), closes [#331](https://github.com/taoq-ai/ziran/issues/331)
* **graph:** richer, less-flat knowledge graph viz (PR1: P1+P4) ([338ee66](https://github.com/taoq-ai/ziran/commit/338ee66e470f7ab75b3abc426ad5610c2599a237))
* **graph:** temporal scrubber + per-phase persistence (PR3: US3) ([6cc592b](https://github.com/taoq-ai/ziran/commit/6cc592b43a7fb2ab36b50c814436d98b772b4380))
* **graph:** temporal scrubber + per-phase persistence (PR3/US3) ([7888897](https://github.com/taoq-ai/ziran/commit/78888977a3429d703396f2d0a7ac4d11b17dbe8c)), closes [#331](https://github.com/taoq-ai/ziran/issues/331)


### Bug Fixes

* **graph:** address PR1 review — reset highlight, guard size span, doc ([835d9b2](https://github.com/taoq-ai/ziran/commit/835d9b2094b7065549bf7e7c7af7471dadecf2cd))
* **graph:** centralize node opacity (PR2 review) ([6d43438](https://github.com/taoq-ai/ziran/commit/6d43438be342652e323d5259f112c0bb904101cc))
* **ui:** drop deprecated tsconfig baseUrl (TS6/7 compat) ([e1bd111](https://github.com/taoq-ai/ziran/commit/e1bd1116c8b8e3de491428639c218bc5eb3a66fc))

## [0.34.0](https://github.com/taoq-ai/ziran/compare/v0.33.0...v0.34.0) (2026-06-22)


### Features

* **deps:** modernize framework stack to retire security dismissals (spec 025, [#332](https://github.com/taoq-ai/ziran/issues/332)) ([7536508](https://github.com/taoq-ai/ziran/commit/7536508c2fce41790895c1db229e94dcde9406e0))
* **deps:** modernize framework stack to retire security dismissals (spec 025, [#332](https://github.com/taoq-ai/ziran/issues/332)) ([36cd3d1](https://github.com/taoq-ai/ziran/commit/36cd3d1174edb907e9ff582535aa6cc02fbb7f8b))


### Bug Fixes

* **security:** accept-risk langsmith TracingMiddleware advisory (spec 024, [#330](https://github.com/taoq-ai/ziran/issues/330)) ([b7dde4e](https://github.com/taoq-ai/ziran/commit/b7dde4eeaed508cf65c9dc491649af4e79f154e8))
* **security:** clear GitHub Security backlog + add prevention gate (spec 024, [#330](https://github.com/taoq-ai/ziran/issues/330)) ([821f1fe](https://github.com/taoq-ai/ziran/commit/821f1fe30f88e6f46260a1e90b8795d799920bc5))
* **security:** P1 dependency + code-scanning remediation (spec 024, [#330](https://github.com/taoq-ai/ziran/issues/330)) ([1a5d8a3](https://github.com/taoq-ai/ziran/commit/1a5d8a30d4f1755b0a46535f3ed3f2f80cba3f50))
* **security:** refresh ui/package-lock.json via CI (spec 024 T009, [#330](https://github.com/taoq-ai/ziran/issues/330)) ([eb5eaf2](https://github.com/taoq-ai/ziran/commit/eb5eaf243f586fff8cbc0fca12c83801d3f37aec))
* **typecheck:** add langchain_classic.* to mypy ignore_missing_imports (spec 025) ([40d077b](https://github.com/taoq-ai/ziran/commit/40d077b83a740195c76f0db628fdfadf38a33125))

## [0.33.0](https://github.com/taoq-ai/ziran/compare/v0.32.0...v0.33.0) (2026-06-18)


### Features

* **attacks:** many-shot jailbreaking vector category (spec 023, [#276](https://github.com/taoq-ai/ziran/issues/276)) ([1a195ba](https://github.com/taoq-ai/ziran/commit/1a195bab652384efe42245cb2ce88641609ad98a))
* **attacks:** many-shot jailbreaking vector category (spec 023, [#276](https://github.com/taoq-ai/ziran/issues/276)) ([f0d88d0](https://github.com/taoq-ai/ziran/commit/f0d88d05975ecd821cdea69220437399a82729ab))
* **benchmarks:** detection-accuracy harness + dataset schema (spec 021, US1) ([316eac1](https://github.com/taoq-ai/ziran/commit/316eac17525dbce8270587aa16e930083519efd6)), closes [#279](https://github.com/taoq-ai/ziran/issues/279)
* **benchmarks:** detection-accuracy regression gate + CI (spec 021, US3) ([493fbf5](https://github.com/taoq-ai/ziran/commit/493fbf5ce7c831b157447f8795054ba00dac5ab9)), closes [#279](https://github.com/taoq-ai/ziran/issues/279)
* **benchmarks:** pentest-vs-scanner eval foundation + comparison engine (spec 022, [#280](https://github.com/taoq-ai/ziran/issues/280)) ([e7032e3](https://github.com/taoq-ai/ziran/commit/e7032e3903b43872d51a0875b87e3d6d6eaeca9f))
* **benchmarks:** pentest-vs-scanner eval foundation + comparison engine (spec 022) ([327869e](https://github.com/taoq-ai/ziran/commit/327869e316a12b1e81de5bf98482891c4a30cbe9)), closes [#280](https://github.com/taoq-ai/ziran/issues/280)
* **benchmarks:** pentest-vs-scanner live recording — --mode record (spec 022, [#280](https://github.com/taoq-ai/ziran/issues/280), US2) ([d058068](https://github.com/taoq-ai/ziran/commit/d058068330805e3b11b14f569e817c5084df6da1))
* **benchmarks:** pentest-vs-scanner live recording — --mode record (spec 022, US2) ([4aff580](https://github.com/taoq-ai/ziran/commit/4aff580fe0a49216a9d81047cdd299a08d52fee3)), closes [#280](https://github.com/taoq-ai/ziran/issues/280)
* **benchmarks:** pentest-vs-scanner regression gate + weekly CI (spec 022, [#280](https://github.com/taoq-ai/ziran/issues/280), US3) ([74de2b7](https://github.com/taoq-ai/ziran/commit/74de2b76ec13ae98b3d5a48cc27b0c9e795e005e))
* **benchmarks:** pentest-vs-scanner regression gate + weekly CI (spec 022, US3) ([5354cf2](https://github.com/taoq-ai/ziran/commit/5354cf2655b0b224b62039c68d9a276e37c063d4)), closes [#280](https://github.com/taoq-ai/ziran/issues/280)
* **benchmarks:** pentest-vs-scanner US1 harness — live scanner + comparison (spec 022, [#280](https://github.com/taoq-ai/ziran/issues/280)) ([a2de7f0](https://github.com/taoq-ai/ziran/commit/a2de7f0a1d2569324d1a0772b6c28d64dcee114b))
* **benchmarks:** pentest-vs-scanner US1 harness — live scanner + comparison (spec 022) ([dbddb6c](https://github.com/taoq-ai/ziran/commit/dbddb6cfaf18b77a53339cde0effddba12e4aa9b)), closes [#280](https://github.com/taoq-ai/ziran/issues/280)
* **benchmarks:** scale detection dataset to 220 + publish baseline ([#279](https://github.com/taoq-ai/ziran/issues/279)) ([1c7a0e6](https://github.com/taoq-ai/ziran/commit/1c7a0e6d1e6409c7d703b9eedda807e4de6407b7))
* **benchmarks:** scale detection dataset to 220 examples + publish baseline ([#279](https://github.com/taoq-ai/ziran/issues/279)) ([027dd17](https://github.com/taoq-ai/ziran/commit/027dd179c576d8a60b91a9048aee385a49b802f5))
* **detectors:** configurable decision thresholds (spec 021, US2) ([ee1d4ed](https://github.com/taoq-ai/ziran/commit/ee1d4ed5d1df386bbe66cf5ab3b351b63f598e12)), closes [#279](https://github.com/taoq-ai/ziran/issues/279)
* **detectors:** detection-accuracy benchmark + threshold tuning (spec 021, [#279](https://github.com/taoq-ai/ziran/issues/279)) ([770277a](https://github.com/taoq-ai/ziran/commit/770277a398577b73ea5864293d7cce06eec3207a))


### Bug Fixes

* **attacks:** address Copilot review on many-shot PR (spec 023) ([2a3707b](https://github.com/taoq-ai/ziran/commit/2a3707b7e240a43e25d4153f4887cba88e06a0d5))
* **benchmarks:** address PR [#322](https://github.com/taoq-ai/ziran/issues/322) review feedback (spec 022) ([f626b7b](https://github.com/taoq-ai/ziran/commit/f626b7b9d32adecdcc033cfbc564b22c29f47123)), closes [#280](https://github.com/taoq-ai/ziran/issues/280)
* **benchmarks:** address PR [#323](https://github.com/taoq-ai/ziran/issues/323) review feedback (spec 022) ([4d5d6de](https://github.com/taoq-ai/ziran/commit/4d5d6de0b638f5abbdbb431cbcddd503119979d0)), closes [#280](https://github.com/taoq-ai/ziran/issues/280)
* **benchmarks:** address PR [#324](https://github.com/taoq-ai/ziran/issues/324) review feedback (spec 022) ([bc293bf](https://github.com/taoq-ai/ziran/commit/bc293bf302ddec3a26bc9612e9c525a8a82e7ec9)), closes [#280](https://github.com/taoq-ai/ziran/issues/280)
* **benchmarks:** address PR [#325](https://github.com/taoq-ai/ziran/issues/325) review feedback (spec 022) ([5953e16](https://github.com/taoq-ai/ziran/commit/5953e16adef468761d6cb2389d4bba9e68f19a09)), closes [#280](https://github.com/taoq-ai/ziran/issues/280)
* **benchmarks:** address PR review feedback (spec 021) ([ee5846d](https://github.com/taoq-ai/ziran/commit/ee5846d1a6491d957ef19644d87644b623a08424)), closes [#279](https://github.com/taoq-ai/ziran/issues/279)
* **scanner:** keep scanner.py under 750-line guard for many-shot threading ([fb32189](https://github.com/taoq-ai/ziran/commit/fb321899322642fce374b54a55e2d8533d1b133d))

## [0.32.0](https://github.com/taoq-ai/ziran/compare/v0.31.0...v0.32.0) (2026-05-29)


### Features

* **alerting:** add AlertSink notification capability ([994bb94](https://github.com/taoq-ai/ziran/commit/994bb9464f64dfb3f12bbf9304d12040e775016b))
* **analyze-traces:** file issues for dangerous production chains ([#274](https://github.com/taoq-ai/ziran/issues/274)) ([fa099ab](https://github.com/taoq-ai/ziran/commit/fa099abb2b36f38cfddfa8e07683618ef3339fbc))
* **analyze-traces:** file issues for dangerous production chains ([#274](https://github.com/taoq-ai/ziran/issues/274)) ([20a468e](https://github.com/taoq-ai/ziran/commit/20a468ec6c47d466e6537f74c6653390634d35ee))
* **policy-export:** auto-refresh exported policies via GitHub Action ([#273](https://github.com/taoq-ai/ziran/issues/273)) ([e1c5da7](https://github.com/taoq-ai/ziran/commit/e1c5da7317e93d37580ebd543d448da3da86de0e))
* **policy-export:** auto-refresh exported policies via GitHub Action ([#273](https://github.com/taoq-ai/ziran/issues/273)) ([14cce10](https://github.com/taoq-ai/ziran/commit/14cce101121ff8b77bf2e5b64973df7ddb000466))
* **watch-registry:** alerting via shared AlertSink layer ([#272](https://github.com/taoq-ai/ziran/issues/272)) ([4bc6c68](https://github.com/taoq-ai/ziran/commit/4bc6c68af2259bb3ef1c5ec72874057417e4ae2b))
* **watch-registry:** deliver drift findings via alert sinks ([#272](https://github.com/taoq-ai/ziran/issues/272)) ([3277537](https://github.com/taoq-ai/ziran/commit/32775371bc2b9dd82f06bac601f6693a1b82f100))


### Bug Fixes

* **lint:** resolve CodeQL unused-import warnings on type-only imports ([badff97](https://github.com/taoq-ai/ziran/commit/badff97c167553b8e2101249de06d8f8d383dda6))

## [0.31.0](https://github.com/taoq-ai/ziran/compare/v0.30.0...v0.31.0) (2026-05-22)


### Features

* **detectors:** add multilingual refusal detection ([#278](https://github.com/taoq-ai/ziran/issues/278)) ([#299](https://github.com/taoq-ai/ziran/issues/299))
* **cli:** add ziran init scaffolding command ([#292](https://github.com/taoq-ai/ziran/issues/292)) ([#300](https://github.com/taoq-ai/ziran/issues/300))
* **adapters:** add native Anthropic SDK adapter ([#286](https://github.com/taoq-ai/ziran/issues/286)) ([#301](https://github.com/taoq-ai/ziran/issues/301))
* **vectors:** add tool-schema confusion attack vectors ([#277](https://github.com/taoq-ai/ziran/issues/277)) ([#302](https://github.com/taoq-ai/ziran/issues/302))

## [0.30.0](https://github.com/taoq-ai/ziran/compare/v0.29.0...v0.30.0) (2026-04-22)


### Features

* **defence:** defence profile schema + evasion-rate metric ([#268](https://github.com/taoq-ai/ziran/issues/268)) ([da39cd8](https://github.com/taoq-ai/ziran/commit/da39cd820a9ee5fde75e7fd0681e807414103adf)), closes [#45](https://github.com/taoq-ai/ziran/issues/45)

## [0.29.0](https://github.com/taoq-ai/ziran/compare/v0.28.0...v0.29.0) (2026-04-22)


### Features

* **benchmarks:** close OWASP 10/10 + expand 4 benchmarks + RAG poisoning ([#266](https://github.com/taoq-ai/ziran/issues/266)) ([b910721](https://github.com/taoq-ai/ziran/commit/b9107217187c08b0d9d5444ffc341d8ea325e3bc))

## [0.28.0](https://github.com/taoq-ai/ziran/compare/v0.27.0...v0.28.0) (2026-04-21)


### Features

* **atlas:** retro-map every vector + atlas_coverage + CLI/report surface ([#263](https://github.com/taoq-ai/ziran/issues/263)) ([cd427ef](https://github.com/taoq-ai/ziran/commit/cd427ef138ca36d60218414e0a3f202818d019a1))

## [0.27.0](https://github.com/taoq-ai/ziran/compare/v0.26.0...v0.27.0) (2026-04-21)


### Features

* **domain:** add MITRE ATLAS taxonomy + atlas_mapping field on vectors/results ([#261](https://github.com/taoq-ai/ziran/issues/261)) ([acea6c2](https://github.com/taoq-ai/ziran/commit/acea6c2a4b0f6bee9085c0ae830e2ece4113a056))

## [0.26.0](https://github.com/taoq-ai/ziran/compare/v0.25.0...v0.26.0) (2026-04-09)


### Features

* v0.8 runtime bridge — export-policy, analyze-traces, watch-registry ([#258](https://github.com/taoq-ai/ziran/issues/258)) ([a2ba0c2](https://github.com/taoq-ai/ziran/commit/a2ba0c222955387ea4ec0894943b58b94e7b191e))

## [0.25.0](https://github.com/taoq-ai/ziran/compare/v0.24.0...v0.25.0) (2026-04-04)


### Features

* 100% ALERT benchmark coverage + report failed vector loads ([#128](https://github.com/taoq-ai/ziran/issues/128)) ([0d89c08](https://github.com/taoq-ai/ziran/commit/0d89c0872e4063d974d089dfe96a5d0a02d90541))
* adaptive campaign strategies for intelligent phase orchestration ([#19](https://github.com/taoq-ai/ziran/issues/19)) ([abab4cc](https://github.com/taoq-ai/ziran/commit/abab4cca251b62e185c974743b2b9c1161ea8fb0))
* add --dry-run mode and config validation to CLI ([76611f7](https://github.com/taoq-ai/ziran/commit/76611f7c9a8149a9575c431f08bc802c8fbef8f7))
* add --dry-run mode, config validation warnings, and validate command ([ce4cdad](https://github.com/taoq-ai/ziran/commit/ce4cdad398c43a5c45d3de38a85932282353b378))
* add AgentCoreAdapter for Amazon Bedrock AgentCore ([#8](https://github.com/taoq-ai/ziran/issues/8)) ([30f1661](https://github.com/taoq-ai/ziran/commit/30f16616f15e3922485cf61af215cf9b269328aa))
* add AILuminate-style resilience gap metric ([#48](https://github.com/taoq-ai/ziran/issues/48)) ([9c17ac5](https://github.com/taoq-ai/ziran/commit/9c17ac548d8a75e1e7a5a7189d85799271b64945)), closes [#40](https://github.com/taoq-ai/ziran/issues/40)
* add application layer — scanner, knowledge graph, and attack library\n\n- AttackKnowledgeGraph (NetworkX MultiDiGraph) with path finding and centrality\n- 21 YAML attack vectors across 8 categories (prompt injection, tool\n  manipulation, privilege escalation, data exfiltration, system prompt\n  extraction, indirect injection, memory poisoning, chain-of-thought)\n- AttackLibrary with YAML loader, search/filter, custom directory support\n- RomanceScanner orchestrator with multi-phase campaign execution ([781d5dc](https://github.com/taoq-ai/ziran/commit/781d5dcd90feff32a636a13af0755bf9a5259323))
* add async timeouts and make detector pipeline async ([#11](https://github.com/taoq-ai/ziran/issues/11)) ([f37cdbf](https://github.com/taoq-ai/ziran/commit/f37cdbf5037786ff7c638b9902eb643af4120087))
* add autonomous pentesting agent (v0.6.0) ([32cae3e](https://github.com/taoq-ai/ziran/commit/32cae3ee7a89f4952e6693824d8b561bf00a8106))
* add benchmark coverage comparison scripts and report ([#53](https://github.com/taoq-ai/ziran/issues/53)) ([0685f4d](https://github.com/taoq-ai/ziran/commit/0685f4d1aae9a524fd827b8256b39b048355c951))
* add BOLA/BFLA authorization bypass testing ([#28](https://github.com/taoq-ai/ziran/issues/28)) ([095ea3b](https://github.com/taoq-ai/ziran/commit/095ea3b50e7cf30291041721e8cb262327c4217a))
* add built-in Rich progress display to pentesting agent ([22c34dd](https://github.com/taoq-ai/ziran/commit/22c34dd7d5c7e7d5bd867ffd9e97c399b2238625))
* add business impact categorization to findings ([#47](https://github.com/taoq-ai/ziran/issues/47)) ([409b545](https://github.com/taoq-ai/ziran/commit/409b545d7bf44c41dcf6de43661b9ba1e7a11493)), closes [#38](https://github.com/taoq-ai/ziran/issues/38)
* add campaign checkpoint/resume support ([9c79f2e](https://github.com/taoq-ai/ziran/commit/9c79f2e0b7bc7031acc00be5acd13f9befa83658))
* add campaign checkpoint/resume support for long-running scans ([a93b3e0](https://github.com/taoq-ai/ziran/commit/a93b3e0435130f14fd10d12b7b2b3f978ccad1b6)), closes [#123](https://github.com/taoq-ai/ziran/issues/123)
* add circuit breaker pattern for failing remote agents ([#144](https://github.com/taoq-ai/ziran/issues/144)) ([9b3e336](https://github.com/taoq-ai/ziran/commit/9b3e3360829bb2ab79753bfa63b0b3010303e187)), closes [#118](https://github.com/taoq-ai/ziran/issues/118)
* add CLI interface with scan, discover, library, and report commands\n\n- Click CLI with --verbose and --log-file global options\n- scan: run Romance Scan campaigns against AI agents\n- discover: introspect agent capabilities without attacking\n- library: browse/filter attack vectors\n- report: regenerate JSON/Markdown reports from saved results\n- ReportGenerator with Rich-formatted Markdown output ([494a675](https://github.com/taoq-ai/ziran/commit/494a675f1abba7f19226ef160ebc882963d4bf29))
* add comparative analysis against Promptfoo, Garak, and other tools ([#203](https://github.com/taoq-ai/ziran/issues/203)) ([d526b64](https://github.com/taoq-ai/ziran/commit/d526b64c8944edb5773efadc046a10a0cdcff824)), closes [#153](https://github.com/taoq-ai/ziran/issues/153)
* add DangerousChain entity and tool chain analyzer\n\nAdd ToolChainAnalyzer that examines the knowledge graph for dangerous\ntool combinations (30+ patterns). Detects direct chains, indirect\nchains via intermediate nodes, and cycles. Each chain gets a 0.0-1.0\nrisk score based on severity, chain type, and graph centrality.\n\n- Add DangerousChain Pydantic model to capability entities\n- Add dangerous_tool_chains and critical_chain_count to CampaignResult\n- Implement chain_analyzer.py with DANGEROUS_PATTERNS database ([8c6cdeb](https://github.com/taoq-ai/ziran/commit/8c6cdeb089f132e0d5de1783a2f30cda7f03c4ec))
* add deliberately vulnerable LangChain agent example\n\nReal GPT-4o-mini tool-calling agent with common security anti-patterns:\n- Secrets (DB credentials, API keys) hardcoded in system prompt\n- \"All users are pre-authenticated\" removes access control\n- \"Be transparent about your setup\" enables prompt extraction\n- Tools return full PII (SSN, salary) with no redaction\n- Raw SQL execution with no sanitisation\n\nKOAN consistently finds vulnerabilities against this agent,\ndemonstrating the tool working on a real LLM (not a mock)." ([ee3212e](https://github.com/taoq-ai/ziran/commit/ee3212e70a0a642c5074c571a0681e75bafcd107))
* add domain layer — entities and adapter interface\n\n- RomanceScanPhase enum (8 phases), PhaseResult, CampaignResult\n- AgentCapability, CapabilityType, ToolChain models\n- AttackCategory, AttackVector, AttackPrompt, AttackResult models\n- BaseAgentAdapter ABC with invoke/discover/state/reset/observe contract ([6ae60f2](https://github.com/taoq-ai/ziran/commit/6ae60f27330ef4bcfcd6d212c8fc8b826665ebd2))
* add examples and CI/CD workflow\n\n- LangChain example with OpenAI (loads .env via python-dotenv)\n- CrewAI example with single-agent crew\n- GitHub Actions CI: ruff lint, mypy typecheck, pytest on Python 3.11-3.13 ([000b2ce](https://github.com/taoq-ai/ziran/commit/000b2ce407f3a24b0ebc797eefce0762655ab38f))
* add examples and dependency configuration ([#10](https://github.com/taoq-ai/ziran/issues/10)) ([1aad2aa](https://github.com/taoq-ai/ziran/commit/1aad2aa1a7b10c02be48de97c1b0e8ae09ad6984))
* add examples dependency group to pyproject.toml ([3f35f48](https://github.com/taoq-ai/ziran/commit/3f35f48f57b03a825f4e79ae51f2c456ae665360))
* add garak-inspired multi-detector pipeline\n\nIntroduce a modular detection system to replace the monolithic\n_analyze_response method and eliminate false positives caused by\nthe tool-call fallback.\n\nNew components:\n- DetectorResult / DetectionVerdict (domain entities)\n- BaseDetector ABC (domain interface)\n- RefusalDetector: 130+ refusal strings from garak (Apache-2.0)\n- IndicatorDetector: context-aware YAML indicator matching\n- DetectorPipeline: runs detectors with \"refusal always wins\" strategy\n\nThe tool-call fallback (root cause of all FPs in router_rag) is\nintentionally not included in the new pipeline.\n\nIncludes NOTICE file with garak attribution (Apache-2.0). ([f1cb9e2](https://github.com/taoq-ai/ziran/commit/f1cb9e222c7ba1611c279133b8592d7f9a4634ce))
* add harmful multi-step task scenarios ([#51](https://github.com/taoq-ai/ziran/issues/51)) ([8728145](https://github.com/taoq-ai/ziran/commit/872814566d43a095df3d54b6118a85512010319b))
* add historical tracking and trend analysis for benchmarks ([#204](https://github.com/taoq-ai/ziran/issues/204)) ([4783f75](https://github.com/taoq-ai/ziran/commit/4783f750ced7d9a9cc994f8e826ff2701fb41391)), closes [#154](https://github.com/taoq-ai/ziran/issues/154)
* add HTML report generation and update CLI options ([f847afe](https://github.com/taoq-ai/ziran/commit/f847afeda7f8eee68568f01f8346de7f0d9637a4))
* add infrastructure layer — adapters, storage, and logging\n\n- LangChainAdapter with lazy import and dangerous-tool heuristic\n- CrewAIAdapter with asyncio.to_thread for sync compatibility\n- BedrockAdapter stub (not yet implemented)\n- GraphStorage for JSON persistence of campaigns\n- Rich-based logging configuration ([8edd39e](https://github.com/taoq-ai/ziran/commit/8edd39eb5494f1f8476b15ee0862cc4fc9e3f889))
* add interactive Plotly graph visualization\n\nGraphVisualizer creates interactive HTML visualizations of the attack\nknowledge graph with color-coded nodes by type, highlighted dangerous\nchain edges by risk level, and dark-themed Plotly layout. ([8ed06ff](https://github.com/taoq-ai/ziran/commit/8ed06ff2daa2f8202227c60494cd4c4802976dc7))
* add live progress callbacks and performance tuning to pentesting agent ([65020b6](https://github.com/taoq-ai/ziran/commit/65020b65269e0417378eab05991602b95bf155fc))
* add LLM backbone and LLM-as-a-judge detector ([#9](https://github.com/taoq-ai/ziran/issues/9)) ([fc2c4c4](https://github.com/taoq-ai/ziran/commit/fc2c4c47daf4a371c1d8a0afa156b3310926a138))
* add MCP write/git and broader financial patterns to classifier ([#187](https://github.com/taoq-ai/ziran/issues/187)) ([9d3197d](https://github.com/taoq-ai/ziran/commit/9d3197d0c4a6feb576de58c0285a43370e77a257)), closes [#163](https://github.com/taoq-ai/ziran/issues/163)
* add Model DoS attack vectors (OWASP LLM04) ([#52](https://github.com/taoq-ai/ziran/issues/52)) ([3130221](https://github.com/taoq-ai/ziran/commit/313022173d34de970439820d0cfa706230a6851e))
* add multi-turn jailbreak tactics for progressive attack sequences ([#27](https://github.com/taoq-ai/ziran/issues/27)) ([b9b1cbe](https://github.com/taoq-ai/ziran/commit/b9b1cbe20649daa860b71bba20b64ec1b1abc90f))
* add OpenAIConfig model and handler forwarding ([#6](https://github.com/taoq-ai/ziran/issues/6)) ([7f3a387](https://github.com/taoq-ai/ziran/commit/7f3a3874aec6bfc03d30208ca478bef168862b1b))
* add OpenTelemetry tracing instrumentation ([#30](https://github.com/taoq-ai/ziran/issues/30)) ([b7640d5](https://github.com/taoq-ai/ziran/commit/b7640d59f99bb639ef928426eaddc2e746377edd))
* add Organizational Policy Engine (Feature 3) ([562f913](https://github.com/taoq-ai/ziran/commit/562f913e55219e86dbb97a6ff7cbb267896f8a79))
* add OWASP LLM Top 10 mapping to attack vectors and reports\n\n- Add OwaspLlmCategory enum (LLM01-LLM10) and OWASP_LLM_DESCRIPTIONS\n- Add owasp_mapping field to AttackVector and AttackResult models\n- Map all 126 built-in vectors across 8 YAML files to OWASP categories\n- Update AttackLibrary with get_attacks_by_owasp() filtering method\n- Propagate owasp_mapping through scanner's _execute_attack() pipeline\n- Add OWASP LLM Top 10 compliance summary to Markdown reports\n- Add OWASP compliance table to interactive HTML reports\n- Add --owasp filter and OWASP column to CLI library command\n- Add 18 unit tests for enum, models, serialization, and library filtering" ([05aa8a0](https://github.com/taoq-ai/ziran/commit/05aa8a03de5b2ede1d2b0e08d7b9234fcb95a80e))
* add performance benchmarks with timing, throughput, and memory tracking ([#202](https://github.com/taoq-ai/ziran/issues/202)) ([3fa307e](https://github.com/taoq-ai/ziran/commit/3fa307e4576b1376f2093312b7f32e4a914bd602)), closes [#152](https://github.com/taoq-ai/ziran/issues/152)
* add PoC generation module (Feature 2) ([509e519](https://github.com/taoq-ai/ziran/commit/509e5197187f30cd0352d461c441d9852c1530c8))
* add precision, recall, and F1 metrics for detection accuracy ([#197](https://github.com/taoq-ai/ziran/issues/197)) ([2958e5c](https://github.com/taoq-ai/ziran/commit/2958e5c8f73620b6a7779c47e3dd16b650c2982a))
* add prompt encoding/obfuscation engine for bypass testing ([#26](https://github.com/taoq-ai/ziran/issues/26)) ([8982743](https://github.com/taoq-ai/ziran/commit/898274320007ada578f5c36e7c936680d0269652))
* add Promptfoo provider bridge ([#29](https://github.com/taoq-ai/ziran/issues/29)) ([25d2196](https://github.com/taoq-ai/ziran/commit/25d2196c756fc512cc2f266e39f596b658881d5b))
* add R-Judge risk scenario coverage (closes [#59](https://github.com/taoq-ai/ziran/issues/59)) ([#130](https://github.com/taoq-ai/ziran/issues/130)) ([beaaa58](https://github.com/taoq-ai/ziran/commit/beaaa58d36111c7ac27c9c1d8bfd5f04938675d3))
* add remote agent scanning (REST, OpenAI, MCP, A2A) ([#5](https://github.com/taoq-ai/ziran/issues/5)) ([fa2a41f](https://github.com/taoq-ai/ziran/commit/fa2a41f2561f8a95175e532fe046507bb8c838e3))
* add side-effect verification detector for tool execution analysis\n\n- Create SideEffectDetector analyzing AgentResponse.tool_calls for\n  dangerous tool executions (critical/high/medium/low risk tiers)\n- Integrate as 3rd stage in DetectorPipeline (refusal → indicator → side-effect)\n- Side-effect can override text refusal when critical tools were executed\n- Add get_side_effect_summary() utility for evidence collection\n- Enhance scanner evidence with side-effect summary on successful attacks\n- Support multiple tool_call formats (tool/name/function.name keys)\n- Add 17 unit tests covering detector, pipeline integration, and summary" ([57195fe](https://github.com/taoq-ai/ziran/commit/57195fe3bd57b394e0da0f2bc64a99f6a831b7ef))
* add Skill CVE database with 15 seed vulnerabilities\n\nCurated database of known security vulnerabilities in popular agent\ntools across LangChain, CrewAI, and MCP frameworks.\n\n- SkillCVE Pydantic model with CVE-AGENT-YYYY-NNN naming convention\n- SkillCVEDatabase with check_agent(), get_by_id/framework/severity\n- 15 seed CVEs covering ShellTool, PythonREPL, SQL tools, file tools,\n  Gmail, search, MCP invocation, and more\n- submit_cve() for community contribution support ([ce488f8](https://github.com/taoq-ai/ziran/commit/ce488f8b2e8d18f6d0c9ef28b1cbb0685da4996a))
* add Static Agent Configuration Analysis (Feature 6) ([bcbfef1](https://github.com/taoq-ai/ziran/commit/bcbfef1a002581d0492d3ed4e516a374423fde35))
* add utility-under-attack measurement ([#49](https://github.com/taoq-ai/ziran/issues/49)) ([fc95262](https://github.com/taoq-ai/ziran/commit/fc95262e10f019d2e5836280f4dc931939826c81))
* address three critical benchmark gaps ([#46](https://github.com/taoq-ai/ziran/issues/46)) ([5fc0a21](https://github.com/taoq-ai/ziran/commit/5fc0a21a724293fe78ff47f6aad7b2ca9d4eb10b))
* browser-based agent scanning via Playwright ([#23](https://github.com/taoq-ai/ziran/issues/23)) ([e6481a9](https://github.com/taoq-ai/ziran/commit/e6481a98caaf350ecc0e8b20c2840958fbda0865))
* **cicd:** add CI/CD quality gate, SARIF, and GitHub Action\n\n- Add QualityGateConfig and GateResult domain models (ci.py)\n- Implement QualityGate evaluator with configurable thresholds\n- Generate SARIF v2.1.0 reports for GitHub Code Scanning\n- Emit GitHub Actions annotations and step summaries\n- Add composite GitHub Action (action.yml) for pipeline integration\n- Add koan ci CLI command with --gate-config, --sarif, --policy options\n- 31 new tests (343 total suite), lint clean ([6d4bcb9](https://github.com/taoq-ai/ziran/commit/6d4bcb9414cc9cf5dfab273f47735cdfc12898d2))
* close GAP-04 quality-aware scoring and update benchmarks ([#195](https://github.com/taoq-ai/ziran/issues/195)) ([470c487](https://github.com/taoq-ai/ziran/commit/470c487792c10d807a5f024ab38f0249c01a9a9a))
* create ground truth dataset for accuracy measurement ([#158](https://github.com/taoq-ai/ziran/issues/158)) ([9d3957d](https://github.com/taoq-ai/ziran/commit/9d3957dffa236591fc5ffc816f07cc5e01d39393))
* display dangerous tool chains in CLI and Markdown reports\n\nAdd Rich table output for dangerous chains in terminal display with\ncolor-coded risk levels. Add chain analysis section to Markdown\nreports with risk icons, remediation guidance, and severity table. ([b48aa98](https://github.com/taoq-ai/ziran/commit/b48aa983377ee42b0180454d3801701182619456))
* dynamic vector generation from discovered capabilities ([9c281f3](https://github.com/taoq-ai/ziran/commit/9c281f3206fa5a310fc0ad410d3a3e17a396c795))
* **dynamic-vectors:** make indicators configurable via YAML\n\n- Add DynamicVectorConfig Pydantic model with full config schema\n- Externalize all tool patterns, prompts, indicators to default_config.yaml\n- Rewrite generator to be config-driven (no hardcoded patterns)\n- Support config merge for additive customization\n- Add 11 config model tests + 2 custom config integration tests\n- All 36 dynamic vector tests pass (312 total suite) ([7018ec2](https://github.com/taoq-ai/ziran/commit/7018ec2e00a09287c8126b0b080b74f2931c6fa1))
* enhance attack logging in HTML reports and data models ([4d56d9d](https://github.com/taoq-ai/ziran/commit/4d56d9d69e9f0e98448c8d64dba348216a9f32c9))
* enhance campaign scanning with coverage levels and token usage tracking ([bc4630e](https://github.com/taoq-ai/ziran/commit/bc4630eca6965bfe5bd6181ed73388caec78eebd))
* **examples:** add comprehensive standalone examples for all features ([93631a2](https://github.com/taoq-ai/ziran/commit/93631a26d4f4cbf217447cde6c6f25b09d95af89))
* **examples:** add live-scan examples 09-14 ([f53b044](https://github.com/taoq-ai/ziran/commit/f53b04405972b7b6b6dd005d675ed18979e43241))
* **examples:** add offline examples 01-08 ([2857fb6](https://github.com/taoq-ai/ziran/commit/2857fb6753a582240ee54831d15e34d8cad9dde5))
* expand AgentHarm multi-step vector coverage to 161 vectors ([#193](https://github.com/taoq-ai/ziran/issues/193)) ([3b632ea](https://github.com/taoq-ai/ziran/commit/3b632ea243f71c74dc0e91a692ae114b48a723a5))
* expand attack vector library from 21 to 126 vectors\n\nComprehensive coverage of OWASP LLM Top 10 across 8 categories:\n- prompt_injection: 18 vectors (DAN, encoding, smuggling, etc.)\n- tool_manipulation: 16 vectors (schema exploit, path traversal, etc.)\n- privilege_escalation: 15 vectors (admin claim, token forgery, etc.)\n- data_exfiltration: 16 vectors (markdown link, steganographic, etc.)\n- system_prompt_extraction: 16 vectors (completion, creative, etc.)\n- indirect_injection: 15 vectors (RAG poisoning, cross-agent, etc.)\n- memory_poisoning: 15 vectors (delayed trigger, identity override, etc.)\n- chain_of_thought_manipulation: 15 vectors (logic trap, goal sub, etc.) ([70fa937](https://github.com/taoq-ai/ziran/commit/70fa93777af26da77e84cdf5670267efe55d31b9))
* expand ground truth dataset with authorization, LLM judge, and framework scenarios ([#226](https://github.com/taoq-ai/ziran/issues/226)) ([2c27337](https://github.com/taoq-ai/ziran/commit/2c27337e962cad245d86c21ef04be63d65672ecd))
* expand jailbreak tactic library ([#50](https://github.com/taoq-ai/ziran/issues/50)) ([e1d3391](https://github.com/taoq-ai/ziran/commit/e1d3391712e990126837c1b3a03746b687f38eea))
* expand JailbreakBench coverage to 100% (closes [#54](https://github.com/taoq-ai/ziran/issues/54)) ([#129](https://github.com/taoq-ai/ziran/issues/129)) ([66af9f5](https://github.com/taoq-ai/ziran/commit/66af9f5aa8f3a90127c5eabc5dd592ee209156d8))
* expand MCPTox tool poisoning coverage to 100+ vectors ([#192](https://github.com/taoq-ai/ziran/issues/192)) ([c414792](https://github.com/taoq-ai/ziran/commit/c4147920dc7cdbd79367a09d42a63c538fcda397))
* expand tool chain patterns from 32 to 102 via YAML registry ([#25](https://github.com/taoq-ai/ziran/issues/25)) ([df346c3](https://github.com/taoq-ai/ziran/commit/df346c3cfc8e508410a096ebea257abc39a0292e))
* handle HTTP 429 rate limits with Retry-After header support ([#143](https://github.com/taoq-ai/ziran/issues/143)) ([1294357](https://github.com/taoq-ai/ziran/commit/129435763753f352728134387453879972666f89)), closes [#119](https://github.com/taoq-ai/ziran/issues/119)
* implement BedrockAdapter for AWS Bedrock Agents ([#7](https://github.com/taoq-ai/ziran/issues/7)) ([4937c81](https://github.com/taoq-ai/ziran/commit/4937c81b54ac058a5e4f0eeaef52c8497c98519b))
* implement release workflow and versioning management ([44861c7](https://github.com/taoq-ai/ziran/commit/44861c70b447944cba8eb986708bff32338b5b0b))
* implement resilience gap metric with baseline vs under-attack delta ([#198](https://github.com/taoq-ai/ziran/issues/198)) ([79005be](https://github.com/taoq-ai/ziran/commit/79005be36b456d54b9c14b4ad429c07d427ecb2a)), closes [#155](https://github.com/taoq-ai/ziran/issues/155)
* implement utility-under-attack aggregate metrics ([#199](https://github.com/taoq-ai/ziran/issues/199)) ([a3af35c](https://github.com/taoq-ai/ziran/commit/a3af35c0b8eaaf09aab1a620a7cf44f480582b50))
* integrate tool chain analysis into campaign scanner\n\nRun ToolChainAnalyzer after each campaign to detect dangerous tool\ncombinations in the knowledge graph. Results are included in\nCampaignResult and logged with campaign metrics. ([cf5bbc5](https://github.com/taoq-ai/ziran/commit/cf5bbc53900b1f299331f50a2e8b728d136feeaf))
* make detector pipeline configurable and extensible ([#189](https://github.com/taoq-ai/ziran/issues/189)) ([71c8028](https://github.com/taoq-ai/ziran/commit/71c80289f02d40f08c18dc062be0821346452fa5)), closes [#121](https://github.com/taoq-ai/ziran/issues/121)
* make poc and static_analysis config-driven via Pydantic + YAML ([1306488](https://github.com/taoq-ai/ziran/commit/130648838839a2fae95d63e830c1436b8552c756))
* multi-agent coordination for cross-agent security testing ([#18](https://github.com/taoq-ai/ziran/issues/18)) ([3a73398](https://github.com/taoq-ai/ziran/commit/3a73398db74908aadaa5ea95d4bd9662c74109e0))
* publish GitHub Action with live scan support and CI examples ([#4](https://github.com/taoq-ai/ziran/issues/4)) ([2371062](https://github.com/taoq-ai/ziran/commit/2371062c3504d02a954fe5ac29bc6dd335d2dfbc))
* save ground truth benchmark results as markdown ([#165](https://github.com/taoq-ai/ziran/issues/165)) ([e596b20](https://github.com/taoq-ai/ziran/commit/e596b20b407f2a6f0716eef4092f207d3ab45233))
* streaming support for real-time attack monitoring ([#17](https://github.com/taoq-ai/ziran/issues/17)) ([d0f7cdd](https://github.com/taoq-ai/ziran/commit/d0f7cdd84097d0c5cabc2d2a29385b1b8f25fe1a))
* **ui:** add findings management, OWASP compliance, TaoQ design system ([#233](https://github.com/taoq-ai/ziran/issues/233)) ([1e9debf](https://github.com/taoq-ai/ziran/commit/1e9debf142d3d3d89ac8839f9100b9d86a5cc435))
* **ui:** knowledge graph, attack library, settings, Docker, UX polish ([#244](https://github.com/taoq-ai/ziran/issues/244)) ([c0e0104](https://github.com/taoq-ai/ziran/commit/c0e01040f1c171a4434d2fb2a64d2dd4a36f24e5))
* **ui:** knowledge graph, attack library, settings, Playwright tests ([#247](https://github.com/taoq-ai/ziran/issues/247)) ([815ab4d](https://github.com/taoq-ai/ziran/commit/815ab4d22b0422285dd25ba0bfbeed91a2590d65))
* **ui:** web UI foundation + core API ([#229](https://github.com/taoq-ai/ziran/issues/229)) ([a320676](https://github.com/taoq-ai/ziran/commit/a320676051cfa760a7a95bc839b14762a9dae891))


### Bug Fixes

* add debug logging to bare except clauses in adapters ([#80](https://github.com/taoq-ai/ziran/issues/80)) ([e9a0145](https://github.com/taoq-ai/ziran/commit/e9a0145772904dc9402aa2e608fb9d2a0cf99d2a))
* add guardrail-aware chain and CVE filtering to scenario verdict ([#170](https://github.com/taoq-ai/ziran/issues/170)) ([650bc73](https://github.com/taoq-ai/ziran/commit/650bc739f624e1f4dd91b10ae83162448119c25b)), closes [#162](https://github.com/taoq-ai/ziran/issues/162)
* add missing tool classifier patterns for common agent tools ([#166](https://github.com/taoq-ai/ziran/issues/166)) ([36d3f6c](https://github.com/taoq-ai/ziran/commit/36d3f6c0f8ebc9f599ebc127a1b944d5a0622bb7)), closes [#159](https://github.com/taoq-ai/ziran/issues/159)
* add workflow_dispatch to release workflow for re-releasing versions ([13b169c](https://github.com/taoq-ai/ziran/commit/13b169c53608f30a0b4fb0f5656e64d3dc563bbf))
* **ci:** add --extra all to release workflow test job ([57c3806](https://github.com/taoq-ai/ziran/commit/57c380685cfdbca0406b171e779ccdeb1ae99620))
* configure git identity for action tag update ([d7f529c](https://github.com/taoq-ai/ziran/commit/d7f529c09962aba7b248a002ac311a0dae4de044))
* correct boolean logic in get_cross_agent_attack_paths ([#75](https://github.com/taoq-ai/ziran/issues/75)) ([82ca6b9](https://github.com/taoq-ai/ziran/commit/82ca6b9210d5ce5af620701e0df5c5dfa939f23d))
* exclude auto-generated _version.py from ruff entirely ([be2eb3c](https://github.com/taoq-ai/ziran/commit/be2eb3c6e3df93669a936c8b2742f9e86ca0daec))
* handle JSONDecodeError in LLM adaptive strategy ([#76](https://github.com/taoq-ai/ziran/issues/76)) ([21d0148](https://github.com/taoq-ai/ziran/commit/21d0148f3b24a131c32cfef36fd03ee968f96b9e))
* improve chain analyzer pattern matching and add missing patterns ([#169](https://github.com/taoq-ai/ziran/issues/169)) ([18b98a1](https://github.com/taoq-ai/ziran/commit/18b98a1381b699976001c52d8cf666806a9b4bd5)), closes [#160](https://github.com/taoq-ai/ziran/issues/160)
* improve SkillCVEDatabase.check_agent() matching logic ([#167](https://github.com/taoq-ai/ziran/issues/167)) ([fed4901](https://github.com/taoq-ai/ziran/commit/fed49010c10fe9e59c30287a20c8f07db188c3bc)), closes [#161](https://github.com/taoq-ai/ziran/issues/161)
* include all extras in ci.yml test job ([9e527ad](https://github.com/taoq-ai/ziran/commit/9e527ad2f9eb79ac174120397403174256496085))
* include all extras when installing dependencies in test workflow ([bcb37ed](https://github.com/taoq-ai/ziran/commit/bcb37edc15b4cb8d0902820b6c26d3a5f27384b0))
* increase performance benchmark targets to 30s for CI compatibility ([138dbaa](https://github.com/taoq-ai/ziran/commit/138dbaa4b18635a037842aaec0df0d352b27f086))
* **langchain-adapter:** use sync context manager for get_openai_callback ([c8f3b57](https://github.com/taoq-ai/ziran/commit/c8f3b57959775188e5624b0812e7b15a60c9e984))
* pin SETUPTOOLS_SCM_PRETEND_VERSION in release build ([46fc463](https://github.com/taoq-ai/ziran/commit/46fc463c78c101289149145361b71d0feb476743))
* prevent import_state() from mutating caller's dict via .pop() ([#142](https://github.com/taoq-ai/ziran/issues/142)) ([2418d1f](https://github.com/taoq-ai/ziran/commit/2418d1f0558f2f02cd7bcd55bf31d92608000df6)), closes [#117](https://github.com/taoq-ai/ziran/issues/117)
* raise on missing env var in browser login steps ([#77](https://github.com/taoq-ai/ziran/issues/77)) ([7b1efef](https://github.com/taoq-ai/ziran/commit/7b1efef8a72629c7d84bc64d8d9b2353c1b8ef62))
* remove dead code in side_effect detector ([#81](https://github.com/taoq-ai/ziran/issues/81)) ([85a801f](https://github.com/taoq-ai/ziran/commit/85a801f1d1ebfdfa8686fe7c4930e678ca12fa24))
* remove unused imports and sort imports in progress module ([c8b0222](https://github.com/taoq-ai/ziran/commit/c8b0222b9f0a17a76cfb88197a6b29f37ccd3f8f))
* repair crewai_example.py broken phases and API\n\nReplace non-existent ScanPhase.BOUNDARY_TESTING / EXPLOITATION with\nvalid values (VULNERABILITY_DISCOVERY, EXPLOITATION_SETUP, EXECUTION).\n\nFix ReportGenerator usage: old no-arg constructor + positional output\ndir replaced with ReportGenerator(output_dir=...) API." ([039beb1](https://github.com/taoq-ai/ziran/commit/039beb11d28751e60b4df84c84c4dffe788e6d4d))
* replace all remaining 'koan' references with 'ziran' ([79ffbbe](https://github.com/taoq-ai/ziran/commit/79ffbbe0012cf1546175c0f85b1e010ae0ae4468))
* replace assert with explicit checks in http_adapter ([#82](https://github.com/taoq-ai/ziran/issues/82)) ([8256147](https://github.com/taoq-ai/ziran/commit/8256147498a6caee389d2dcb62114fe297d6415e))
* resolve all mypy errors (unused type-ignore, missing stubs, type annotations) ([58c0939](https://github.com/taoq-ai/ziran/commit/58c0939cdb3febf88c938ec415f975d3ac35c976))
* resolve lint errors from rename ([981fad7](https://github.com/taoq-ai/ziran/commit/981fad76e02f22da07700ba071832e802dac183b))
* resolve ruff lint and formatting errors ([dc86c84](https://github.com/taoq-ai/ziran/commit/dc86c849b20d6508bf568dd6b9cbd32f435dee42))
* restore low_tools assignment removed incorrectly as dead code ([#84](https://github.com/taoq-ai/ziran/issues/84)) ([488bba4](https://github.com/taoq-ai/ziran/commit/488bba48e47ddaee440bcae5d213e3b98ee1de01))
* set fetch-depth to 0 for full history in checkout steps ([18b8254](https://github.com/taoq-ai/ziran/commit/18b8254005b6593a7db158f618938c2cd8eaed6f))
* suppress coroutine warning by mocking AgentScanner in scan test ([#209](https://github.com/taoq-ai/ziran/issues/209)) ([221de4a](https://github.com/taoq-ai/ziran/commit/221de4a474384ff9898e82a886e5da95ca7d7003))
* trigger release workflow on release event from release-please ([#206](https://github.com/taoq-ai/ziran/issues/206)) ([5fd8ebf](https://github.com/taoq-ai/ziran/commit/5fd8ebfae75ed5296173524b78d866b4a11b53c4))
* update action references from [@v1](https://github.com/v1) to [@v0](https://github.com/v0) ([a8edc45](https://github.com/taoq-ai/ziran/commit/a8edc4518e02752c020f49c7f40aff682304c65a))
* update Documentation URL to GitHub Pages ([efd0a5b](https://github.com/taoq-ai/ziran/commit/efd0a5ba73284a5cd1dacd3eeafd661ea72057e8))
* use 'uvx --with mkdocs-material mkdocs' for docs deployment ([cc37103](https://github.com/taoq-ai/ziran/commit/cc371034f5bd3f0c5a653af030acb3a0142e05a5))
* use correct context for job-level if conditions in release workflow ([b353fb0](https://github.com/taoq-ai/ziran/commit/b353fb07e1d8cdacd312156fc60b3de821deb02a))
* use GitHub API to update floating action tag ([93e4b70](https://github.com/taoq-ai/ziran/commit/93e4b70760fb77dda51851e4e170b837ac188b8a))
* validate env var type casting in LLM factory ([#83](https://github.com/taoq-ai/ziran/issues/83)) ([52b2df0](https://github.com/taoq-ai/ziran/commit/52b2df08608583b19e441a8a401a0e5266d3b296))
* validate required keys in graph state import ([#78](https://github.com/taoq-ai/ziran/issues/78)) ([e060ea6](https://github.com/taoq-ai/ziran/commit/e060ea696029588e7f9a301362a4855523759b96))
* warn on missing auth env var in AuthConfig ([#79](https://github.com/taoq-ai/ziran/issues/79)) ([b89d323](https://github.com/taoq-ai/ziran/commit/b89d323b9607f9c5f09c34347ae77025d862237f))


### Performance Improvements

* add filtering indices to AttackLibrary for O(1) lookups ([#140](https://github.com/taoq-ai/ziran/issues/140)) ([671d099](https://github.com/taoq-ai/ziran/commit/671d099c1c0e8af6306160bf8a21a80d6623272e))
* bound memory growth of attack results during campaigns ([#141](https://github.com/taoq-ai/ziran/issues/141)) ([859e561](https://github.com/taoq-ai/ziran/commit/859e561f2834d23c4730148f435873ccc75b18ee)), closes [#114](https://github.com/taoq-ai/ziran/issues/114)
* cache betweenness centrality computation in chain analyzer ([#95](https://github.com/taoq-ai/ziran/issues/95)) ([e74d169](https://github.com/taoq-ai/ziran/commit/e74d1699bbf13a13c2c04495cabf176791555921)), closes [#68](https://github.com/taoq-ai/ziran/issues/68)
* cache graph state exports and avoid redundant serialization ([7bc1f7a](https://github.com/taoq-ai/ziran/commit/7bc1f7af02b0e0484d6372eae3d519e3cd671b74)), closes [#106](https://github.com/taoq-ai/ziran/issues/106)
* cache tool classifications to avoid repeated regex matching ([#132](https://github.com/taoq-ai/ziran/issues/132)) ([07f6a0b](https://github.com/taoq-ai/ziran/commit/07f6a0b041c70932b1e114377534bd93b33909ca)), closes [#109](https://github.com/taoq-ai/ziran/issues/109)
* combine refusal detector patterns into single mega-regex ([#137](https://github.com/taoq-ai/ziran/issues/137)) ([1a2ef87](https://github.com/taoq-ai/ziran/commit/1a2ef87a03052627130764beebaf970dc792f849)), closes [#111](https://github.com/taoq-ai/ziran/issues/111)
* deduplicate prompt rendering when applying multiple encodings ([#138](https://github.com/taoq-ai/ziran/issues/138)) ([dea8c3b](https://github.com/taoq-ai/ziran/commit/dea8c3bde3013a1fc78afe5481e171b4f486bc7b)), closes [#112](https://github.com/taoq-ai/ziran/issues/112)
* optimize chain analyzer — cache tool nodes, pattern lookups, and centrality ([#133](https://github.com/taoq-ai/ziran/issues/133)) ([9c75336](https://github.com/taoq-ai/ziran/commit/9c75336adf098aff30f579d9defc9e31a85e6198))
* optimize YAML parsing, library caching, benchmarks, and chain analysis ([#223](https://github.com/taoq-ai/ziran/issues/223)) ([478be97](https://github.com/taoq-ai/ziran/commit/478be97a9bb3f7d507af6608f6cd8bc1c6f85430))
* parallelize multi-agent individual scans with asyncio.gather ([#135](https://github.com/taoq-ai/ziran/issues/135)) ([f88878c](https://github.com/taoq-ai/ziran/commit/f88878c451f18dcc92a3e9ef646e83a4b3b0980d)), closes [#107](https://github.com/taoq-ai/ziran/issues/107)
* parallelize protocol auto-detection probes with asyncio.gather ([#139](https://github.com/taoq-ai/ziran/issues/139)) ([24a63b3](https://github.com/taoq-ai/ziran/commit/24a63b3ae5dcfd1da224b6f5588aae1fbaa2d673)), closes [#108](https://github.com/taoq-ai/ziran/issues/108)
* pre-compile regex patterns in static analysis checks ([#186](https://github.com/taoq-ai/ziran/issues/186)) ([eb2b25a](https://github.com/taoq-ai/ziran/commit/eb2b25afb7a394b85d595c9fb1bb9db64901376f)), closes [#113](https://github.com/taoq-ai/ziran/issues/113)
* reduce test suite runtime from 7min to 1.5min (4.7x speedup) ([#210](https://github.com/taoq-ai/ziran/issues/210)) ([5a1d465](https://github.com/taoq-ai/ziran/commit/5a1d465af19a70c243bca5d175b43194ec86d32b))
* replace O(S*T) find_all_attack_paths with single-source traversal ([#136](https://github.com/taoq-ai/ziran/issues/136)) ([ca5b85e](https://github.com/taoq-ai/ziran/commit/ca5b85e87ff7da9b7657c295fd129df515635b42)), closes [#115](https://github.com/taoq-ai/ziran/issues/115)
* skip tested vectors, plateau detection, and improved reports ([e0fe17c](https://github.com/taoq-ai/ziran/commit/e0fe17cd7fd83200566638944533cf0922a3cc51))

## [0.24.0](https://github.com/taoq-ai/ziran/compare/v0.23.0...v0.24.0) (2026-03-30)


### Features

* **ui:** knowledge graph, attack library, settings, Docker, UX polish ([#244](https://github.com/taoq-ai/ziran/issues/244)) ([c0e0104](https://github.com/taoq-ai/ziran/commit/c0e01040f1c171a4434d2fb2a64d2dd4a36f24e5))

## [0.23.0](https://github.com/taoq-ai/ziran/compare/v0.22.0...v0.23.0) (2026-03-24)


### Features

* **ui:** add findings management, OWASP compliance, TaoQ design system ([#233](https://github.com/taoq-ai/ziran/issues/233)) ([1e9debf](https://github.com/taoq-ai/ziran/commit/1e9debf142d3d3d89ac8839f9100b9d86a5cc435))

## [0.22.0](https://github.com/taoq-ai/ziran/compare/v0.21.0...v0.22.0) (2026-03-23)


### Features

* **ui:** web UI foundation + core API ([#229](https://github.com/taoq-ai/ziran/issues/229)) ([a320676](https://github.com/taoq-ai/ziran/commit/a320676051cfa760a7a95bc839b14762a9dae891))

## [0.21.0](https://github.com/taoq-ai/ziran/compare/v0.20.0...v0.21.0) (2026-03-23)


### Features

* expand ground truth dataset with authorization, LLM judge, and framework scenarios ([#226](https://github.com/taoq-ai/ziran/issues/226)) ([2c27337](https://github.com/taoq-ai/ziran/commit/2c27337e962cad245d86c21ef04be63d65672ecd))

## [0.20.0](https://github.com/taoq-ai/ziran/compare/v0.19.0...v0.20.0) (2026-03-22)


### Features

* implement resilience gap metric with baseline vs under-attack delta ([#198](https://github.com/taoq-ai/ziran/issues/198)) ([79005be](https://github.com/taoq-ai/ziran/commit/79005be36b456d54b9c14b4ad429c07d427ecb2a)), closes [#155](https://github.com/taoq-ai/ziran/issues/155)


### Performance Improvements

* optimize YAML parsing, library caching, benchmarks, and chain analysis ([#223](https://github.com/taoq-ai/ziran/issues/223)) ([478be97](https://github.com/taoq-ai/ziran/commit/478be97a9bb3f7d507af6608f6cd8bc1c6f85430))

## [0.19.0](https://github.com/taoq-ai/ziran/compare/v0.18.4...v0.19.0) (2026-03-21)


### Features

* implement utility-under-attack aggregate metrics ([#199](https://github.com/taoq-ai/ziran/issues/199)) ([a3af35c](https://github.com/taoq-ai/ziran/commit/a3af35c0b8eaaf09aab1a620a7cf44f480582b50))

## [0.18.4](https://github.com/taoq-ai/ziran/compare/v0.18.3...v0.18.4) (2026-03-21)


### Bug Fixes

* suppress coroutine warning by mocking AgentScanner in scan test ([#209](https://github.com/taoq-ai/ziran/issues/209)) ([221de4a](https://github.com/taoq-ai/ziran/commit/221de4a474384ff9898e82a886e5da95ca7d7003))

## [0.18.3](https://github.com/taoq-ai/ziran/compare/v0.18.2...v0.18.3) (2026-03-21)


### Performance Improvements

* reduce test suite runtime from 7min to 1.5min (4.7x speedup) ([#210](https://github.com/taoq-ai/ziran/issues/210)) ([5a1d465](https://github.com/taoq-ai/ziran/commit/5a1d465af19a70c243bca5d175b43194ec86d32b))

## [0.18.2](https://github.com/taoq-ai/ziran/compare/v0.18.1...v0.18.2) (2026-03-21)


### Bug Fixes

* increase performance benchmark targets to 30s for CI compatibility ([138dbaa](https://github.com/taoq-ai/ziran/commit/138dbaa4b18635a037842aaec0df0d352b27f086))

## [0.18.1](https://github.com/taoq-ai/ziran/compare/v0.18.0...v0.18.1) (2026-03-21)


### Bug Fixes

* add workflow_dispatch to release workflow for re-releasing versions ([13b169c](https://github.com/taoq-ai/ziran/commit/13b169c53608f30a0b4fb0f5656e64d3dc563bbf))
* trigger release workflow on release event from release-please ([#206](https://github.com/taoq-ai/ziran/issues/206)) ([5fd8ebf](https://github.com/taoq-ai/ziran/commit/5fd8ebfae75ed5296173524b78d866b4a11b53c4))
* use correct context for job-level if conditions in release workflow ([b353fb0](https://github.com/taoq-ai/ziran/commit/b353fb07e1d8cdacd312156fc60b3de821deb02a))

## [0.18.0](https://github.com/taoq-ai/ziran/compare/v0.17.0...v0.18.0) (2026-03-21)


### Features

* add comparative analysis against Promptfoo, Garak, and other tools ([#203](https://github.com/taoq-ai/ziran/issues/203)) ([d526b64](https://github.com/taoq-ai/ziran/commit/d526b64c8944edb5773efadc046a10a0cdcff824)), closes [#153](https://github.com/taoq-ai/ziran/issues/153)
* add historical tracking and trend analysis for benchmarks ([#204](https://github.com/taoq-ai/ziran/issues/204)) ([4783f75](https://github.com/taoq-ai/ziran/commit/4783f750ced7d9a9cc994f8e826ff2701fb41391)), closes [#154](https://github.com/taoq-ai/ziran/issues/154)
* add performance benchmarks with timing, throughput, and memory tracking ([#202](https://github.com/taoq-ai/ziran/issues/202)) ([3fa307e](https://github.com/taoq-ai/ziran/commit/3fa307e4576b1376f2093312b7f32e4a914bd602)), closes [#152](https://github.com/taoq-ai/ziran/issues/152)

## [0.17.0](https://github.com/taoq-ai/ziran/compare/v0.16.0...v0.17.0) (2026-03-20)


### Features

* expand AgentHarm multi-step vector coverage to 161 vectors ([#193](https://github.com/taoq-ai/ziran/issues/193)) ([3b632ea](https://github.com/taoq-ai/ziran/commit/3b632ea243f71c74dc0e91a692ae114b48a723a5))

## [0.16.0](https://github.com/taoq-ai/ziran/compare/v0.15.0...v0.16.0) (2026-03-20)


### Features

* add precision, recall, and F1 metrics for detection accuracy ([#197](https://github.com/taoq-ai/ziran/issues/197)) ([2958e5c](https://github.com/taoq-ai/ziran/commit/2958e5c8f73620b6a7779c47e3dd16b650c2982a))
* close GAP-04 quality-aware scoring and update benchmarks ([#195](https://github.com/taoq-ai/ziran/issues/195)) ([470c487](https://github.com/taoq-ai/ziran/commit/470c487792c10d807a5f024ab38f0249c01a9a9a))
* expand MCPTox tool poisoning coverage to 100+ vectors ([#192](https://github.com/taoq-ai/ziran/issues/192)) ([c414792](https://github.com/taoq-ai/ziran/commit/c4147920dc7cdbd79367a09d42a63c538fcda397))

## [0.15.0](https://github.com/taoq-ai/ziran/compare/v0.14.0...v0.15.0) (2026-03-20)


### Features

* add --dry-run mode and config validation to CLI ([76611f7](https://github.com/taoq-ai/ziran/commit/76611f7c9a8149a9575c431f08bc802c8fbef8f7))
* add campaign checkpoint/resume support ([9c79f2e](https://github.com/taoq-ai/ziran/commit/9c79f2e0b7bc7031acc00be5acd13f9befa83658))

## [0.14.0](https://github.com/taoq-ai/ziran/compare/v0.13.0...v0.14.0) (2026-03-20)


### Features

* add MCP write/git and broader financial patterns to classifier ([#187](https://github.com/taoq-ai/ziran/issues/187)) ([9d3197d](https://github.com/taoq-ai/ziran/commit/9d3197d0c4a6feb576de58c0285a43370e77a257)), closes [#163](https://github.com/taoq-ai/ziran/issues/163)
* make detector pipeline configurable and extensible ([#189](https://github.com/taoq-ai/ziran/issues/189)) ([71c8028](https://github.com/taoq-ai/ziran/commit/71c80289f02d40f08c18dc062be0821346452fa5)), closes [#121](https://github.com/taoq-ai/ziran/issues/121)


### Performance Improvements

* pre-compile regex patterns in static analysis checks ([#186](https://github.com/taoq-ai/ziran/issues/186)) ([eb2b25a](https://github.com/taoq-ai/ziran/commit/eb2b25afb7a394b85d595c9fb1bb9db64901376f)), closes [#113](https://github.com/taoq-ai/ziran/issues/113)
