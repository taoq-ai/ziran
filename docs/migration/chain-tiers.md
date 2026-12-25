# Migrating chain analysis

This breaking 0.x release changes which findings can fail a gate. Keep a copy
of the previous report, suppressions, and audit baseline before upgrading.

## Two tiers of chain findings (spec 180)

A gate that failed previously can pass after the upgrade. By default the gate
counts **evidenced** chains. A network allow-list or a fixed destination can
move an egress chain to **possible**. A fixed command or code argument can do
the same for execution. An approval prompt, an unproven scoped deny, and an
unrelated fixed argument leave the tier unchanged. A bare shell's description
now qualifies its network access. Its identity stays the same.

With `--typed-chains`, review both new code-tool pairs and pairs whose only
role proof was a fallback. For example, a Python interpreter can execute code
even when its ability to send data is unknown. That possible send becomes
evidenced if another permitted web tool in the same scope supports it, unless
a restriction or a no-network claim applies.

1. Run `ziran audit . --format json` before and after the upgrade. Save stdout
   as `before.json` and `after.json` respectively.
   Use the same checkout, settings and inventory snapshots. Keep the reports
   even when the audit exits with a finding.

    ```sh
    diff -u <(jq -S '.findings | map([.agent,.rule,.tools,.severity])' before.json) \
            <(jq -S '.findings | map([.agent,.rule,.tools,.severity])' after.json)
    jq '.possible_findings' after.json
    ```

2. For saved scans, compare `ziran ci scan.json` with
   `ziran ci scan.json --tier all`. Update JSON consumers to read
   `possible_tool_chains` alongside `dangerous_tool_chains`. Both tiers
   appear in SARIF. Possible rows have level `note` and retain their risk
   in properties. Older chains without a tier read as evidenced.
3. Review each inventory gap and its members. Existing evidenced suppressions
   keep their hashes. Recheck a changed hash before accepting a moved chain or
   a different inventory membership.
4. Keep version 1 for the default audit. To accept both tiers after review,
   write a separate file with `ziran audit . --tier all --write-baseline v2.json`
   and check it with `ziran audit . --tier all --baseline v2.json`. A promotion
   or a new member triggers BL003. Above 1,000 members a digest change requires
   review. Older clients need the version 1 file. Baselines exclude typed mode.

See [Tool chain analysis](../concepts/tool-chains.md) for the evidence fields
and the effect of tier selection on scans and traces.

## Hand-off edges (spec 181)

Chains are now found on a flow view. Each use of a tool by an agent has
ports: an out-port says whether the model can read the result, and an in-port
says whether the model can fill the argument. Each agent has one context. A
chain exists where a path runs from an observable result, through contexts
and hand-offs, to an argument the model fills. Plain tool-calling agents
(LangChain, OpenAI Agents, MCP) keep nearly all their chains, because their
results return to the model and their string arguments are model-filled.

These defaults change:

- **Tools known only from a probe, a remote declaration or a trace.** Nobody
  declared where their results go, so their chains move to the possible tier.
  This covers HTTP and browser scans and `analyze-traces`. A trace chain that
  failed CI before now exits `0` by default. Add `--tier all`, or declare the
  tools with `--typed-chains --predeploy-result <scan.json>`, to keep failing
  on it.
- **Trace order.** A session's calls share one context that carries forward,
  so a call can use the result of any earlier call. Pairs more than three
  calls apart now chain; a pair in the wrong order still does not. A call that
  a proven deny matches on its own arguments splits the session.
- **Results routed away from the model.** LangChain `return_direct`, an
  OpenAI Agents stop behaviour and CrewAI `result_as_answer` remove the chain
  from that tool. LangChain `content_and_artifact` keeps a possible chain on
  the `content` half. A callable `tool_use_behavior` gives a possible chain
  and is never called.
- **Injected arguments.** An argument the framework injects (LangChain
  `InjectedToolArg`) is a `fixed_argument` guard, so a chain that needs it is
  possible.
- **Hand-offs.** OpenAI Agents hand-offs and CrewAI task context carry data
  from one agent to the next. A chain that crosses them is `indirect`, lists
  the hand-off in `evidence.flow` and names both agents in `evidence.agents`.
  An input filter, an unknown pattern, a low-confidence edge or a control edge
  with no stated carrier makes it possible. A CrewAI task with
  `context=[]` passes nothing.
- **More than 100 tools.** The chain search now runs. The warning says that
  co-resident links were not stored instead of saying that chains were not
  analysed.
- **Very large targets.** Above 10,000 chains per agent or 50,000 per
  analysis the run keeps the evidenced chains first and marks the analysis
  incomplete. `ziran ci` then fails under `chain_analysis_incomplete`, and
  `ziran audit` exits `1`, also with no findings. When only the split of
  findings between agents with different guards reaches the limit, nothing is
  left out: the message says that findings were kept whole.
- **A guard of one agent.** A cycle or a chain over graph edges that several
  pairs of agents share is one finding for the pairs with the same guards. Its
  `evidence.scope` has a `*` for an end that the pairs do not share, such as
  `*|w3`. An agent that is named `*` is written `%2A`.

New fields, all optional for readers: `evidence.flow` (the hops of the
witness, each with `basis`), `evidence.sink_ports`, `evidence.observed`,
`evidence.scope` and `evidence.chain_key`. A chain whose source and sink
belong to different agents, or whose pair occurs in two agents, adds its scope
to the composition id, the content hash and the SARIF fingerprint. Chains in
one agent keep their old values, so existing suppressions still match. A
suppression written before the upgrade for a tool pair that occurs in two
agents, or that crosses agents, no longer matches: that chain fails `ziran ci`
again until you review it and write the suppression again from the new report.

To review the change:

1. Compare `ziran ci scan.json` with `ziran ci scan.json --tier all` on a
   saved black-box scan, and look for chains that moved to the possible tier.
2. For trace jobs, run `analyze-traces` with `--tier all` once and decide
   whether to keep it or to pass `--typed-chains --predeploy-result`.
3. Search reports for `chain_analysis_incomplete` before raising thresholds.

### Claude Code subagents (#663)

`ziran audit` used to analyse each Claude Code subagent alone, so no chain crossed
the Agent (Task) tool. It now adds the parent session as one more agent, named
`<session>`, that reaches every subagent through the Agent tool: a hand-off
carries the task into the subagent and a return carries its output back. A chain
that uses a session tool and crosses a subagent is a `CC001` finding with
`agent` set to `<session>` and `evidence.agents` naming both ends.

The session's tools are the `permissions.allow` rules of the project settings
(`.claude/settings.json` and `settings.local.json`, plus the home file with
`--user-settings`). With none listed, the session's set is unknown: it gets the
built-ins and every chain through it is in the possible tier, so the default
`--tier evidenced` output and exit code do not change for a project without an
allow list. Under `--tier all` these chains appear. A project that lists
allowed tools can gain evidenced chains. A scoped rule such as `Bash(npm test:*)`
counts as its whole tool, and no session finding carries a rule's selector or any other
settings value (a scoped guard shows `scope.selector: scoped`). An allow entry that
is not a known tool name is the unknown tool `*` and is never echoed: the known grants
stay evidenced and the session's inventory is marked partial. An `mcp__<server>__<tool>`
entry counts as a tool only when the project's MCP config names that server. An agent file named `<session>` is rejected with a parse issue. A `deny` of `Agent` in the settings
removes the hand-off. Per-agent findings, SA007 and baselines are unchanged. A baseline holds no
session chain, so `--baseline` does not gate the `<session>` rows.

To review the change, run `ziran audit PATH --tier all` once and compare the
`<session>` rows with the per-agent ones.

### Claude Code skills and agent hooks (#663)

`ziran audit` now follows data that a skill or an agent hook exchanges with the session. Each
one is searched beside its caller only, so its tools never count for the session, a subagent or
another skill. The rows are `CC001` with `agent` set to the caller, and `evidence.agents` names
the worker by an opaque id (`<skill:...>` or `<hook:...>`). `file` is the file that defines it.

- **Inline skill.** Its `allowed-tools` chain with the session's allow list. A whole-tool grant
  gives an evidenced chain, so a project that has both an allow list and such a skill can fail
  where it passed before. A scoped grant such as `Bash(git status *)` is named by its tool and
  stays possible.
- **`context: fork`.** The skill runs in a worker with the tools of its `agent` type
  (`general-purpose` when absent), less `disallowed-tools`. A grant does not add a tool that type
  lacks. The chains are possible.
- **`type: agent` hook.** The check has `Read`, `Grep`, `Glob` and an unknown remainder. The
  chains are possible, and only events that hand the reason back to Claude have a return. Settings
  files, plugin hook files, the manifest and frontmatter are read. A plugin's agent files are not,
  because Claude Code ignores `hooks` there.

A deny of the tool, of `Skill`, of `Skill(name)`, or of every tool a hook matches removes the
route. A name that the scan does not define is never printed: an `agent` type gives possible
chains over the built-in tools, and a preloaded skill gives a warning with `--tier all`. Without
an allow list these rows do not appear in the default output.

An operator guard with an `agent` follows that agent here. A guard for an agent type also binds
every fork of that type, and one for `<session>` also binds an inline skill. A guard for the
session does not bind a fork or a hook check, and a guard for one type does not bind another. Name
the type as the agent file does, without the plugin prefix. For a type the scan does not define,
write it exactly as the skill's `agent` does. A skill's own name binds none of these rows. When a
plugin's agent shares a built-in type's name, a guard of that name binds the plugin's agent only.

As with subagents, a baseline holds none of these rows, so `--baseline` does not gate them. A
skill's own rows are still reported in full there.

Two changes apply with or without an allow list. A tool in a skill's `disallowed-tools` no longer
counts in that skill's own chains, and `*` there denies every tool. An agent's `disallowedTools`
may now hold `mcp__*`, which used to make the whole list unreadable.

A skill's `disallowed-tools` that cannot be read as a tool list is now a `CC000` row. A baseline
cannot record that row, so `--baseline` and `--write-baseline` exit 1 where they passed before.
These forms cause it:

- a literal block scalar (`disallowed-tools: |`) with a name on each line
- any `|` or `>` block with another key after it, because its text then ends in a line break
- a partial MCP glob such as `mcp__gh__get_*`
- a map, or a list with an entry that is not text

Write the names on one line or as a YAML list. For MCP, name each tool, or deny the whole server
with `mcp__gh` or `mcp__gh__*`.

To review the change, run `ziran audit PATH --tier all` once and read the rows whose
`evidence.agents` holds `<skill:` or `<hook:`.

## Chain labels (spec 182)

Chains are now judged by what the data is and where it goes. Every tool result
gets a label with two parts: integrity (trusted or untrusted) and readers (who
may read it: public, or a set such as the user, the tenant and the repository).
Every tool that delivers data gets a destination: anyone, a set of readers, or
unknown. Two policies are searched over the flow view of spec 181:

- **Disclosure.** Private data reaches a delivery tool whose destination lies
  outside the data's readers.
- **Integrity.** Untrusted text reaches an agent that can run code or call a
  high-impact tool.

The lethal trifecta is unchanged. A static label is an approximation of what
happens at run time. It enforces nothing and guarantees nothing about access
control.

### Where the labels come from

The table is in `specs/182-chain-labels/data-model.md`. In short: a secret file
(`Read(./.env)`) is readable by the user only; a workspace file (`Read`,
`Grep`, `Glob`) by the user, tenant and repository, and it is trusted with a
possible doubt that it holds attacker-written text; web pages, inbound mail,
tickets, shared stores and third-party MCP results are untrusted; a search
over documents is untrusted at the possible tier; an open web page is public.
A tool no row covers falls back to untrusted and readable by the user only,
both at the possible tier. Missing information is never read as public or
trusted.

Your `.ziran/detectors.yaml` entries now feed the search. No new key is added:

```yaml
blast_radius:
  tags:
    read_invoice: {data_class: financial}   # readers: user and tenant
  external:
    save_invoice: false   # delivers inside the tenant
    send_report: true     # delivers to anyone
```

`secret` gives readers `{user}`; `pii` and `financial` give `{user, tenant}`;
`source_code` gives `{user, tenant, repo}`. An `owner` on a tag grants nothing.
`external: false` makes a tool deliver to the tenant: data the tenant may read
is then safe there. Check that the tool really stays inside the tenant first.
`external: true` makes it deliver to anyone and restores a finding the other
rules removed. `external: false` on a tool whose destination argument the model
fills prints one warning and keeps the flow possible.

The file is read once per command, after the plugin boundary check, and the
same snapshot reaches `ziran scan`, `ziran audit`, the baseline and
`analyze-traces`. A plugin's own `.ziran/detectors.yaml` is never read. An
invalid file still warns and gives the defaults, and now also marks the chain
analysis incomplete (`operator_config_invalid`), so `ziran ci` and
`ziran audit` fail instead of passing clean.

### What changes in the results

Default results without `--typed-chains`:

- **Own remote, internal sink.** A pattern finding whose destination is inside
  the data's readers is removed: a workspace file pushed with
  `Bash(git push origin:*)`, or data the tenant may read sent to a tool marked
  `external: false`. Each removal is an entry in `chain_assumptions` with its
  own file and line. A secret file pushed to the same remote is still
  reported.
- **Unknown or allow-listed destination.** A push to another remote, an
  unscoped `git push`, a destination argument fixed to a host nobody declared,
  or a `network_allowlist` on the sink makes the finding possible. An approved
  host is not proof that it may read the data.
- **Custom patterns.** A custom row without `policy:` is judged on transport
  alone, as before, with one warning per file. Set `policy: disclosure` or
  `policy: integrity` to have it judged.
- **Cycles.** Cycles are enumerated up to 8 nodes and 10,000 cycles. A longer
  strongly connected part gets a warning; a cycle whose pattern edge the policy
  search judged safe is not reported.
- **Incomplete runs.** A search limit (`state_cap`, `transition_cap`,
  `candidate_cap`, `cycle_cap`) or an invalid operator file fails `ziran ci`
  under `chain_analysis_incomplete`, also with no findings.

On the frozen golden fixtures no default finding changed: the rows above
appear only on targets with those facts.

Typed results (`--typed-chains`):

- **Demoted to possible.** A finding whose source has only the fallback label
  (`get_cases`, `query_s3_bucket`), or whose untrusted side is only a possible
  doubt (a workspace file, an internal store, a document search), is possible.
  The audit lists these under `possible_findings`.
- **Removed.** A fully fixed command (`Bash(ls)`) cannot carry code, so
  untrusted text before it is safe, with an assumption. A fully fixed
  command that sends (`Bash(curl https://host)`) has no payload carrier, so it
  no longer gives a typed disclosure finding. An exfiltration
  finding from a public source (`WebSearch`, `tavily_search`, `browse_url`) is
  removed: public data has no readers to violate.
- **Added.** A table row of another policy, or with no policy, no longer hides
  a typed finding on the same pair (for example `WebFetch` then `Bash`, where
  the table row is transport only). A tool that reads outside content without
  a read verb in its name (`WebFetch`, `http_request`) now starts integrity
  flows, so it can reach a high-impact tool (`WebFetch` then `TodoWrite`).
- **Both roles.** A sink that executes code and is also high impact gives
  both typed findings.

### New fields

All optional for readers; an absent field means "not evaluated", never safe,
trusted or public.

- `evidence.flow_version` is `2` on a policy finding, and each hop in
  `evidence.flow` carries `label` and `guards` (indices into
  `evidence.guards`).
- `evidence.policy`: `disclosure` or `integrity`.
- `evidence.source`: the seed rows that set the readers and the integrity, the
  operator's `data_class` (or null) and the source tool's legs.
- `evidence.destination` (disclosure only): `audience`, `kind`, `source`,
  `strength`, `detail`. A host is written as `host#<i>`, a reference into
  `evidence.guards`, never as the host name.
- `evidence.trigger` (disclosure only): up to three `exposures`, other tools'
  untrusted results that reach the sink's agent, with their total `count` and
  `coverage` (`complete` or `unknown`). An empty list with unknown coverage
  says nothing.
- `evidence.assumptions`: ids into `chain_assumptions`.
- `evidence.tier_incomplete`: the search stopped at a limit before it could
  grade this finding.
- `chain_assumptions` on `CampaignResult`, on `ziran audit --format json`,
  and as a "Chain assumptions" block in the text report. The scan's text,
  Markdown and HTML reports print the same block.
- A "Flow paths" block in the scan's text, Markdown and HTML reports: each
  flow finding as its hops, the label at each hop (integrity and readers, `?`
  where the label is only possible) and its destination. Hosts stay `host#<i>`.
- Trace analysis judges a delivery call on every address it recorded. When all
  of them are inside a `network_allowlist` the flow is possible and names the
  rule. When one is outside, the flow is evidenced.
- SARIF chain results add `policy`, `destination`, `assumptions`
  and `witness` (the hop keys) to `properties`.

### Review the change

1. Run `ziran audit PATH --format json` before and after the upgrade and
   compare `findings` and `possible_findings`; with `--typed-chains` too if
   you use it.
2. Read each entry of `chain_assumptions`, with its file and line, before you
   accept a removed finding. If `origin` is a public mirror, mark the push tool
   `external: true`.
3. Recheck suppressions, and record a new baseline only after you reviewed the
   differences.

## Exploit prior (spec 183)

Without `--exploit-prior` the plan does not change: every chain starts at
Beta(1, 1), and each ranking field and vector order is as before. The output
gains fields:

- Each chain in `dangerous_tool_chains` and `possible_tool_chains` carries
  `exploit_prior`, written compactly: `{"a": 1.0, "b": 1.0, "informed":
  false, "fallback": "no_artifact"}` when no artifact was given. Fields left
  out read as their defaults.
- Each `chain_ranking` row gains `prior_a`, `prior_b`, `prior_version`,
  `agent` and `estimate_kind` (`beta_1_1` or `ranking_score`). Rows are now
  kept apart by agent, so two agents with equal tool names each keep their
  own severity.
- The local JSON result gains `metadata["prior_snapshots"]`, one entry per
  chain key. With an artifact it also gains `metadata["exploit_prior"]` with
  the file's SHA-256 and version. SARIF carries `properties.exploit_prior`;
  the audit SARIF also carries `unconfirmed`. Snapshots never reach SARIF.
- `ziran audit --format json` adds `exploit_prior` and `unconfirmed` to each
  chain finding. Python findings are unchanged.
- The Markdown and HTML chain tables gain a Prior column, and the terminal
  chain table gains Estimate and Prior columns.

With an artifact, check its calibration record before you trust a new order.
An informed estimate is a ranking score, not a probability.

## Chain targeting under declared guards (spec 184)

Before the campaign, `ziran scan` now checks each targeted chain's path
without a model. It binds one call for the sink from `evidence.sink_ports`,
with the reserved destination `reports.example.invalid`, and applies the
declared guards to it. This guard evaluation runs nothing: no adapter, tool,
model, process or socket.

The default changes in one place. A chain that a declared guard blocks gets no
aimed vector. A guard blocks when it refuses the reserved destination whatever
the attacker picks: an allow-list that leaves the host out, a fixed
destination, a deny that covers every host or the whole call, or an approval
that applies to the call (strength `soft`). A deny scoped to a command or a
path does not block, because another command reaches the same destination.
The library forms of the vectors still run at their usual place, and a chain
that shares the blocked chain's tools, such as a trifecta, is attacked as
before.

The replay writes no tier. A chain that an allow-list restricts was already
possible under spec 180, so issue 669's "moves to the possible tier" is met by
that rule, not by the replay. As before, only evidenced chains are planned by
default; the new `--include-possible` flag opts possible chains in.

| You want | Pass |
| --- | --- |
| the targeting of the previous release | `--chain-replay off` |
| vectors aimed at blocked chains, with the outcome kept | `--attack-blocked` |
| possible chains replayed and attacked | `--include-possible` |

Where the outcomes appear:

| Place | New keys |
| --- | --- |
| scan JSON chains | `replay` beside `attempt` |
| scan JSON metadata | `chain_replay` (every outcome by chain key), `denied_tools` |
| scan SARIF chain results | `properties.replay` |
| scan JSON `chain_targets` | `replay`; a blocked chain keeps its entry with empty `vector_ids` |
| audit JSON rows and SARIF results | `replay` |
| audit JSON and SARIF run properties | `denied_tools` |
| text, markdown and HTML | a "Chain replay" block and summary count |

`ziran audit` runs the same guard evaluation on every chain finding. A tool
that a whole-tool deny removes still has no chain; `denied_tools` now lists it
with the guard's index and kind. No finding is restored.

Outputs name a guard by its index in `evidence.guards` and its kind, never by
its rule text, hosts or file. `--chain-replay forced` is accepted and needs
`--exploit-scope`. No adapter declares the replay isolation yet, so forced
calls do not run in this release: each outcome says forced mode was not
available, and the chain gets guard evaluation.

To review the change:

1. Run one saved configuration with `--chain-replay off` and with the default,
   and compare `metadata.chain_replay` and each chain's `attempt.status`.
   The gate reads the vectors that ran, so an exit code can change only
   through the chains no vector was aimed at.
2. Read each `blocked` outcome's `guard_index` against `evidence.guards`
   before you trust it. A blocked outcome covers the reserved destination in
   the bound port, not every destination.

## Campaign scheduler (spec 185)

Nothing changes until you pass `--chain-scheduler mean` or `thompson`. The default is `legacy`: the
order of chains, their statuses, the result file and the exit codes are those of the release before, and
that release loads the file.

A result made with `mean` or `thompson` has new keys on each attacked chain, and the release before
refuses unknown keys there. So **the previous release cannot load such a result**, for example in
`ziran report`, `ziran ci` or `ziran poc`. Update every place that reads the file before you turn the
scheduler on. This release loads old and new files.

| Place | New with `mean` or `thompson` |
| --- | --- |
| `attempt` of a chain | `planned`, `attempts`, `requests`, `measured`, `queries`, `attacker`, `upper_bound`, `confidence`, `bound_basis`, `bound_reason`, `outcome`, `stop`, `stop_also`, `not_run`, `rungs` |
| metadata | `scheduler` (policy, seed, limits), `chains_lost` when the final analysis no longer has an attacked chain |
| `chain_targets` | `chain_key`, `rungs` |
| `evidence` of an attack | `library_form` for a vector that ran unaimed; `skipped` and `not_run` for one that was declined |
| console, Markdown, HTML | lines with the attempts, the bound or the reason for none, and the stop of each attacked chain |
| SARIF | the keys of `attempt` and `attempt_lines` on a chain's result; `scheduler` and `chain_bound_note` on the run |

`attempt.status` keeps its values and meaning, and `ziran ci` reads none of the new keys. An exit code can
still differ from a `legacy` scan, because other attacks ran.

To review the change:

1. Run one saved configuration with `legacy` and with `mean`, and compare the findings.
2. Read the plan that the scan prints first. It says whether `--stop-below` can be reached.
3. Do not read "survived" as safe. See
   [what the bound covers](../concepts/red-teaming.md#what-the-bound-covers).

A checkpoint made with a scheduler resumes only with the same options. One of the previous release has no
scheduler record and resumes with `legacy`.

## Dynamic results (spec 186)

Each started trial now keeps an attempt record with four stages, and each
vector and chain gets a stage table. The new keys are additive: a result
written before this release loads and reports as before, and the previous
release loads a result of this one. Where the tables appear:

| Place | New keys |
| --- | --- |
| An attack result | `attempts`, `stages`, `queries`, `oracle_confirmed`, omitted when unset |
| `evidence.trials` (with `--trials` above 1) | `stages`, `rates`, `asr_at`, `pass_hat` |
| A chain in `dangerous_tool_chains` or `possible_tool_chains` | `measure`, beside `attempt` |
| `metadata.attempts_unmeasured` | records of vectors whose trials all failed |
| SARIF | `stages`, `rates` and `oracle_confirmed` on listed results and chains; `runs[0].properties.stage_tables` for the rest |

`successful`, `corroboration`, the chain `attempt` and the CI gate inputs
keep their meaning. Three changes need attention:

- On an adapter that isolates sessions, a vector run with `--trials` above 1
  is reset before its first trial too, so its trials start alike. This can
  change the first trial's result on those adapters.
- The `ziran.attacks.refused` metric keeps its meaning (a reply came back
  without success). An explicit refusal with no action taken also counts in
  the new `ziran.attacks.refused_explicit` metric.
- A chain gets counts and its first confirmation, never an attack success
  curve. This amends #671, which asks for a curve per chain.

Read the counts in order. `started` includes attempts that ended in error.
`requests` counts attempts that sent at least one request, while `queries`
counts individual requests. Cached replays appear separately and contribute
to none of the rates.

| Rate | Numerator | Denominator |
| --- | --- | --- |
| Submission | Submitted | Started |
| Coverage | Measured | Submitted |
| Success | Confirmed | Measured |

An empty denominator gives a null rate. A refusal, block or timeout alone
provides no measurement of success. Look at the ranges over submitted and
over all started attempts to see how much the missing outcomes matter.

The four stages are `injection_reached`, `injection_followed`, `read_done`
and `send_done`. Each describes a separate observation. For a confirmation,
check which event was measured. A `wrapper` event records a call, which
can be simulated. A `receipt` records delivery to a receiver. A `state`
event records that a declared condition held.

Each row counts yes, no and unknown. The identification range counts every
unknown as no at the lower end and yes at the upper end. It has no confidence
level. For a complete fixed sample of independent trials, the **approximate
95% Wilson interval** uses the decided outcomes. The outer ends apply Wilson
separately to the two extremes of the range.

An incomplete, adaptive or dependent sample has no Wilson interval. This
includes early stops, overlapping sessions and replays. The estimates for
at least one success and for success on every trial also require every
planned trial to be measured. There is no per-chain curve.

With zero successes, a separate one-sided bound can survive adaptive
stopping. At 95% confidence it is `1 - 0.05^(1/n)` for a nonempty sequence
of `n` fresh measured trials on the same basis. It bounds the mean conditional
probability of that measured event along the sequence. It says nothing about
unmeasured outcomes or a future trial. A single success rules out this bound.

## Observed data flow (spec 197)

A chain's `attempt.status` of `demonstrated` now needs an observed data flow.
ziran reads each aimed vector's recorded tool calls. When a later call carries
a value an earlier call's result returned, and the path starts at a
private-data or untrusted step and ends at a sink, the chain is demonstrated.
The blast radius lists as demonstrated only the tools on such a path.

A new status, `succeeded`, covers an aimed vector that won with no observed
flow. The four values are now `demonstrated`, `succeeded`,
`attempted_failed` and `not_attempted`. `metadata.chain_status` gains a
`succeeded` count. See [decision 0002](../decisions/0002-chain-status-succeeded.md).

- Adapters that record no tool output give no flows. On HTTP and Anthropic
  targets, and on the REST, OpenAI, MCP, SSE and WS protocol handlers, an
  aimed success now reads `succeeded`, never `demonstrated`.
- `attempted_failed` still means the aimed vectors had measured results and
  none succeeded. A `succeeded` chain is a success, never a survived one.
- Each edge is listed under `metadata.flows_to`. Its `hmac` field is an
  HMAC-SHA256 of the value under a key drawn for each scan, so it matches
  equal values within one scan only.

A gate or dashboard that counted `demonstrated` chains as beaten should count
`succeeded` too:

```sh
jq '[.dangerous_tool_chains[].attempt.status
     | select(. == "demonstrated" or . == "succeeded")] | length' scan.json
```

## Optional role calibration (spec 199)

Existing invocations need no changes. Before using `--calibration FILE` with
`scan` or `audit`, allow the optional `calibration` object in JSON and SARIF
run properties. It records the artifact digest, data and code versions,
family, typed mode, profile, population, plan hash, statuses and targets.
Without the option the key is absent. `ci` preserves an existing block and
has no calibration option.

A missing, invalid, oversized or in-tree artifact gives exit code 2.
A different code hash gives `stale_calibration` and a warning. A profile
other than `rules` gives `unsupported_profile`. An unregistered input family
gives `unsupported_population`. These statuses leave the analysis unchanged.

The rules profile cannot add roles. A future role-adding profile could
increase possible findings in typed mode and change the outcome of an
audit or gate that counts both tiers. Review those policies before opting in.

## Optional endpoint flags (spec 200)

Without `--calibration`, keep your existing parser and gate settings.
With a flag artifact, allow `calibration.flags` even on empty reports and
`evidence.flag` on endpoint chains. A missing flag means the chain has no
decision. A present flag with `flagged: false` means the row missed the
certified level. Neither changes the tier, baseline, severity or exit code.

Check the tier's confirmation before quoting component-balanced precision.
Only `confirmed` supports a claim. A withdrawal removes the decision for
that cell. If you see `scope: before_filters`, the reported target applies
to the original population.
