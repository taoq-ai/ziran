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
  `ziran audit` exits `1`, also with no findings.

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

## Chain labels (spec 182)

## Exploit prior (spec 183)

## Chain targeting under declared guards (spec 184)

## Campaign scheduler (spec 185)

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
