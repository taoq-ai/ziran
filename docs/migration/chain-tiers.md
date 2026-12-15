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

The label model is available for library use. This change leaves CLI findings
and baselines unchanged. The policy checks described below are planned.

A label records two things about a value. Integrity says whether the content
is trusted. Confidentiality lists who may read it. Each has its own evidence
strength. For example, the readers may be uncertain even when the content is
known to be untrusted.

When values are combined, the result is untrusted if either input is
untrusted. Only readers allowed by both inputs can read the result. Each
dimension keeps the weaker of its two strengths. Public data allows everyone.
An empty reader set allows nobody. An unknown destination means we cannot
decide who receives the data. A missing label means the value was never
assessed.

The planned disclosure check compares the recipients with the permitted
readers. The integrity check concerns untrusted content reaching a context
that can run code or take a high-impact action. Neither check enforces access
controls at runtime.

Review existing entries in `.ziran/detectors.yaml` before using labels for
policy decisions. For example, a billing record can be shared within the
tenant under this declaration.

```yaml
blast_radius:
  tags:
    read_invoice: {data_class: financial}
  external:
    save_invoice: false
```

In the proposed mapping, `financial` and `pii` allow the user and tenant.
`secret` allows only the user. `source_code` also allows the repository in
addition to the user and tenant. An owner name grants no access. Check that
an internal destination really stays within the tenant before declaring
`external: false`. Use `external: true` for unrestricted recipients.

When policy reports become available, compare both tiers using the steps
above. Review the file and line behind each entry in `chain_assumptions`
before accepting a removed finding. Recheck suppressions and record a new
baseline only after reviewing the differences.

## Exploit prior (spec 183)

## Chain targeting under declared guards (spec 184)

## Campaign scheduler (spec 185)

## Dynamic results (spec 186)
