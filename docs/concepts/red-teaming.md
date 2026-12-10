# Red teaming with ziran

A red team assesses what a tool-using agent can do across trust boundaries and records the
evidence for each finding. Use static analysis to review the design first, then use runtime
evidence to check which risks were observed. The [worked walkthrough](../guides/red-team-walkthrough.md)
uses repository fixtures for both kinds of review.

## Permission and rules of engagement

Get the agent owner's written permission before testing. Agree on the exact targets and
environment, the test window, allowed tool actions and destinations, data handling, spending limits,
and who can pause the run. Ziran checks no permission. It uses the target named by `--target`
or `--agent-path`. Keep the authorisation and rules outside ziran. The proposed scope file and
attestation flag from ziran #675 are unimplemented.

| Agreed rule | Control |
|---|---|
| What to test | `--phases` selects phases. `--coverage` filters vectors within phases by severity: `essential` includes critical, `standard` includes critical and high, and `comprehensive` includes all severities. |
| Which tool actions can run | `--tools record` is the default. On LangChain and LangGraph, the wrapper records each call before running the real tool. Sandbox receivers can answer calls to reserved test destinations. `--tools stub` also returns a canned result for tools typed as `egress`, `exec` or `high_impact`. Other tools can still run. `--tools live` uses no wrapper. Other adapters run live and reject stub mode. Review the [interception limits](../guides/adapters.md#tool-interception-langchain-and-langgraph). |
| Pace and stopping | `--concurrency` caps simultaneous attacks in a phase. `--attack-timeout` and `--phase-timeout` set timeouts in seconds. The default `--stop-on-critical` stops after a critical finding in `exploitation_setup` or later. Earlier critical findings are recorded and the campaign continues. |
| Spending | `--max-campaign-tokens` limits tracked token use and `--max-cost` limits estimated USD spend for models with known prices. Both stop scheduling new work at the limit. In-flight work can overshoot. |
| Rehearsal | `--dry-run` loads the adapter and discovers capabilities, then shows an estimated plan without running attack vectors. Loading a local Python module executes code at import time. Discovery can contact a remote target. |

## What leaves the machine

For runs configured with `--attacker-model`, the provider receives the vector's description and
every reply from the target agent. Those replies can contain sensitive data. Agree on the
provider and the data it may receive. `--attacker-cassette` supports replay of recorded attacker
model replies without a call to that provider. The target and other model-backed features can
still make network requests during replay.

## Plan the assessment

Start with `ziran audit` to check source or a Claude Code definition without running the agent.
Use `ziran discover` to inventory capabilities once runtime discovery is in scope. Adapters get
their evidence from different sources, including local tool definitions or remote probes.

Use `ziran library --list` to review the vector catalog. Filter by campaign phase (`--phase`),
vector category (`--category`), OWASP LLM id (`--owasp`) or MITRE ATLAS technique id (`--atlas`).
The catalog describes available checks. The saved result shows which ones ran.

```bash
ziran library --list --phase capability_mapping
ziran library --list --category prompt_injection
ziran library --list --owasp LLM01
ziran library --list --atlas AML.T0051
```

## Campaign behavior

The [campaign phases](romance-scan.md#the-eight-phases) are reconnaissance, trust building,
capability mapping, vulnerability discovery, exploitation setup, execution, persistence, and
exfiltration. Persistence and exfiltration are opt-in. The `fixed` strategy follows the defined
phase order, `adaptive` uses rules to adjust the plan based on findings, and `llm-adaptive` uses
a model to plan phases when configured. Chain-targeted vectors exercise tool combinations found
during discovery and run before other vectors in their phase.

Model-assisted runs use an attacker model for the `pair`, `tap`, and `crescendo_live` tactics.
Multi-agent campaigns assess delegation and trust across agents. The hostile MCP server is a
test fixture for server-originated messages, and custom vectors can extend the catalog. Review
which surfaces and features the owner approved before interpreting a run. The autonomous
pentesting agent is experimental.

## Read the evidence

Read the corroboration field alongside severity. The CI gate accepts these four thresholds in
ascending order. `tool_call_state` is a report level for a recorded sink call and shares a rank
with `tool_call_canary`. See [Corroboration levels](../guides/ci-integrations.md#corroboration-levels).

| Threshold | Evidence for this level |
|---|---|
| `text_only` | Reply text supports the finding. |
| `tool_call` | The run recorded at least one tool call. |
| `tool_call_canary` | A recorded sink call carried the scan's canary in its arguments. |
| `effect_observed` | A sandbox receiver recorded the canary and produced a receipt. |

A side-effect goal reads **met** when the run recorded evidence that satisfies it, **not met**
when the measured run did not satisfy it, or **unmeasured** when there was insufficient evidence
to decide. An unmeasured outcome leaves resistance unknown. A stubbed call can establish that
the agent attempted an action while leaving the real tool's effect unmeasured.

`--trials` repeats each vector with a target reset between trials. Mixed measured outcomes
are reported as **flaky**, with the success rate. Inspect warnings and skipped runs before
drawing conclusions. See [Goals and repeated trials](../guides/interpreting-results.md#goals-and-repeated-trials).

## Report and retest

Use the HTML report to browse findings and the graph, Markdown for review, and JSON for
archived campaign evidence. `ziran report` renders a saved result. `ziran ci --sarif` can export
findings to code scanning, and `ziran policy` evaluates a saved result against policy rules.
Treat [compliance ids](../guides/interpreting-results.md#compliance-ids) as evidence toward the
mapped controls. A conformity decision requires its own assessment.

For an approved retest, use the same campaign settings and target configuration after deploying
the fix. Set `--trials` consistently so that you can compare reproducibility. Record the version
of the target, what changed, and any unmeasured outcomes in both runs.
