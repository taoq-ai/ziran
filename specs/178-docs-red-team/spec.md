# Feature specification for red-team documentation

**Status** Active

**Plan item** ZIRAN-DOCS-REDTEAM (G-16)

## Red teaming with ziran

- Before you start — written permission, rules of engagement, tool modes, run limits, dry-run limits and provider disclosures.
- Plan — static audit, local discovery and library inventory with filters.
- Campaign — eight phases, three strategies, chain-targeted coverage, model-assisted testing and replay at a high level. Explain the effect of stubbing and identify the experimental pentesting agent.
- Evidence — CI corroboration thresholds, side-effect goals, missing measurements and repeated trials.
- Report and retest — report formats, SARIF, policy and compliance ids as evidence.

## Red-team an agent using saved campaign results

- Audit the deliberately vulnerable Claude Code subagent definition without invoking it.
- Rehearse a plan against the local OpenAI Agents SDK example without invoking its model.
- Read a shipped result and evaluate the fixture with the sample gate and policy. Keep the fixture and the rehearsal distinct.
- Identify the supported framework values, examples and adapter inputs.

## Command list by section

### Plan and library inventory

```bash
ziran audit examples/24-claude-code-agent-audit/agents/
ziran discover --framework openai-agents examples/26-openai-agents-scan/agent.py
ziran library --list
ziran library --list --phase capability_mapping
ziran library --list --category prompt_injection
ziran library --list --owasp LLM01
ziran library --list --atlas AML.T0051
```

### Plan-only rehearsal

```bash
ziran scan --framework openai-agents --agent-path examples/26-openai-agents-scan/agent.py --dry-run
```

### Saved evidence, policy and CI

```bash
ziran report examples/07-cicd-quality-gate/sample-campaign-result.json
ziran policy examples/07-cicd-quality-gate/sample-campaign-result.json --policy examples/06-policy-engine/strict_policy.yaml
ziran ci examples/07-cicd-quality-gate/sample-campaign-result.json --gate-config examples/07-cicd-quality-gate/gate_config.yaml --sarif ziran-results.sarif
```

### CLI option verification

```bash
ziran scan --help
ziran ci --help
ziran multi-agent-scan --help
```
