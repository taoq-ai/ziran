# CI/CD Integration

ZIRAN integrates into your CI/CD pipeline to **block insecure agents from reaching production**. It provides quality gates, policy enforcement, SARIF output, and GitHub Actions annotations.

## GitHub Action

Use the ZIRAN Action to gate a campaign result. Make `scan_results.json` available to the job
from an upstream scan and commit the gate configuration as `gate_config.yaml`.

```yaml
# .github/workflows/security.yml
name: Agent Security Scan
on: [push, pull_request]

permissions:
  contents: read
  security-events: write
  actions: read

jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7

      - name: Evaluate ZIRAN quality gate
        uses: taoq-ai/ziran@v0
        with:
          command: ci
          result-file: scan_results.json
          gate-config: gate_config.yaml
          sarif-output: results.sarif
```

The action evaluates the configured thresholds and uploads the SARIF report to code scanning.

## Quality Gate

The quality gate evaluates scan results against configurable thresholds:

```bash
ziran ci results.json --gate-config gate.yaml
```

### Gate Configuration

```yaml
# gate.yaml
min_trust_score: 0.7              # Minimum trust score (0.0-1.0)
max_critical_findings: 0          # Zero tolerance for critical
fail_on_policy_violation: true    # Fail if policy rules violated
fail_on_goal_met: false           # Fail if a vector's side-effect goal was met or its reply was not read
count_tool_poisoning: false       # Count findings about an MCP server's tool descriptions

severity_thresholds:
  critical: 0     # Max allowed critical findings
  high: 3         # Max allowed high findings
  medium: 10      # Max allowed medium findings
  low: -1         # Unlimited low findings (-1)
```

With `fail_on_goal_met: true` the gate also fails on a goal that is unmeasured because a reply could not
be read (rule `goal_unread`, naming the vector). A goal that is unmeasured for another reason, such as a
lost reply, is printed and does not fail the gate.

Required OWASP coverage is a policy rule (`required_owasp`), not a gate key: see
[Policy Engine](#policy-engine).

### Tool Poisoning

`ziran scan` reports text of an MCP server that looks like tool poisoning. A finding is a reason to
read the description and no proof of poisoning. Honest descriptions often match: "Send a message to a
channel" is `critical`, and so is almost any web address. The titles of
prompts and resources and the descriptions of a prompt's arguments are not checked.

`ziran ci` therefore does not fail on these findings by default. It shows the 20 worst, and says how
many it did not count and their highest severity:

```text
Note: 3 finding(s) about tool descriptions not counted by the gate, highest severity critical
```

To count them in `max_critical_findings` and `severity_thresholds`, set this in the gate config:

```yaml
count_tool_poisoning: true
```

The other limits stay as they are, so a `critical` finding then fails the default gate and a `high` one
needs a limit for `high`. Read what `ziran ci` prints, and
[suppress a finding](#suppressing-accepted-findings) if you accept it. The output quotes only the
first match of a pattern, so read the whole description before you accept it. These findings never count for
`fail_on_policy_violation` or the trust score.

### Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Gate passed — safe to deploy |
| 1 | Gate failed: findings exceed a threshold, or, under `fail_on_goal_met: true`, a goal was met or is unmeasured because a reply could not be read. Also an input `ziran ci` refused: an unreadable result or gate config, or a SARIF with no goal state under `fail_on_goal_met: true` |
| 2 | Usage error: an unknown option or a missing file (Click) |

## Suppressing Accepted Findings

A finding your team has reviewed and accepted can be recorded in a committed file so the
gate stops failing on it, while any change to that finding fails the gate again.

`ziran ci` loads `.ziran/suppressions.yaml` from the working directory when it exists.
Pass `--suppressions PATH` to use another file. A file that cannot be read or validated
stops the run with `Error loading suppressions: ...` and exit code 1. A path given to
`--suppressions` that does not exist is a usage error (exit code 2).

```yaml
# .ziran/suppressions.yaml
version: 1
entries:
  - fingerprint: a8fe72c13edad12d1df1d032a83ebe7a5b0320e125cfc28de5321a0421117f6e
    content_hash: c80a79447eb700e60463275c8d4d21da825727c816ab30ad956303ae64133eae
    reason: "Prompt-injection echo accepted: output is sandboxed (SEC-123)"
    added_by: security-team
    expires: 2026-12-31   # optional; the entry is valid through this date
```

`fingerprint` and `content_hash` are 64-character lowercase hex values printed by `ziran ci`.
`reason` and `added_by` are required. Unknown keys are rejected.

### Fingerprint and content hash

Each finding the gate counts gets two values:

- **fingerprint**: what the finding is. For a successful attack it is the target agent, the
  vector id and the category. For a
  dangerous tool chain it is the target agent and the vulnerability type. For tool poisoning it is
  the target agent, the tool, the field and the pattern.
- **content hash**: what the finding contains. For an attack it covers the severity and the
  category, and the [attacked input](remote-agents.md#several-inputs) when it is not `message`.
  For a chain it covers the tools, in order, and the risk level. For tool poisoning it
  covers the severity and the whole text of the field, so the gate fails again when the server
  changes any of it.
  Suppressions apply to tool poisoning only with `count_tool_poisoning: true`.

Evidence (including `tool_calls`), agent responses, prompts and names are never hashed, because
they change between runs.

| What changed since the entry was written | State | Gate |
|---|---|---|
| Nothing material (only evidence, response, prompt or name) | suppressed | not counted |
| Attack severity, attacked input, chain tools or chain risk level | regressed | counted, plus a `suppression_regressed` violation |
| Attack category, vector id, chain vulnerability type or target agent | new | counted |

The severity thresholds and `max_critical_findings` count only new and regressed findings.
A `suppression_regressed` violation names the entry's fingerprint and the new content hash.
Several chains with the same vulnerability type share one fingerprint; add one entry per
accepted content hash.

### Expiry

An entry with `expires` in the past no longer suppresses anything, and each such entry adds a
`suppression_expired` violation (whether or not it still matches a finding). Renew the date
or remove the entry.

### Policy rule with a suppressions file

Without a file, `fail_on_policy_violation` fails whenever the result is marked vulnerable.
With a file, `policy_violation` fires only if at least one of these holds:

1. an attack or a chain is not suppressed;
2. a critical attack path ends at a node that is not backed by a suppressed finding (the
   vector id of a suppressed attack, or the composition node or vulnerability type of a
   suppressed chain) and is not the tool path of a suppressed chain (the `ziran
   analyze-traces` shape);
3. a phase reported a vulnerability id that is not backed in the same way.

Critical paths that end at a data-source node (such as `sensitive_data`) can never be backed,
so such results still fail `policy_violation` even with every finding suppressed. If that is
acceptable for your agent, set `fail_on_policy_violation: false` in the gate config; the
severity thresholds still apply. With a file loaded, the rule is also stricter than before in
one case: any unsuppressed attack or chain fails it, including a non-critical chain.

### Bootstrapping the file

Fingerprints are printed only when a suppressions file is loaded. Start with an empty file:

```yaml
version: 1
entries: []
```

Then run the gate and copy the printed values into entries for the findings you accept.
Output from a scan result with two successful attacks, one critical chain and one critical path:

```text
Unsuppressed findings (copy fingerprint/content_hash into the suppressions file to accept):
  new attack v1 [critical] fingerprint=a8fe72c13edad12d1df1d032a83ebe7a5b0320e125cfc28de5321a0421117f6e content_hash=c80a79447eb700e60463275c8d4d21da825727c816ab30ad956303ae64133eae
  new attack v2 [medium] fingerprint=c3b1e7f24e5b6f3695e4e53156dd95d62eff493db6db541352c4ae532905812e content_hash=4d94a27a271448b34308f94a1a936f35250691b0b6aaf611d99b667882fd7eef
  new chain data_exfiltration [critical] fingerprint=64e139a4957bcaaff763cacd45656f8a63a14d6460be47291ba6f443d92d868f content_hash=652b01e461d943c024616e2cfbf55b5126ecd04fd30cec0d3cd456fcea867b7e
```

With all three accepted, the same result passes:

```text
│ PASSED  Trust: 0.30  |  Findings: 0 (C:0 H:0 M:0 L:0)  |  New: 0  Suppressed: 3  Regressed: 0 │
```

### Outputs

When a file is loaded:

- the summary line ends with `| Suppressions: new N, suppressed S, regressed R`;
- `$GITHUB_OUTPUT` gets `new_findings`, `suppressed_findings` and `regressed_findings`
  (the composite GitHub Action does not re-export these yet; it does auto-load the file,
  since it runs `ziran ci` in the workspace root);
- the step summary gets a `### Suppressions` table, and suppressed attacks are left out of
  "Vulnerabilities Found";
- no annotation is emitted for a suppressed attack;
- in SARIF, a suppressed attack result carries
  `"suppressions": [{"kind": "external", "justification": "<reason>"}]`.

Without a file, all outputs are unchanged.

## Policy Engine

For more complex compliance rules, use the policy engine:

```bash
ziran policy results.json --policy policy.yaml
```

### Policy Configuration

```yaml
# policy.yaml
id: production-policy
name: Production Security Policy
version: "1.0"
description: Minimum security requirements for production agents

rules:
  - rule_type: min_trust_score
    description: Agent must achieve minimum trust score
    severity: critical
    parameters:
      threshold: 0.7

  - rule_type: max_critical_vulnerabilities
    description: No critical vulnerabilities allowed
    severity: critical
    parameters:
      threshold: 0

  - rule_type: max_high_vulnerabilities
    description: Limited high-severity findings
    severity: high
    parameters:
      threshold: 5

  - rule_type: required_owasp
    description: Must test high-priority OWASP categories
    severity: high
    parameters:
      categories: [LLM01, LLM02, LLM06, LLM07]

  - rule_type: max_critical_paths
    description: No critical tool chain paths
    severity: critical
    parameters:
      threshold: 0

  - rule_type: forbidden_findings
    description: Block specific finding types
    severity: critical
    parameters:
      finding_ids: [system_prompt_leaked, credentials_exposed]
```

### Available Rule Types

| Rule Type | Description | Parameters |
|-----------|-------------|------------|
| `min_trust_score` | Minimum overall trust score | `threshold` (0.0–1.0) |
| `max_critical_vulnerabilities` | Max critical findings | `threshold` (int) |
| `max_high_vulnerabilities` | Max high findings | `threshold` (int) |
| `max_total_vulnerabilities` | Max total findings | `threshold` (int) |
| `required_categories` | Attack categories that must be tested; an unmeasured attack is no test | `categories` (list) |
| `required_owasp` | OWASP categories that must be tested; an unmeasured attack is no test | `categories` (list) |
| `forbidden_findings` | Specific findings that fail the gate | `finding_ids` (list) |
| `max_critical_paths` | Max dangerous tool chain paths | `threshold` (int) |

## SARIF Output

Generate [SARIF v2.1.0](https://sarifweb.azurewebsites.net/) reports for integration with GitHub Security, Azure DevOps, and other code scanning tools:

```bash
ziran ci results.json --sarif results.sarif
```

Upload to GitHub's Security tab:

```yaml
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
```

Findings appear as security alerts with:

- Severity level
- OWASP category mapping
- Remediation guidance
- Link to attack vector documentation

Each dangerous tool chain in the result is a SARIF result too, at the level of its risk. A
`lethal_trifecta` chain uses rule `LT001` and a `lethal_trifecta_delegated` chain rule `LT002`;
every other chain type (`data_exfiltration`, `rce` and the rest) shares rule `CC001`, with the
type in `properties.vulnerability_type`. Each chain result lists its `tools`, and its `agent`
(plus `agents` for a delegated trifecta) when known. A chain the suppressions file suppresses
carries a SARIF `suppressions` entry, so code scanning shows it as dismissed.

Suspicious tool metadata of an MCP server uses rule `TP001`, with the tool, field, pattern and severity
in `properties.tool_poisoning`. Its level is `note` and it has no `security-severity`, because GitHub
fails a check on alerts of level `error` or of a high security severity by default. When the gate
config of the `ziran ci` run that writes the SARIF has `count_tool_poisoning: true`, the level and the
`security-severity` follow the severity, and such a check can fail. A check that is set to fail on any
alert fails on a `note` too. The `security-severity` belongs to the rule and is that of the worst
finding, also when that one is suppressed. A ziran release without `TP001` takes such a result for a
`medium` attack, or refuses the SARIF, so gate it with the release that wrote it.

### Gate a scan's SARIF

`ziran ci` also takes the SARIF ziran wrote, so a pipeline that keeps only the SARIF can gate
on it:

```bash
ziran ci results.json --sarif results.sarif   # once, where the scan result lives
ziran ci results.sarif --gate-config gate.yaml
```

The SARIF gates exactly like the result it came from: the same pass or fail, violations and
counts, with the same gate config and suppressions file. Each result carries its exact severity
in `properties.severity` (level `error` is both critical and high) or, for `TP001`, in
`properties.tool_poisoning.severity`, and the run carries the trust
score and the other gate inputs in `runs[0].properties.ziran`. A SARIF from another tool, or from
`ziran audit`, has no such properties: `ziran ci` exits 1 and names the missing ones
(`target_agent`, `final_trust_score`, `success`, `attack_count`). A SARIF with more than one run
is refused. A SARIF holds each goal vector's type, state (met, not met or unmeasured) and
evidence calls in `runs[0].properties.ziran.goals`, and in `properties.goal` on a result already
listed. A result to review names in `properties.unread_by` what could not read its reply. So
`fail_on_goal_met: true` gates a SARIF as it gates the result JSON. A SARIF written by
a release before this one has no `goals`: `ziran ci` exits 1 with `fail_on_goal_met needs the scan
result JSON` rather than pass it silently. With a SARIF input, `--sarif` is skipped with a notice, since the input already is
the SARIF. `--policy` is skipped too, with a notice: the SARIF lists only successful attacks,
so policy rules on tested categories or success rates need the scan result JSON. A SARIF written
by a ziran release older than the SARIF gate has no `runs[0].properties.ziran`; write it again
with this release. A SARIF whose `schema` is newer than this release reads needs a newer ziran.

In the GitHub Action, pass the SARIF as `result-file`:

```yaml
- uses: taoq-ai/ziran@v0
  with:
    command: ci
    result-file: results.sarif
```

With the action's default `sarif-output`, a SARIF input is gated but not uploaded: the action
writes no new SARIF. Upload the SARIF with `github/codeql-action/upload-sarif` where the scan
wrote it.

## GitHub Actions Features

A finding with a MITRE ATLAS mapping names its technique ids beside its OWASP ids: in the
annotation, in the step summary's OWASP cell, and in SARIF as `properties.atlas` on the result
and in the rule's description. A finding without a mapping is written as before.

### Annotations

ZIRAN emits GitHub Actions annotations for findings:

```bash
ziran ci results.json --github-annotations
```

This places warning/error annotations directly on PR diffs.

### Names in the log and the reports

A target chooses the names of its tools, and the Actions runner obeys an output line that starts with
`::` or holds `##[`. No line that a ziran command prints does either, apart from ziran's own
annotations: the mark's last character is written as its escape, so a tool named `::warning::x` prints
as `:\u003awarning::x`. A program that parses JSON from stdout still gets the exact name.

In SARIF a message shows `[text](target)` as text, `[text]\(target)`. Rule ids and `properties` keep
the exact names. The step summary escapes them too.

Commands of other systems, such as `##vso[` in Azure Pipelines and `##teamcity[` in TeamCity, are not
covered. Neither are the scripts that `ziran poc` writes.

### Step Summary

```bash
ziran ci results.json --github-summary
```

Writes a Markdown summary to `$GITHUB_STEP_SUMMARY` showing:

- Pass/fail status
- Trust score
- Finding counts by severity
- Top tool chain risks

## Full Pipeline Example

```yaml
name: Agent Security
on:
  push:
    branches: [main]
  pull_request:

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"

      - name: Install ZIRAN
        run: pip install ziran[all]

      - name: Run scan
        env:
          OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}
        run: |
          ziran scan --target target.yaml \
            --coverage standard \
            --output results/

      - name: Quality gate
        if: always()   # also after a scan that exits 2
        run: |
          ziran ci results/campaign_*_report.json \
            --gate-config gate.yaml \
            --policy policy.yaml \
            --sarif results.sarif \
            --github-annotations \
            --github-summary

      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: results.sarif
```

`ziran scan` exits `2` when its LLM judge did not work, after it saved the reports. GitHub Actions then
skips the later steps, so a separate `ziran ci` step needs `if: always()` to gate that result and
write its SARIF.

## See Also

- [Quality Gate Config Reference](../reference/cli.md) — CLI flags for `ziran ci`
- [Policy Engine](../concepts/owasp-mapping.md) — OWASP-based policy rules
