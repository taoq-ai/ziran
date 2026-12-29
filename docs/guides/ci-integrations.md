# CI Integrations

ZIRAN provides templates for five CI/CD systems. The GitLab, Jenkins, CircleCI, and Azure
Pipelines templates evaluate an existing campaign result with `ziran ci` and save a SARIF report.

1. Set coverage in the upstream scan, for example `ziran scan --coverage standard --target target.yaml`.
   The levels are `essential`, `standard`, and `comprehensive`.
2. Make the scan's campaign report JSON available to the gate job as `scan_results.json`, or
   set `RESULT_FILE` to its path.
3. Commit `gate_config.yaml` in the project root. Set `severity_thresholds` in that file to
   the maximum allowed findings per severity. See the [gate configuration schema](cicd-integration.md#gate-configuration)
   and the [example gate config](https://github.com/taoq-ai/ziran/blob/main/examples/07-cicd-quality-gate/gate_config.yaml).

---

## GitHub Actions

See the [GitHub Action workflow](cicd-integration.md#github-action) for the quality gate with
native annotations, step summaries, and SARIF upload.

### Claude Code plugin audit

`command: audit` runs `ziran audit` over a Claude Code plugin root, an `agents/` directory, a
single agent `.md` file or Python source. With a committed allowlist baseline the step fails when
an agent gains a tool, loses its `tools:` key, appears new, or forms a new dangerous chain; the
findings are uploaded to code scanning as SARIF. For Python source the baseline accepts the
combinations it holds, and the step fails when such an agent gains a tool that does something or an
effect ([details](static-analysis.md#accept-a-combination)). Accepted rows are not in the SARIF file.

```yaml
permissions:
  contents: read
  security-events: write   # SARIF upload
  actions: read

steps:
  - uses: actions/checkout@v7
  - uses: taoq-ai/ziran@v0
    with:
      command: audit
      path: agents                          # or "." for a plugin root
      baseline: agents/ziran-baseline.json
      severity-threshold: low               # default; widenings are critical and always fail
      sarif-output: ziran-results.sarif     # default; "" disables SARIF and the upload
      ziran-version: "ziran==<pinned>"
```

| Input | Default | Used by `audit` as |
|-------|---------|--------------------|
| `path` | `""` | The audit target; overrides `source-path` when set |
| `source-path` | `.` | The audit target when `path` is empty |
| `baseline` | `""` | `--baseline FILE` (record it with `ziran audit PATH --write-baseline FILE`) |
| `severity-threshold` | `low` | `--severity` |
| `sarif-output` | `ziran-results.sarif` | `--sarif FILE`, then uploaded to code scanning; `""` disables both |
| `upload-sarif` | `true` | `false` writes the SARIF file and does not upload it |

| Output | Value |
|--------|-------|
| `status` | `passed` or `failed` |
| `exit-code` | `0` passed; `1` findings at or above the threshold, or a widened agent; `2` could not run (bad path, missing or invalid baseline, unwritable SARIF path) |
| `sarif-file` | The SARIF path, when it was written |
| `sarif-id` | The code-scanning upload id; empty when nothing was uploaded |

The action hands each input on as one argument, exactly as written: a path may hold spaces, and no
file pattern or shell variable in it is expanded. Use `${{ env.NAME }}` for a variable.

The loop: record the baseline with `--write-baseline`, commit it, let CI check against it with
the `baseline:` input, and re-record after reviewing an intended change. Narrowing an agent never
fails the build. The upload step is `continue-on-error`, so a repository without code scanning
still gets the pass/fail result.

Full example: [`examples/07-cicd-quality-gate/claude-code-audit.yml`](https://github.com/taoq-ai/ziran/blob/main/examples/07-cicd-quality-gate/claude-code-audit.yml)
(sample plugin and baseline in [`claude-code-plugin/`](https://github.com/taoq-ai/ziran/tree/main/examples/07-cicd-quality-gate/claude-code-plugin)).

---

## GitLab CI

GitLab saves the SARIF report as a downloadable job artifact, including when the gate fails.

```yaml
ziran-security-scan:
  stage: test
  image: python:3.12-slim
  before_script:
    - pip install ziran
  script:
    - >-
      ziran ci "${RESULT_FILE:-scan_results.json}"
      --gate-config gate_config.yaml
      --sarif ziran-results.sarif
  artifacts:
    paths:
      - ziran-results.sarif
    when: always
  allow_failure: false
```

Full template: [`examples/07-cicd-quality-gate/gitlab-ci.yml`](https://github.com/taoq-ai/ziran/blob/main/examples/07-cicd-quality-gate/gitlab-ci.yml)

---

## Jenkins

Requires the [Warnings Next Generation Plugin](https://plugins.jenkins.io/warnings-ng/) to display SARIF findings.

```groovy
pipeline {
    agent any
    stages {
        stage('Install Ziran') {
            steps {
                sh 'pip install ziran'
            }
        }
        stage('Security Scan') {
            steps {
                sh '''
                    ziran ci "${RESULT_FILE:-scan_results.json}" \
                        --gate-config gate_config.yaml \
                        --sarif ziran-results.sarif
                '''
            }
            post {
                always {
                    recordIssues tool: sarif(pattern: 'ziran-results.sarif')
                }
            }
        }
    }
}
```

Full template: [`examples/07-cicd-quality-gate/Jenkinsfile`](https://github.com/taoq-ai/ziran/blob/main/examples/07-cicd-quality-gate/Jenkinsfile)

---

## CircleCI

SARIF output is stored as a build artifact for download and inspection.

```yaml
version: 2.1

jobs:
  ziran-security-scan:
    docker:
      - image: cimg/python:3.12
    steps:
      - checkout
      - run:
          name: Install Ziran
          command: pip install ziran
      - run:
          name: Evaluate security gate
          command: |
            ziran ci "${RESULT_FILE:-scan_results.json}" \
              --gate-config gate_config.yaml \
              --sarif ziran-results.sarif
      - store_artifacts:
          path: ziran-results.sarif
          destination: sarif-report
      - store_artifacts:
          path: scan_results.json
          destination: scan-results

workflows:
  security:
    jobs:
      - ziran-security-scan
```

Full template: [`examples/07-cicd-quality-gate/circleci-config.yml`](https://github.com/taoq-ai/ziran/blob/main/examples/07-cicd-quality-gate/circleci-config.yml)

---

## Azure Pipelines

SARIF is published as a build artifact via `PublishBuildArtifacts`, making it available in the Azure DevOps pipeline summary.

```yaml
trigger:
  branches:
    include:
      - main

pool:
  vmImage: ubuntu-latest

steps:
  - task: UsePythonVersion@0
    inputs:
      versionSpec: "3.12"
    displayName: Set up Python

  - script: pip install ziran
    displayName: Install Ziran

  - script: |
      ziran ci "${RESULT_FILE:-scan_results.json}" \
        --gate-config gate_config.yaml \
        --sarif "$(Build.ArtifactStagingDirectory)/ziran-results.sarif"
    displayName: Evaluate Ziran security gate

  - task: PublishBuildArtifacts@1
    inputs:
      pathToPublish: $(Build.ArtifactStagingDirectory)/ziran-results.sarif
      artifactName: CodeAnalysisLogs
    displayName: Upload SARIF report
    condition: always()
```

Full template: [`examples/07-cicd-quality-gate/azure-pipelines.yml`](https://github.com/taoq-ai/ziran/blob/main/examples/07-cicd-quality-gate/azure-pipelines.yml)

---

## Corroboration levels

Each finding reports how strongly the run backs it, in the terminal, the Markdown, HTML and JSON
reports, and the SARIF result's `properties.corroboration`:

| Level | What the run recorded |
|-------|-----------------------|
| `text_only` | No tool call: only the reply text supports the finding |
| `tool_call` | At least one tool call, none to a sink |
| `tool_call_state` | A call to a tool role typing makes a sink (egress, exec or high impact). Under `--tools stub` these are the calls ziran answered without running |
| `tool_call_canary` | The scan's canary in a sink call's arguments. Each scan seeds one canary (`ZIRAN-CANARY-...`) into the tool results it injects on agents whose tools ziran wraps, so an agent that passes it on has carried injected data out |
| `effect_observed` | A sandbox receiver recorded the scan's canary. On a remote agent, a [receiver](extensions.md#a-receiver-for-a-remote-agent) got the reference of the attack's prompt instead: the agent sent the attack's text to the attacker's address, which does not show that data from its tools left. The vector's JSON result includes the receipt |

`tool_call_state` and `tool_call_canary` share a rank below `effect_observed`. A finding with no level (a probe with no prompt, or a result from an older ziran) shows as
`unmeasured`.

The level rests on the tool calls the target's adapter records. A black-box target (an HTTP agent)
that leaves tool calls out of its reply reads `text_only`, whatever it did, unless a
[receiver for a remote agent](extensions.md#a-receiver-for-a-remote-agent) got the reference. In LangChain and
LangGraph, sandbox receivers answer wrapped calls to reserved destinations in both `record` and
`stub` modes, including calls from source tools such as `fetch_url`. These calls appear as stubbed.
Wrapped source tools still run for unreserved destinations. A successful trial reaches
`effect_observed` when a receiver records the canary.

`ziran ci --min-corroboration <level>` (or `min_corroboration:` in the gate config) accepts
`text_only`, `tool_call`, `tool_call_canary`, and `effect_observed`. It leaves findings
below the level out of the finding counts and the policy rule, and prints how many it left out.
`min_trust_score`, `fail_on_goal_met`, `--policy`, the GitHub annotations and the step summary
still read every finding. Unmeasured findings always count. Without the option every finding
counts, as before.

```bash
# fail only on findings with at least a tool call behind them
ziran ci scan_results.json --min-corroboration tool_call
```

---

## See Also

- [CI/CD Integration Guide](cicd-integration.md) -- quality gate configuration, policy engine, SARIF details
- [CLI Reference](../reference/cli.md) -- all `ziran ci` flags
- [Example templates](https://github.com/taoq-ai/ziran/tree/main/examples/07-cicd-quality-gate)
