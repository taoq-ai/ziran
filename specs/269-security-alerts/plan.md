# Implementation plan

1. `action.yml`: the `Run ZIRAN` and `Install ZIRAN` steps get every input as `ZIRAN_INPUT_*`. The
   arguments that `scan` and `ci` share (gate config, policy, SARIF) are built once in a bash array.
   The script stays within bash 3.2, the bash of a macOS runner.
2. Workflows: SHA pins. The commit of each tag comes from the GitHub API, an annotated tag followed to
   its commit. `action-gh-release` goes to v3.1.1, as Dependabot proposes.
3. `action-test.yml`: `./` instead of the released action, `upload-sarif` off on a push, then `jq`
   empties the results of the SARIF that the job just wrote and `upload-sarif` sends it. Pull requests
   keep the real upload, which also tests `sarif-id`. codeql-action refuses a second upload with the same
   tool and category in one job, so the action's own upload has to be off for the empty one to run.
4. Python: file modes, two log messages, one proof script and two test servers.
5. `tests/unit/test_action_yml.py` runs the script of `action.yml` with a stub `ziran` and `pip`.

## Files

`action.yml`, `.github/workflows/*.yml`, `ziran/application/poc/generator.py`,
`ziran/infrastructure/llm/litellm_client.py`, `ziran/domain/entities/target.py`,
`specs/265-coding-agent-runs/proofs/`, `docs/security/risk-acceptances.md`,
`docs/guides/ci-integrations.md`, and the tests of each.

No new dependency, no migration. Reverting the pull request undoes all of it. A revert would bring the
sample alerts back at the next push.
