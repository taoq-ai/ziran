# Spec 269: every open security alert is fixed or has a written reason

**Status** Active

CodeQL's `security-extended` queries report 57 findings on develop e6c2e4ba: 52 in the action and the
workflows, 5 in Python, none in JavaScript. On top of that the action's self-test uploads findings of
its own vulnerable samples on each push to develop and main, so code scanning lists them as alerts of
this repository.

## In my own words

After this change GitHub's security queries have nothing to report on develop. The action hands every
input to ziran as one argument and never as shell text. Our own CI keeps testing the action on
vulnerable samples, but those findings no longer count as alerts of the repository, and the ones
already listed close. What cannot be fixed yet (an advisory without a fixed release) says in the risk
register why it stays and when it is looked at again.

## Requirements

- **FR-001** Each input reaches a `run:` block of `action.yml` through `env:` only.
- **FR-002** Each input reaches `ziran` and `pip` as one argument. A value that starts with `-` stays a
  value: options take the `--name=value` form, paths and the install spec follow `--`.
- **FR-003** Each action from outside GitHub is pinned to a full commit SHA with its version in a comment.
- **FR-004** The action has an input `upload-sarif`, default `true`. Any value but `false` keeps today's
  behaviour.
- **FR-005** On a push the self-test uploads no finding of a sample. Each job that uploaded before
  uploads a SARIF of ZIRAN without results from the same job, so the category is the same.
- **FR-006** A proof-of-concept file is written for its owner alone: `0600`, and `0700` for the shell
  script.
- **FR-007** No log line names the environment variable of a key or token. It names the config field.
- **FR-008** The risk register has a dismissal reason in each dependency row. No revisit date moves.
- **FR-009** A unit test fails when FR-001 or FR-003 is broken again.

## Acceptance scenarios

1. **Given** develop with this change, **when** CodeQL's `security-extended` queries run on Python,
   JavaScript and the workflows, **then** they report nothing.
2. **Given** an input with spaces, quotes or a dollar sign, **when** the action runs, **then** the value
   reaches ziran as one argument and no shell command in it runs.
3. **Given** a push to develop or main, **when** the self-test runs, **then** no finding of a sample is
   in the alert list, and the ones uploaded before are closed.
4. **Given** an advisory without a fixed release, **when** the audit runs, **then**
   `docs/security/risk-acceptances.md` says why it stays and when it is looked at again.

## Assumptions

- No documented use of the action relies on an input being split at spaces, expanded as a file pattern
  or read as a shell variable. Every `with:` block in the docs, the examples and the skills was read. A
  user's own workflow that relies on it would overturn this, so the release notes name the change.
- `open-policy-agent/setup-opa@v2` names a branch, not a tag. It is pinned to v2.4.0, the commit that
  `release.yml` already pins.
- GitHub derives the category of an upload from the workflow path and the job id. The three job ids
  have been the same since each job was added, in every release tag.
