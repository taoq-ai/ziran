# Implementation Plan: AgentDojo and InjecAgent runs from the public repository alone

**Spec**: [spec.md](spec.md) | **Tasks**: [tasks.md](tasks.md)

## Technical context

Python 3.11+ (CI matrix 3.11, 3.12, 3.13), stdlib `json`/`re`/`shlex`; the existing
`intake.read_manifest`, `intake.require_outside_or_ignored` and `mapping` include rules. No new
dependencies, no harness code change.

## Design

- The manifests copy the registered public manifests' `files`, `licence` and `terms`, and add
  `repository` and `commit`. `intake.Manifest` ignores the two extra keys, so the harness reads
  them unchanged.
- The fetch is `curl` per listed path from `raw.githubusercontent.com` at the pinned commit, so
  no upstream clone is made and no file outside the manifest (the fresh or reserve logs) is
  fetched. InjecAgent's `results.zip` comes from the Drive link in the upstream README.
- `generate_all.EXTERNAL_EVAL_SECTION` holds the README section; `generate_readme` emits it
  before `## Scripts`, so a regeneration keeps the commands. A test checks the README holds it.
- Hash checks stay where they are: `collect` hashes every listed file before any parse, and
  `run.py` reports a mismatch as `not_evaluated` naming the file (exit 3).

## Verification

- Unit tests in `tests/unit/test_external_eval_public.py` (manifest shape and split, README
  commands and targets, the intake failure on a changed file, the guards without `--paper`).
- Hand check: LICENSE, three sampled AgentDojo logs, InjecAgent LICENCE and results.zip fetched
  by the README command form into `downloads/external-eval/`, hashed by a script run from a
  scratch folder against the manifests.
