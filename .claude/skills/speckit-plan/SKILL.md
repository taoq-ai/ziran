---
name: speckit-plan
description: Turn a Ziran feature specification into an implementation plan and design artifacts.
disable-model-invocation: true
---

# Spec Kit Plan

Consider the user's input ($ARGUMENTS) while planning.

1. Check the `before_plan` extension hooks as described below, then run this from the repository root.

```bash
bash .specify/scripts/bash/setup-plan.sh --json
```

2. Read the JSON fields `FEATURE_SPEC`, `IMPL_PLAN`, `SPECS_DIR`, and `BRANCH`. Read the feature spec, the plan template copied to `IMPL_PLAN`, and `.specify/memory/constitution.md`.
3. Fill in the plan's Technical Context and Constitution Check. Mark unknowns as `NEEDS CLARIFICATION` and stop on unjustified gate failures.
4. In Phase 0, research the unknowns and relevant dependencies and integrations. Record decisions, rationale, and alternatives in `research.md` under `SPECS_DIR`. Resolve open clarifications before design.
5. In Phase 1, describe entities, relationships, and validation rules in `data-model.md`. Write external interface contracts under `contracts/` where applicable and document how to verify the feature in `quickstart.md`. Recheck the constitution gates after design. Keep all planning edits within this feature's spec directory.
6. Report the branch, absolute plan path, and generated artifacts. Check the `after_plan` extension hooks, then stop. Task generation belongs to the separate tasks workflow.

## Extension hooks

Read `.specify/extensions.yml` if present and valid. For the appropriate entry in
`hooks`, skip disabled hooks and hooks with a nonempty condition. List optional
hooks with their command and prompt for the user. For each enabled, unconditional
mandatory hook, issue `EXECUTE_COMMAND: <command>` and wait for its result before
proceeding.
