# Implementation plan for feat/663-claude-skills-hooks

Python 3.11+, no new dependency. The loader keeps `context`, `agent`, `disallowed-tools`,
`skills` and agent-type hooks. `claude_code_routes.py` (infrastructure) resolves names, applies
`Skill` denies and returns typed `ClaudeCodeRoute` entities. The CLI passes them to
`audit_claude_code`, like the session's tools.

Each route is searched in its own graph of two scopes, the caller and the worker. Siblings cannot
mix, existing subagent rows cannot change, and cost grows with the number of routes. Hooks are
merged per file, owner and event, so a file gives at most one route per event.

A fork or hook edge uses the `partial_context` hand-off, which spec 181 already reads as possible.
An inline skill uses `full_context` in both directions. The chain core is not changed (#799).

Constitution check before and after design passes. Domain holds the entity, infrastructure reads
files, application searches, the CLI composes.
