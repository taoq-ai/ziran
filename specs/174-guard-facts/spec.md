# Guard facts

Issue #660 records declared controls on tools and ports and uses them across static
audit, campaign chain discovery and trace analysis.

## Requirements

- Use one rule model with kind, target, scope and source. Include file and line
  when available. Persist facts alongside the graph.
- Read Claude Code project and local permission, sandbox and PreToolUse settings.
  Include the user's settings only with `--user-settings`. Include plugin
  PreToolUse matchers. Keep hook bodies, environment settings and key helpers
  out of evidence.
- Extract LangGraph compile-time interrupts, OpenAI Agents SDK guardrails and
  approval declarations, CrewAI task review, operator rules and legacy adapter
  confirmation flags. Discovery does not invoke guard callbacks.
- Suppress tool-wide denies and scoped denies when a concrete call matches.
  Preserve chains through approvals, hooks, guardrails and network allowlists.
  Report matching facts under chain evidence in JSON and SARIF.
- Keep the report shape for targets without guard facts.

## Verification

Exercise the audit and HTTP scan CLI, including JSON and SARIF, and verify
guard extraction with the installed framework packages. Cover trace deny
matching, graph round-tripping, user settings opt-in and sandbox behavior.
