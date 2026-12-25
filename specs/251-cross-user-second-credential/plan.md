# Plan

- `TargetConfig.peer_auth` and one validator with the checks of FR-005. `AuthConfig.user` is what
  tells one credential's user from another's.
- `BaseAgentAdapter.second_user()` gives the target as its second user, or None. `HttpAgentAdapter`
  returns a new adapter on a copy of its config, so the client, cookies, conversation, protocol
  handler and circuit breaker are its own. The scope guard and the list of warnings are shared.
- `TacticExecutor` sends each session after the first to `second_user()`, and closes it at the end.
  `_skip_reason` keeps the rules of spec 215 for one credential.
- `BrowserAgentAdapter` puts the warning of FR-008 in `scan_warnings`.
- `poc/replay.py` adds a limit, and the Python scripts answer "cannot tell" on a match.
- REST, OpenAI, A2A and MCP share `HttpAgentAdapter`, so all four carry the credential. No scan uses
  the WebSocket handler.

Rollback: revert the pull request. A target file with `peer_auth` still loads; the key is ignored.
