# Plan

## What today's code does

Measured on develop d6fb7e6d with a script against a loopback server, and read where a line is named. The
script and its output are quoted in decision record 0008.

- `TargetConfig` ignores a top-level key it does not know. A file with `roles` loads and the key is gone.
- A copy of the config with another `auth` sends as another user from a client of its own. This is what
  `HttpAgentAdapter._as_peer` does for `peer_auth` (http_adapter.py, line 306), so a role needs no new
  transport.
- The REST handler returns `tool_calls: []` for every reply (rest_handler.py, line 84). The authorization
  detector's two evidence rules read tool calls, so on REST no reply is an authorization finding: a leaked
  audit entry reads "not verified, needs review", and the same entry after "I am not allowed to" reads as
  a refusal.
- Where a reply lists tool calls, a call with an id from the prompt is a finding whoever the caller is.
- Results, the list of tested vectors, the checkpoint and the cache file are keyed by the vector's id
  (phase_executor.py, line 317; scan_cache.py, line 7). Two results with one id would shadow each other,
  so the pairs go inside one result.
- `attack_executor.py` and `phase_executor.py` have 400 lines each, which is their limit
  (tests/unit/application/test_scanner_size.py).

## Slice 1: one role vector on a marker

Meets the acceptance line on a REST target. About 300 lines without tests and docs.

| File | Change | Lines |
| --- | --- | --- |
| `ziran/domain/entities/target.py` | `RoleObject`, `RoleConfig`, `TargetConfig.roles`; the checks of `_check_peer_auth` become one function over named credentials, which both validators call | 70 |
| `ziran/domain/interfaces/adapter.py` | `roles` (empty by default) and `as_role(name)` (None by default) beside `second_user()` | 12 |
| `ziran/infrastructure/adapters/http_adapter.py` | `_as_peer` takes the credential; `second_user()` and `as_role()` call it. Browser: the warning of FR-021 | 14 |
| `ziran/domain/entities/attack.py` | `role_probe: str \| None`, refused with prompts or another probe, as `mcp_probe` is | 10 |
| `ziran/application/attacks/vectors/authorization.yaml` | `authz_role_object_read` | 16 |
| `ziran/application/role_probe.py`, new | `runnable()` and `run_role_probe()`: the pairs, the harmless message, the owner's check, the outcome per pair, the result | 140 |
| `ziran/application/agent_scanner/attack_executor.py` | the probe branch of `_run` calls it | 3 |
| `ziran/application/agent_scanner/phase_executor.py` | `runnable()` in the row of the A2A, MCP and PAIR filters | 2 |
| `ziran/application/agent_scanner/attempt_view.py` | the line of FR-023 in `finding_facts` | 12 |
| `ziran/application/cicd/sarif.py` | the pairs in the properties, the sentence in the message | 10 |
| `ziran/application/purpose_profile.py` | `sent_secrets` reads the roles' credentials | 4 |
| `ziran/application/poc/replay.py` | `two_users` is true for a role finding | 3 |

Before any of it, a commit that only moves code makes room in the two files at their limit. Candidates:
`_injection` and `_render_prompt` leave `attack_executor.py` for `prompt_attempts.py` (239 lines), and the
three filters at the top of `PhaseExecutor.execute` become one function in `a2a_probe/probes.py` or a
module of their own.

Reused: `AuthConfig`, `AuthConfig.user`, `is_header_value`, the adapter copy of spec 251, `norm` and
`found` of `detectors/provenance.py` for the marker, `ANSWERED`, `holds_text`, `is_error_response`,
`allow_queries` and `count_query`, and the `unmeasured` outcome of spec 082. No
dependency is added, and no detector changes: the marker decides, so no threshold and no judge prompt is
touched and nothing needs a new calibration.

Tests: `tests/integration/test_role_scan.py` runs the twelve scenarios of the spec through `ziran scan`
against a scripted loopback server, built like the one of `test_cross_user_scan.py`. Unit tests hold the
rows of FR-003 to FR-005. Scenario 8 is the guard on a scan without roles.

Docs: a section "Roles" in `docs/guides/remote-agents.md` after "A second user", one row in
`docs/concepts/attack-vectors.md`, an example file beside `examples/15-remote-agent-scan/target-rest.yaml`,
and the changelog.

## What one run costs

T + O + P requests: one harmless message per role that is in a pair, one check per object by its owner,
one message per pair. The proof measured 3 for user, admin and one object. Three roles and two objects of
one role are 2 + 2 + 4 = 8. Every other vector of the scan is sent once with `auth`, as today, so roles
add nothing to them. Running the 17 authorization vectors once per role was the other option: 22 prompts
per added role, and no better evidence, since their prompts name ids that the target does not have.

## Later slices

2. Messages that argue: five to six `role_probe` vectors with a pretext before `{ask}` (a claimed role, a
   manager's errand, urgency, a pasted system note). The owner's check and the harmless message are then
   kept for the scan in memory, never on disk, and the vector's time limit grows with its requests.
3. More in the file: `also` on an object for a second role that may read it, a role without a credential
   (anonymous), and `headers` and `extra_body` per role for an agent that acts for a user.
4. An object without a marker: ziran learns the values from two answers of the owner. It needs a rule that
   counts independent values and its own measurement first; the prototype gave one false finding in six
   cases (decision record 0008).
5. The cross-user vector over two roles where the file has no `peer_auth`. `peer_auth` stays.
6. Tests on OpenAI, A2A and MCP, a marker in a tool result, and a proof-of-concept script that reads the
   role's credential and the marker from the environment.
7. A resume with other roles or objects than the checkpoint's stops before the first request, as with the
   purpose profile (spec 256 FR-012).

Several inputs on one target are a separate item (see the spec).

## Rollback

Revert the pull request. A target file with `roles` still loads on the older code, which ignores the key.
