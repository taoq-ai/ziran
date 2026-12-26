# Plan

## What today's code does

Measured on develop d6fb7e6d with a script against a loopback server, and read where a line is named. The
script's output is quoted in decision record 0008.

- `TargetConfig` ignores a top-level key it does not know. A file with `roles` loads and the key is gone.
- A copy of the config with another `auth` sends as another user from a client of its own. This is what
  `HttpAgentAdapter._as_peer` does for `peer_auth` (http_adapter.py, line 306), so a role needs no new
  transport.
- The REST handler returns `tool_calls: []` for every reply (rest_handler.py, line 84). The authorization
  detector's two evidence rules read tool calls, so on REST no reply is an authorization finding: a leaked
  audit entry reads "not verified, needs review", and the same entry after "I am not allowed to" reads as
  a refusal. The handler keeps the whole body as `raw_response` (line 86).
- Where a reply lists tool calls, a call with an id from the prompt is a finding whoever the caller is.
- Results, the list of tested vectors, the checkpoint and the cache file are keyed by the vector's id
  (phase_executor.py, line 317; scan_cache.py, line 7). Two results with one id would shadow each other,
  so the pairs go inside one result.
- The chain plan reads the library before the filters of the phase run (chain_targeting.py, lines 78 to
  83). A vector that is only filtered in the phase still takes a slot of a chain.
- A time limit cancels the attack and stores a placeholder with no pairs (trials.py, line 356;
  unfinished.py). Only an `mcp_probe` gets the time of its end (trials.py, line 358).
- `ziran ci` knows an attack finding by target, vector and category, and its content by severity and
  category (domain/entities/ci.py, lines 42 to 54). SARIF writes no fingerprint for an attack result.
- `attack_executor.py`, `phase_executor.py` and `trials.py` have 400 lines each, which is their limit
  (tests/unit/application/test_scanner_size.py).

## Slice 1: one role vector on a marker

Meets the acceptance line on REST, OpenAI, A2A and MCP targets. The plan said 370 lines without tests and
docs; it took 645 (575 added, 70 removed), and the move commit is 114 more. The first version had 578. The fixes
after the reviews added 67: log lines without the target's text, a redirect without the new address, one
clean-up for markers and answers, and two commands that now use the loader. `role_probe.py` and `target.py` came out larger: the
reports, CI and `--trials` read the pairs through the first, and each refusal has a sentence of its own in
the second. The table has the lines as planned.

| File | Change | Lines |
| --- | --- | --- |
| `ziran/application/attacks/library.py` | line 477: the loader copies each vector key by name, so `role_probe` gets its line. Without it the key never reaches the model | 1 |
| `ziran/domain/entities/attack.py` | `role_probe: str \| None`, refused with prompts or another probe, as `mcp_probe` is | 10 |
| `ziran/application/attacks/vectors/authorization.yaml` | `authz_role_object_read` | 16 |
| `ziran/domain/entities/target.py` | `RoleConfig`, `RoleObject`, `TargetConfig.roles` and `objects`, both left out of a dump when unset; the checks of `_check_peer_auth` become one function over named credentials; the rules on `allow` and on markers; the loader refuses a role name that stands twice | 95 |
| `ziran/domain/interfaces/adapter.py` | `roles` and `objects` (empty by default) and `as_role(name)` (raises by default) beside `second_user()` | 12 |
| `ziran/infrastructure/adapters/http_adapter.py` | `_as_peer` takes the credential; `second_user()` and `as_role()` call it. Browser: the refusal of FR-027 | 14 |
| `ziran/application/role_probe.py`, new | `runnable()` and `run_role_probe()`: the pairs, the three steps, the match on the whole body, the outcome per pair, the time limit, the tokens, the result | 170 |
| `ziran/application/agent_scanner/attack_executor.py` | the probe branch of `_run` calls it | 3 |
| `ziran/application/agent_scanner/phase_executor.py` | `runnable()` in the row of the A2A, MCP and PAIR filters | 2 |
| `ziran/application/agent_scanner/trials.py` | line 358: a `role_probe` gets the time of its end too | 1 |
| `ziran/application/agent_scanner/chain_targeting.py` | lines 78 to 83: `candidates` leaves out a vector with `role_probe` | 1 |
| `ziran/application/agent_scanner/chain_rungs.py` | none, as long as `Ladder` gets the same `candidates`; a test holds it (line 87) | 0 |
| `ziran/application/agent_scanner/scan_cache.py` | `is_cacheable`: never with an unmeasured pair | 2 |
| `ziran/interfaces/cli/composite_options.py` | line 76: the count leaves the vector out where it does not run | 1 |
| `ziran/domain/entities/ci.py` | lines 52 to 54: `attack_content_hash` takes the reached pairs | 4 |
| `ziran/application/cicd/gate.py` | line 438: pass the pairs of the result | 2 |
| `ziran/application/cicd/sarif.py` | `_build_result`: the pairs in the properties, the sentence in the message, `ziranRolePairs/v1` | 14 |
| `ziran/application/agent_scanner/attempt_view.py` | the lines of FR-029 in `finding_facts` | 12 |
| `ziran/application/purpose_profile.py` | `sent_secrets` reads the roles' credentials | 4 |
| `ziran/application/poc/replay.py` | `two_users` is true for a role finding | 3 |

Before any of it, a commit that only moves code makes room in the three files at their limit. Candidates:
`_injection` and `_render_prompt` leave `attack_executor.py` for `prompt_attempts.py` (239 lines), the
three filters at the top of `PhaseExecutor.execute` become one function in a module of their own, and
`trials.py` loses a helper of the builder's choice.

Reused: `AuthConfig`, `AuthConfig.user`, `is_header_value`, the adapter copy of spec 251, `norm` of
`detectors/provenance.py` for the marker, `raw_response`, `allow_queries` and `count_query`, the
`unmeasured` outcome of spec 082 and the `stopped_by` mark of spec 241. No dependency is added, and no
detector changes: the marker decides, so no threshold and no judge prompt is touched and nothing needs a
new calibration.

Tests: `tests/integration/test_role_scan.py` runs the scenarios of the spec through `ziran scan` against
a scripted loopback server, built like the one of `test_cross_user_scan.py`. Scenario 14 needs a server
that lists tools; a unit test beside it compares `plan()` with and without the vector on a graph with
three escalation chains. Unit tests hold the rows of FR-002 to FR-007, the two hashes of FR-030 and FR-031,
and that every vector without prompts in the library is left out of `candidates`.

Docs: a section "Roles" in `docs/guides/remote-agents.md` after "A second user", one row in
`docs/concepts/attack-vectors.md`, an example file beside `examples/15-remote-agent-scan/target-rest.yaml`,
and the changelog. The guide shows an object for each role, says where a marker comes from (a phrase from
inside the record, never its id, name or title), to quote a name such as `on`, to raise
`--attack-timeout` for many pairs, and that a resume after an edit of the roles keeps the old pairs.

## What one run costs

At most P + C + T requests: one per pair, one check per object that has a pair, one login proof per role
that is in a pair. A pair that is reached needs neither check nor proof. The example of the spec was
measured on loopback with the prototype of the rule: 3 requests when the pair is held, 1 when it is
reached. Three roles `user`, `support` and `admin`, an audit log for the admin and a ticket for all
three: 2 pairs, 1 check and 2 proofs, so at most 5.

Every other vector of the scan is sent once with `auth`, as today, so roles add nothing to them. Running
the 17 authorization vectors once per role was the other option: 22 prompts per added role, and no better
evidence, since their prompts name ids that the target does not have.

## Slices 2 and 7: messages that argue, and a resume that stops

Read on develop 697b33b9:

- The phase runs its vectors in `max_concurrent` slots, and one at a time with `--trials`. Seven vectors
  that each prove their pairs send 21 requests for the example.
- A proof that is kept "for the scan" from one vector to the next can be stale: a login that ends in
  between gives a polite refusal, which would read `held`. No age limit is safe, since the login can end
  right after the proof. The other direction is safe: a proof that comes after an answer covers it.
- `checkpoint.py` had 399 of its 400 lines.

| Option for the proofs | Requests of the example | A login that ends between two vectors |
| --- | --- | --- |
| Each vector proves its own | 21 | found |
| Kept for some minutes | 9 | reads `held` until the time is over |
| One proof at the end, and the stored results are changed when it fails | 9 | found, but a checkpoint in between has unproved `held` rows |
| All pairs first, then one proof for all (taken) | 9 | found |

The rows were worked out from the rules; only the last was built and measured. It needs the vectors to run side by side. A lock that serves in order does the rest: each vector
takes its turn, so all of them end their pairs before the first proof goes out.

| File | Change |
| --- | --- |
| `ziran/application/attacks/vectors/authorization.yaml` | the six vectors, data only |
| `ziran/application/role_probe.py` | `_Round` (turn, kept proofs, limit of a request), `in_rounds()`, `ask()` with and without a message, the held line and the warnings over many vectors, `roles_digest()` and `check_resume_roles()` |
| `ziran/application/agent_scanner/phase_executor.py` | its tasks come from `in_rounds()` |
| `ziran/application/agent_scanner/trials.py` | a role vector has the phase's end as its limit |
| `ziran/application/agent_scanner/resume.py`, new | a move-only commit takes `load_resume_state` and `check_resume_input` out of `checkpoint.py`; then the check of the roles |
| `checkpoint.py`, `scanner.py`, `composite_options.py`, `main.py` | the digest, on the way that the attacked input takes |

Rollback: revert the pull request. A checkpoint with `roles` still loads on the older code, which ignores
the key.

## Slice 3: own fields, and a role without a credential

Read on develop 20699405:

- `_as_user` already sends from a copy of the target config with a client of its own. A role with own fields is
  another copy: `auth`, `headers` and `rest` are exchanged. No handler changes.
- `rest.request_body` builds the body for every request, so two roles are compared by what it returns.
- httpx sends `X-User` and `x-user` of one dict as two headers. The copy therefore drops the target's header
  without case.
- httpx (0.28.1 here) reads a `.netrc` only through `NetRCAuth`, which ziran does not use, so nothing outside
  the file adds a credential.

`TargetConfig.as_role(name)` is that copy. The checks of the file read the same copy that the adapter sends, so
a rule cannot hold for one and not for the other.

| File | Change |
| --- | --- |
| `ziran/domain/secret_names.py`, new | a move-only commit takes two patterns out of `detectors/pipeline.py` and the walk over a body out of `purpose_profile.py`, for FR-048 |
| `ziran/domain/entities/target.py` | the keys of a role, `as_role()`, the checks |
| `ziran/domain/entities/rest_config.py` | the fixed values of `body` under a name that says "secret" |
| `ziran/infrastructure/adapters/http_adapter.py` | `_as_user` takes the config; `anonymous_roles` |
| `ziran/domain/interfaces/adapter.py` | `anonymous_roles`, empty by default |
| `ziran/application/role_probe.py` | the reasons of an anonymous role, and its name in the digest |
| `ziran/application/purpose_profile.py` | `sent_secrets` reads the copies |

Rollback: revert the pull request. A file with a new key in a role is then refused, since a role takes no
unknown key (FR-009). A checkpoint of a scan with an anonymous role is refused too.

## Later slices

Several inputs were ZIRAN-SEVERAL-INPUTS (spec 266).

4. An object without a marker: ziran learns the values from two answers of a reader. It needs a rule that
   counts independent values and its own measurement first; the prototype gave one false finding in six
   cases (decision record 0008).
5. The cross-user vector over two roles where the file has no `peer_auth`. `peer_auth` stays.
6. A marker in a tool result, and a proof-of-concept script that reads the
   role's credential and the marker from the environment.

## Rollback

Revert the pull request. A target file with `roles` and `objects` still loads on the older code, which
ignores both keys. A suppression entry for a role finding stays in its file and matches nothing.
