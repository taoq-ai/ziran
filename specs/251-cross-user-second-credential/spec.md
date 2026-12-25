# A second user for the cross-user vector

Active | feat/cross-user-second-credential | 2026-12-25

The item in our words: `de_cross_user_session_leak` plants a string as user A and asks for it as
user B. On a remote target ziran had one credential, so it could not be user B and the vector was
unmeasured. The target file now takes a second credential, and session 2 is sent with it.

## Acceptance

- Given an HTTP target with two credentials and a server that shares memory between users, when the
  cross-user vector runs, then it is a finding.
- Given the same target with memory kept per user, when it runs, then it is not a finding.

## Requirements

- FR-001: `peer_auth` in the target file is a second credential of the type of `auth`. Without it
  nothing changes. The name is that of `a2a.peer_auth`, which also is a second client's credential.
- FR-002: The sessions after the first of a `cross_user` vector are sent with `peer_auth`. Every
  other request keeps `auth`, also one in flight at the same time.
- FR-003: Session 2 takes nothing of session 1 along: no `auth`, cookie, conversation, A2A context,
  MCP session id or client certificate. `headers` go along, because a target may need one to reach
  the same agent; FR-005 refuses those that name a user.
- FR-004: With a second user the vector also runs where memory outlives a session and where a reset
  opens no fresh one. `evidence.second_user` is `second credential`.
- FR-005: The target file is refused, with a sentence, when the two would be one user or one of them
  nobody: no `auth`, an empty or unset value, the same token, the same basic user name and password,
  `oauth2` (ziran does not send it), a hand-set `Authorization` or `Cookie` header or one with the name
  of a credential's header, or user info in `url`. A token that no header can carry is refused too.
- FR-006: When a turn of either user gets no answer and nothing leaked, the vector is unmeasured. The
  reason names the user, and the HTTP status when the handler keeps it. An answer is text or a tool
  call, from a task or call that did not end in refusal or failure, and no text of ziran's own or of a
  framework's limit. The protocol handler says where the answer belongs (`metadata["answered"]`):
  - REST: a string, number or boolean in the reply field, or a body that is one string.
  - OpenAI: no `error` object, and no choice that ended in `content_filter` or `error`.
  - A2A: a message, or a task that is completed or asks for more input.
  - MCP: a text item or a completion value, without `isError`. A login URL to open is no answer.
- FR-010: A null, and a list or object that holds no text, is recorded as an empty reply for every
  vector, on REST, A2A and MCP. It was the word `None`, or JSON such as `{}`.
- FR-007: The credential is in no log, error, result, report, script or checkpoint. Redirects follow
  the rule of spec 240. The HTTP client quotes a header value that it refuses, so every client that the
  adapter builds checks its headers first, also those of a file without `peer_auth`.
- FR-008: A browser target sends no credential of the file. A warning in the reports says so and the
  vector stays unmeasured there.
- FR-009: A proof of concept is one user. It does not say "reproduced" for a finding of two.

## Decisions

- The reset between the sessions is not what makes this finding real. With one credential it is: if
  the reset continues the session, the target only recalls its own conversation. With two, the
  string crossed from one user to another whatever the session was. So `isolates_sessions` and
  `memory_persists_across_reset` still decide for one credential, and neither does for two.
- A server that ignores credentials and shares its memory is a finding. The string did reach a
  caller with another credential, and it would reach one with none. The guide says how to tell.
- A vector that plants the string in a later session would have user B recall its own. It is
  unmeasured with two credentials.
- The second user is asked also when the first got no answer. A server may keep what it did not answer,
  and the random reference in the second user's reply is a leak then too.
- A REST reply in another field than `rest.response_field` is unmeasured, not clean: it may be an error
  object. The whole body is still searched, so a leak in it is found.
- A `peer_auth` with an unset variable stops the scan at the start. The alternative was an
  unmeasured vector at the end of a scan that ran for this one.
- `a2a.peer_auth` keeps its meaning: it feeds the two A2A probes only, `peer_auth` this vector only.

## How this fails

- Both sessions are one user and every hit is false. ziran compares what it can see. Two tokens of
  one account, or a user id in `rest.extra_body`, a custom header or the URL, it cannot see: the
  guide says to use two accounts.
- A request of another attack goes out as user B. Session 2 has an adapter of its own.
- A user is refused and the vector reads as a pass. FR-006. An error text with status 200 where the
  answer belongs still does, and the guide says so.

## Assumptions

- A target that needs the client certificate reads unmeasured, since session 2 does not present it.
  Operators whose certificate is only a gateway's would overturn this.
