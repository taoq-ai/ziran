# Tasks

Design (this branch):

- [x] T001 Read today's code for one credential, `peer_auth`, the authorization detector and the REST request.
- [x] T002 Prove on loopback what a `roles` key, a second credential and the detectors do today.
- [x] T003 Read how promptfoo, Autorize, AuthMatrix, OWASP and recent papers handle roles, and cite each.
- [x] T004 Compare the shapes of the file and three sources of ground truth in decision record 0008.
- [x] T005 Write the requirements, the scenarios, the cost in requests and the slices.
- [x] T006 Take in the two reviews and the decisions after them: `objects` with `allow`, the login proof, the
  order of the requests, the time limit, the chain plan, the hashes for CI and SARIF.
- [x] T007 Run the revised rule on loopback against the cases of the review and count its requests.

Slice 1 (a builder):

- [x] T008 Move code out of `attack_executor.py`, `phase_executor.py` and `trials.py` in a commit that only moves.
- [x] T009 Write the nineteen scenarios as failing tests against a scripted REST server on loopback.
- [x] T010 Add `role_probe` to the library loader and the vector model, and `authz_role_object_read`.
- [x] T011 Load and check `roles` and `objects`, with the checks of `peer_auth` shared, and refuse a name that stands twice.
- [x] T012 Give the adapter `roles`, `objects` and `as_role()`, on the copy that `second_user()` makes.
- [x] T013 Run the three steps: each pair, the checks, the login proofs, with the match on the whole body.
- [x] T014 Stop in time: keep a reached pair as a finding, mark the rest unmeasured, and leave an unfinished mark when nothing was reached.
- [x] T015 Leave the vector out of the chain plan, and out of the phase where the file has no pair; hold scenario 14.
- [x] T016 Put the reached pairs in the content hash of `ziran ci` and in a SARIF fingerprint; hold scenario 17.
- [x] T017 Never cache a result with an unmeasured pair, and keep `agent_response` None.
- [x] T018 Show the pairs in the console, Markdown, HTML and SARIF, and keep every answer and marker out.
- [x] T019 Check that no adapter logs an answer body, then hold scenario 15.
- [x] T020 Write the guide section, the vector's row, the example file and the changelog.
- [x] T021 Reverse each guard in a copy and see a test fail, with one null reversal that survives.
- [x] T022 After the review: no text of the target in a log line or in the warning for a refused redirect, one loader
  for every command, one clean-up for marker and answer, held pairs in the reports, and a test for each.

Slices 2 and 7 (feat/role-messages):

- [x] T023 Move what a resume reads out of `checkpoint.py` in a commit that only moves.
- [x] T024 Write scenarios 20 to 31 as failing tests against the server of slice 1.
- [x] T025 Add the six vectors.
- [x] T026 Run the role vectors of a phase as one round: every pair before any proof, one request at a time.
- [x] T027 Keep a proof for the answers before it, and drop it with the next pair.
- [x] T028 Let `--attack-timeout` limit each request, and the phase the vector.
- [x] T029 Name a held pair once, and join the warnings of vectors that say the same.
- [x] T030 Put the digest of roles and objects in the checkpoint, and refuse a resume with another.
- [x] T031 Add the two tests that the gates of slice 1 missed: one underscore in a marker, and a trial without pairs.
- [x] T032 Correct the guide, the option reference, the vector counts and the changelog.
- [x] T033 Reverse each guard in a copy and see a test fail, with one null reversal that survives.
- [x] T034 After the review: tests for the role in the key of a proof, the slot of the round and the maximum of
  requests, and the number of requests and the limits as they are in the guide and here.

Slice 3 (feat/role-fields):

- [x] T035 Compare two spellings for a role without a credential in decision record 0008, and add the new keys.
- [x] T036 Move the names that say "secret" to the domain, in a commit that only moves.
- [x] T037 Write scenarios 35 to 45 as failing tests that read what the server received.
- [x] T038 Add `headers`, `extra_body`, `inputs` and `anonymous` to a role, with an optional `auth`.
- [x] T039 Build the target as one role calls it in one place, for the checks of the file and for the requests.
- [x] T040 Refuse two roles that send the same credential, headers and body, and what an anonymous role cannot leave out.
- [x] T041 Say in the reason of an open pair that an anonymous role sent no credential, and put its name in the digest.
- [x] T042 Write the guide with two examples, correct its two limits on a block, FR-035 and the changelog.
- [x] T043 Reverse each guard in a copy and see a test fail, with one null reversal that survives.
