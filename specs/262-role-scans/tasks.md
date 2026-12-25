# Tasks

Design (this branch):

- [x] T001 Read today's code for one credential, `peer_auth`, the authorization detector and the REST request.
- [x] T002 Prove on loopback what a `roles` key, a second credential and the detectors do today.
- [x] T003 Read how promptfoo, Autorize, AuthMatrix, OWASP and recent papers handle roles, and cite each.
- [x] T004 Compare three shapes of the file and three sources of ground truth in decision record 0008.
- [x] T005 Write the requirements, the scenarios, the cost in requests and the slices.

Slice 1 (a builder, after the owner has agreed to the format):

- [ ] T006 Move code out of `attack_executor.py` and `phase_executor.py` in a commit that only moves.
- [ ] T007 Write the twelve scenarios as failing tests against a scripted REST server on loopback.
- [ ] T008 Load and check `roles`, with the checks of `peer_auth` shared by both.
- [ ] T009 Give the adapter `roles` and `as_role()`, on the copy that `second_user()` makes.
- [ ] T010 Add `role_probe` to the vector model and `authz_role_object_read` to the library.
- [ ] T011 Run the pairs: harmless message, owner's check, the role's request, the outcome.
- [ ] T012 Leave the vector out where the file has no roles, and hold scenario 8.
- [ ] T013 Show the pairs in the console, Markdown, HTML and SARIF, and keep every reply and marker out.
- [ ] T014 Check that no adapter logs a reply body, then hold scenario 9.
- [ ] T015 Write the guide section, the vector's row, the example file and the changelog.
- [ ] T016 Reverse each guard in a copy and see a test fail, with one null reversal that survives.
