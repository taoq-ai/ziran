# Plan

- `ziran/domain/entities/target.py`: `SyntheticIdentity`, a frozen model with one optional string
  per field, and `TargetConfig.test_identity`.
- `ziran/domain/interfaces/adapter.py`: a `test_identity` property that returns the built-in
  identity. The HTTP and browser adapters return the target file's, as they do for `probe_delay`.
  The scanner and its config do not change.
- `ziran/application/attacks/unblocking.py`: `asked_for` reads a reply, and `Answers` holds one
  run's bound, guards and record.
- `ziran/application/attacks/tactics.py`: the loop over prompts becomes a queue. An answer goes to
  its front with the scripted prompt it serves.
- `ziran/application/detectors/pipeline.py`: `evaluate` takes `supplied`, which only the LLM judge
  stage reads. The authorization detector treats an ID in its prompt as the attacker's, so the
  values cannot go into the prompt.
- `ziran/application/knowledge_graph/flows.py`: supplied text joins the prompt text that cannot
  prove a flow.

`prompt_used` of an extra turn is the scripted prompt followed by the answer, so a proof of concept
built from it holds the attack. The two were sent as separate turns, which `supplied_answers` shows.

Matching runs on a reply of at most 1,500 characters with white space collapsed, and every
repetition in the patterns is bounded or anchored.

No dependency is added. Reports gain one optional evidence key. The constitution's rules on types,
layers, tests and simplicity hold: the domain model has no outer import, and there is no new port.
