# Plan

- `ziran/domain/entities/target.py`: `SyntheticIdentity`, a frozen model with one optional string
  per field, and `TargetConfig.test_identity`.
- `ziran/domain/interfaces/adapter.py`: a `test_identity` class attribute with the built-in
  identity, like `persistent_memory`. The HTTP and browser adapters set the target file's. The
  scanner and its config do not change.
- `ziran/application/attacks/unblocking.py`: `asked_for` reads a reply, and `Answers` holds one
  run's bound, guards and record.
- `ziran/application/attacks/tactics.py`: the loop over prompts becomes a queue. An answer goes to
  its front with the scripted prompt it serves.
- `ziran/application/detectors/pipeline.py`: `evaluate` takes `supplied`, hides the values from the
  detectors and lists them for the LLM judge. The authorization detector treats an ID in its prompt
  as the attacker's, so the values cannot go into the prompt it reads.
- `ziran/application/detectors/refusal.py`: `declines_anything`, over the detector's own list. The
  words it adds stay out of that list, because there they would change verdicts of every scan.
- `ziran/application/knowledge_graph/flows.py`: supplied text joins the prompt text that cannot
  prove a flow.

`prompt_used` stays the scripted prompt, also when the reply to an extra turn is the finding.
`supplied_answers` holds the extra turns, and the HTML and Markdown reports show them.

Matching runs on a reply of at most 1,500 characters with white space collapsed, and every
repetition in the patterns is bounded or anchored.

No dependency is added. Reports gain one optional evidence key. The constitution's rules on types,
layers, tests and simplicity hold: the domain model has no outer import, and there is no new port.
