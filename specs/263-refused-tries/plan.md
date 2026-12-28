# Plan

- `ziran/application/attacks/turn_drop.py` (new): `refuses_in_words`, the rule taken out of `campaign.py`;
  `exchange`, which finds the two messages; `drop`, which takes them out.
- `ziran/application/attacks/pair.py`: `_attempt` remembers the exchange, `_drop_refused` drops it, and the loop
  marks the try. TAP uses the same two methods.
- `ziran/application/attacks/campaign.py`: `_leave_out` for a node of a shared TAP session. `_goes_back` takes
  the rule from `turn_drop.py`.
- `ziran/domain/attempt_scope.py`: `forget_message` moves a message to `Attempt.refused`.
- `conversation.py` writes `refused` into the evidence, and `poc/replay.py` words the note.
- `docs/concepts/attack-vectors.md` and `CHANGELOG.md`.
- `tests/unit/test_refused_tries.py`: scripted targets behind the three adapters, in process.

Considered and left out: holding the gate alone for each drop. The drop has no await and takes out two known
messages, so no other run can be cut by it.

No setting or dependency is added. The port's `sent_history` now states what the drop relies on. No attacker prompt or budget changes, so the profiles keep version 2.
