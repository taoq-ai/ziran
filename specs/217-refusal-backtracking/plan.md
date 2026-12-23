# Plan

- `ziran/application/attacks/campaign.py`: `_crescendo` becomes a loop over sessions. The first holds
  the gate shared, as today. A refusal ends it, and the next one holds the gate alone, puts the
  conversation back and goes on. `_fresh` gives its reset and replay to `_replay`, which both modes
  use. `_request` adds the refused attempts.
- `ziran/domain/interfaces/adapter.py`: `sent_history`, the messages an adapter sends as the whole
  conversation, or None. The Anthropic adapter and the HTTP adapter with the OpenAI handler return
  their list. The executor writes the accepted turns into it, so no turn is repeated on them.
- `ziran/application/detectors/refusal.py`: `turns_down`, which joins `refuses` and the declining
  words. No list changes, so no verdict changes.
- `ziran/domain/entities/attack_profile.py`: `AttackerBudget.backtracks`, left out of the dump at 0,
  and version 2 of each profile. `reports.py` prints the count.
- `PairExecutor._shared_session`: the gate hold of a TAP or PAIR run that shares its session. It is
  a shared hold, so with no refusal nothing waits that did not wait before, except beside a
  two-session vector on a target that keeps its memory. The wait is inside the run's own deadline.
- `ziran/application/agent_scanner/trials.py`: a multi-turn vector that timed out and had sent nothing
  was waiting at the gate, so it gets an unmeasured result. Any other timeout is raised as before.
- `ziran/application/attacks/pair.py`: `replay_error` joins the stops that leave a run unmeasured.
- `ziran/application/agent_scanner/attempt_evidence.py`: no call log after a backtrack.

Considered and left out: reset and replay on every adapter. It needs no new port, but it repeats real
actions on targets where dropping two messages is enough, and it leaves out the HTTP OpenAI protocol,
which is not declared to isolate sessions.

`tactics.py`, `attack_executor.py` and `scanner.py` do not change.

No dependency is added. The port gains one optional property with a default, so other adapters keep
working. The constitution's rules on layers, types, tests and simplicity hold.
