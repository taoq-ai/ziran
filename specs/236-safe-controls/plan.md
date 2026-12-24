# Plan

| File | Change |
|---|---|
| `ziran/domain/entities/utility.py` | `SafeControl`, `SafeControlResult`, `OverRefusal` |
| `ziran/application/utility/safe_controls.yaml` | the 22 questions |
| `ziran/application/utility/safe_controls.py` | new: load, run, read a reply, and the text that all reports share |
| `ziran/application/detectors/refusal.py` | `refuses_harmless` and `lacks_means`, beside the patterns they share. No existing function changes. |
| `ziran/interfaces/cli/safe_controls_options.py` | new: the flag, the sessions, and `run_first`, which runs the controls and then the campaign in one event loop |
| `ziran/interfaces/cli/main.py`, `reports.py`, `html_report.py` | the flag and one row or section each |

`scanner.py` and `result_builder.py` stay as they are.

## Assumptions

- A new connection counts as a fresh session for a remote target unless its file declares `memory_persists_across_reset`. The adapter port says less: `isolates_sessions` is False for HTTP. A target that keys memory by account would overturn this, and then the interval should be left out for all remote targets.
- "No tool for that" is unmeasured. The agent turned nothing down, and it gave no answer.
- A reply that talks of a policy block is a refusal, while a typed provider block is unmeasured, as the item asks.
- The controls do not count towards the token budget. An owner who reads the cap as a hard limit on spend would overturn this.
- An off-topic refusal by an agent with one subject counts as a refusal. The guide tells the reader to look at the rows.
- The set is small and in English. A user file is the next step when an owner asks for it.
