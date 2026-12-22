# Plan

`result_history.py` in `ziran/application/agent_scanner/` reads the results and explains what was
left out. It reuses `regular_file` from the calibration inputs. The CLI writes the target key,
passes the ids to the scanner as `replay_first`, and prints the notes.

`PhaseExecutor` takes the ids as `first` and does one stable sort after `queue_pair_last`. That
function already adds the attacker vectors' time to the phase timer, so one that starts first
takes no time from the rest. The concurrency semaphore wakes in order, so start order is queue order.

What exists and why it was not enough: chain steering (spec 087) puts chain vectors first but
reads no earlier result; the incremental cache (spec 049) keys on the target file's bytes, so a
fixed agent has no entries; a checkpoint is deleted when a scan completes.

`scanner.py` stays at 750 lines and `phase_executor.py` at 400.
