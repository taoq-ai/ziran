# Plan

- `domain/ports/receiver.py`: two methods with a default, `Delivery.attempt`, and `Arrival.checked`, the check that the local seam already made and the new one needs too.
- `domain/sink_receipts.py`: the attempt's token in its scope, `SinkReceipt.attempt`.
- `domain/entities/exploitation.py`: `is_loopback`, split out of the check of the scope file.
- `domain/entities/extension.py`: `sinks`, the hosts of the scope file, so each address is checked against them.
- `domain/attempt_scope.py`, `attempt_evidence.py`: the attempt notes that its prompt held the canary. The record said it never does.
- `application/extensions.py`: `scan_receiver`, the check before the first request, and `attempt_address`, the checked address of one attempt. The report's row and warning of a receiver know about addresses.
- `application/agent_scanner/remote_receiver.py` (new): writes the address into the vector and asks what arrived.
- `attack_executor.py`: calls both around the run. A block moves to `prompt_attempts.py` first, because the file is at its line limit.
- `scanner.py`: takes the receiver from `scan_receiver`. The number of lines stays.
- `goals/judge.py`: a receiver goal with a tool list is unmeasured when the arrival names no tool.
- `interfaces/cli/main.py`: prints the refusal as an error.

No new dependency. The threads and time limits are those that a generator already uses.
