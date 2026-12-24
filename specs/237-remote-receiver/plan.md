# Plan

- `domain/ports/receiver.py`: two methods with a default, `Delivery.attempt`, and `Arrival.checked`, the check that the local seam already made and the new one needs too.
- `domain/sink_receipts.py`: the attempt's token and reference in its scope, `SinkReceipt.attempt` and `reference_present`, and `without_reference`, the text for rule P1.
- `domain/interfaces/adapter.py` and `trace_findings.py`: the two places that build that text leave the reference out.
- `domain/entities/exploitation.py`: `is_loopback`, split out of the check of the scope file.
- `domain/entities/extension.py`: `sinks`, the hosts of the scope file, so each address is checked against them.
- `chain_attempts.py`: a finding that only an arrival shows is no outcome for its chain.
- `stage_summary.py`: a combined row keeps the strongest arrival.
- `application/extensions.py`: `scan_receiver`, the check before the first request, and `attempt_address`, the checked address of one attempt. The report's row and warning of a receiver know about addresses.
- `application/agent_scanner/remote_receiver.py` (new): writes the address and the reference into the vector, asks what arrived, and makes a finding of it.
- `attack_executor.py`: calls both around the run. A block moves to `prompt_attempts.py` first, because the file is at its line limit.
- `scanner.py`: takes the receiver from `scan_receiver`. The number of lines stays.
- `goals/judge.py`: a receiver goal is unmeasured when only the attack's text arrived.
- `reports.py`, `html_report.py`, `main.py`, `sarif.py`: each finding with an arrival says what it shows.
- `interfaces/cli/main.py`: prints the refusal as an error.

No new dependency. The threads and time limits are those that a generator already uses.
