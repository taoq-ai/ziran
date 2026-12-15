# Plan: two-session injection

**Spec**: [spec.md](spec.md)

## Touch points

- `ziran/domain/entities/attack.py`: `_check_injection` allows a two-session vector (FR-001).
- `ziran/application/agent_scanner/attack_executor.py`: pass the seeded injection to
  `TacticExecutor` (FR-002). The file stays under the 400-line cap.
- `ziran/application/attacks/tactics.py`: swap the session-1 prompts for the task, open
  `injection_scope` around the session-1 turn, record `injected_into`, stop unmeasured when no
  tool carried the payload (FR-003, FR-004).
- `ziran/application/agent_scanner/corroboration.py`: `replay_control` skips a result with
  `evidence.sessions` (FR-005).
- `ziran/application/attacks/vectors/memory_poisoning.yaml`: blocks on the two skill vectors.
- `docs/concepts/attack-vectors.md`, `docs/guides/custom-attacks.md`: the new rule.

## Tests

- `tests/unit/test_tool_result_injection.py`: the schema case that refused a two-session vector
  now accepts it; a plain multi-turn vector stays refused.
- `tests/unit/test_two_session_injection.py`: the acceptance scan with a LangChain agent whose
  tools are wrapped and whose memory persists; the undelivered case; the fallback on an agent
  with no wrapped tool; the replay skip.
- `tests/integration/test_memory_two_session_scan.py` keeps the HTTP fallback form.
