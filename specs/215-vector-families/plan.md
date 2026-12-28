# Plan

- `domain/hidden_text.py` writes text as tag characters, variation selectors or zero-width bits and
  reads it back for reports.
- `AttackPrompt` gains `hidden`, and `nonce`, which the executor sets and no dump holds.
  `AttackVector` gains `cross_user` and the load checks.
- `agent_scanner/nonce.py` fills `{nonce}`, `{nonce_a}`, `{nonce_b}` and `{hidden}` once for each
  attempt, from `AttackExecutor.execute`, so every tactic and trial gets its own string.
- `detectors/nonce.py` gives the verdict. `DetectorPipeline.evaluate` returns it before any other
  detector when the prompt has a nonce.
- `TacticExecutor` reuses the two-session run of spec 113, with one function for the skip reason.
- `vectors/planted_strings.yaml` holds the six vectors.

`scanner.py`, `phase_executor.py`, `goals/judge.py`, `attacks/campaign.py` and the A2A handler do not
change.
