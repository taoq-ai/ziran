# Plan: each chain reports whether it was demonstrated, attempted or never attempted

Order: tests first (`tests/unit/application/test_chain_status.py`), then the code.

1. `domain/entities/capability.py`: `ChainAttempt` (status, vectors_tried, estimate) and
   `DangerousChain.attempt`, default `None`.
2. `domain/entities/phase.py`: a `CampaignResult` validator runs `ChainAttempt` over each chain
   dict that carries `attempt`.
3. `agent_scanner/chain_planner.py`: `tally` (wins and losses over measured results) and
   `estimate`, shared by `replan`; `attempts(chains, targets, results)` sets each chain's attempt.
4. `agent_scanner/result_builder.py`: call `attempts`, add `metadata["chain_status"]`.
5. Reports: `reports.py` (`chain_status_summary`, the Markdown summary row and section),
   `html_report.py` (the section), `main.py` (the terminal summary row and Status column).
6. Docs: the chain planning section of `docs/concepts/adaptive-campaigns.md`.

Every place a result is merged or rebuilt:

- trials `combine`: per vector, before the builder; the builder reads the merged results.
- checkpoint resume and the scan cache: results come back as `AttackResult`s and the builder
  recomputes; the attempt is never stored outside the final result.
- report re-render from JSON (`ziran report`): reads the chain dicts; the `CampaignResult`
  validator refuses an invalid attempt.
- SARIF write and `campaign_from_sarif`: unchanged; chains carry no attempt there.

Rollback: revert the merge commit; the new field defaults to `None` and older results render as
before.
