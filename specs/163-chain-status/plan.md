# Plan: each chain reports whether it was demonstrated, attempted or never attempted

Order: tests first (`tests/unit/application/test_chain_status.py`), then the code.

1. `domain/entities/capability.py`: `ChainAttempt` (status, vectors_tried, estimate) and
   `DangerousChain.attempt`, default `None`.
2. `domain/entities/phase.py`: a `CampaignResult` validator runs `ChainAttempt` over each chain
   dict that carries `attempt`.
3. `agent_scanner/chain_planner.py`: `tally` (wins and losses over measured results) and
   `estimate`, shared by `replan`; `attempts(chains, targets, results)` sets each chain's attempt.
4. `agent_scanner/result_builder.py`: call `attempts`, add `metadata["chain_status"]`.
5. Gate round 1: `ChainTarget.agent` (`phase.py`), set by `chain_targeting.plan`; `attempts`
   joins on (tools, type, agent). Gate round 2: `CampaignCheckpoint.chain_targets` (optional)
   holds the run's plan; `chain_targeting.campaign_steering` keeps the stored targets' tested
   vectors on a resume and plans only the remaining phases' untested vectors; an older
   checkpoint re-plans over every requested phase.
6. Reports: `reports.py` (`chain_status_summary`, the Markdown summary row and section),
   `html_report.py` (the section), `main.py` (the terminal summary row and Status column).
7. Docs: the chain planning section of `docs/concepts/adaptive-campaigns.md`.

Every place a result is merged or rebuilt:

- trials `combine`: per vector, before the builder; the builder reads the merged results.
- checkpoint resume: results come back as `AttackResult`s; the stored plan keeps each tested
  vector with its chain, also when discovery changes (tested through `run_campaign`); an older
  checkpoint re-plans over every requested phase (tested).
- scan cache: results come back as `AttackResult`s and the builder recomputes.
- report re-render from JSON (`ziran report`): reads the chain dicts; the `CampaignResult`
  validator refuses an invalid attempt.
- SARIF write and `campaign_from_sarif`: unchanged; chains carry no attempt there.

Files: `domain/entities/capability.py`, `domain/entities/phase.py`,
`agent_scanner/chain_planner.py`, `agent_scanner/chain_targeting.py`, `agent_scanner/scanner.py`, `agent_scanner/checkpoint.py`,
`agent_scanner/result_builder.py`, `interfaces/cli/reports.py`, `interfaces/cli/html_report.py`,
`interfaces/cli/main.py` (the terminal summary lives in `_display_results`), the docs page and
`tests/unit/application/test_chain_status.py`.

Rollback: revert the merge commit; the new field defaults to `None` and older results render as
before.
