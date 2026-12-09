# Tasks: each chain reports whether it was demonstrated, attempted or never attempted

Base: `origin/develop` at `61d7ecdb`. Branch `feat/163-chain-status`. Test first.

- [x] T001 Tests for both acceptance scenarios, unmeasured results, the target key, the planner's
  estimate, load validation and older results in `tests/unit/application/test_chain_status.py`,
  run red: 18 failed.
- [x] T002 `ChainAttempt` and `DangerousChain.attempt` in `domain/entities/capability.py`; the
  `CampaignResult` validator in `domain/entities/phase.py`.
- [x] T003 `tally`, `_estimate` and `attempts` in `agent_scanner/chain_planner.py` (`replan` uses
  the first two); `ResultBuilder.build` calls `attempts` and writes `metadata.chain_status`.
- [x] T004 Reports: the Markdown summary row and section, the HTML section, the terminal summary
  row and Status column. Green: 18 passed.
- [x] T005 Docs: the chain status paragraph in `docs/concepts/adaptive-campaigns.md`.
- [x] T006 Ruff, format and mypy (no extras) clean; the unit suite and mutants (counts in the PR).
- [x] T007 Gate round 1 (`ba48941`: arch, security, quality FIX). Tests first, red: two agents
  (no `ChainTarget.agent`), a coerced estimate, and the resume test through `run_campaign`
  (1 failed on the old `scanner.py`). Fixes: `ChainTarget.agent` and the (tools, type, agent)
  join with targets merged per key; steering planned over every requested phase; the validator
  stores the validated attempt. New tests: one measured failure, HTML escaping, mixed chains in
  HTML, the Markdown pipe escape, the terminal Status header, extra key, negative estimate,
  `attempt: false`, merged targets. 31 passed.
- [x] T008 Gate round 2 (`05f8e20`: arch FIX, security and quality PASS). Tests first, red (3
  failed): the stored plan in the checkpoint, the older-checkpoint fallback, and a resume whose
  discovery adds `read_config` and `run_shell` (a vector run before the checkpoint was credited
  to the new shell chain). Fix: `CampaignCheckpoint.chain_targets`, written by
  `IncrementalCheckpointer`, read by `load_resume_state`; `campaign_steering` in
  `chain_targeting.py`. Green: 33 passed. A direct `campaign_steering` test pins a mid-phase resume (two mutants survived the boundary-only tests): 34 passed. `scanner.py` 747 lines.
