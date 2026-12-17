# Plan — spec 172

- `ziran/domain/entities/attack_profile.py`: `AttackerProfile` (frozen) and `AttackerBudget`; the
  `ATTACKER_PROFILES` registry keyed by name.
- `PairExecutor` / `CampaignExecutor` count attacker calls and tokens per trial (a `UsageEntry`
  beside the ledger) and record one `AttackerBudget` per adaptive result; the profile comes from
  the `attacker_profile` scanner config key (held on `CampaignBudget`), else `custom` from the client config.
- `CampaignBudget.from_config` keeps `attacker_profile` for the executors; `trials.combine` and the
  chain planner keep every trial's records.
- CLI: `--attacker-profile` (a `click.Choice` over the registry) sets the attacker model and
  temperature; `--attacker-model` makes the record `custom`.
- Cassette: `Recorder` writes the profile into each row and refuses a file recorded with
  another; `Cassette.profile` reads it back (validated) for the replay.
- Reports read `attacker_budgets` (`reports.attacker_budget_rows`) for console, Markdown and HTML;
  SARIF adds them to result and run properties.
- Freeze check: `tests/unit/test_attacker_profiles.py` keeps one sha256 per released version of
  each profile over the profile, the three attacker prompts and the default budgets.

No new dependencies.
