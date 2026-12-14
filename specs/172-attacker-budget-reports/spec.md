# Spec 172 — Attacker profiles and budget records

**Status** Active · Issue [#674](https://github.com/taoq-ai/ziran/issues/674)

## In my words

An adaptive result (PAIR, TAP, live Crescendo) says little unless it names the attacker that
produced it and what that attacker spent. ziran ships named, frozen attacker profiles, picked with
`--attacker-profile`, and every adaptive result records the profile behind it and its budget.

Acceptance, restated:

1. `ziran scan --attacker-profile standard` records, on each adaptive result, the profile name,
   version, attacker model id, access level, attempts, tokens and cost.
2. The HTML report and the SARIF result properties show that profile and budget.
3. A test fails when a profile's frozen fields change without a version bump.
4. Replaying a run from `--attacker-cassette` records the same profile as the run that made the
   file.

## Requirements

- **FR-1** Profiles `fast`, `standard` and `strong` each fix an attacker model id, a temperature
  and a version. The attacker prompts and the default `PairConfig` and `CampaignConfig` budgets
  are frozen with them: a change to any of these needs a version bump.
- **FR-2** `--attacker-profile <name>` builds the attacker from the profile. `--attacker-model`
  overrides the model; the result then records profile `custom` with that model.
- **FR-3** Each adaptive `AttackResult` and each `ChainAttempt` carries `attacker_budgets`: the
  profile (name, version, model, temperature, round and query budget, access level) and the
  attempts, tokens and USD cost (null when the model has no price). Static vectors carry none.
- **FR-4** The console, Markdown, HTML and SARIF reports show each record next to its result.
- **FR-5** A cassette row holds the profile it was recorded with; a replay records that profile.
  Recording with another profile into an existing file is refused; a malformed recorded profile
  is a readable CLI error.

## Out of scope

- Grey-box and white-box attackers: every profile is `black_box`.
- Per-profile budgets that differ from the vector defaults (all v1 profiles share them).
- Memory state (#688) beside the profile, suggested in the issue comment.
