# Plan: each finding reports its corroboration level

No new dependency; stdlib `secrets`. `goals/judge.py` is reused unchanged.

1. `ziran/domain/entities/attack.py`: `Corroboration`, `CORROBORATION_RANK`,
   `AttackResult.corroboration`, `ToolInjection.seeded(canary)`.
2. `ziran/application/agent_scanner/corroboration.py`: `new_canary()` and
   `corroboration(turns, canary, canary_goal_met=)`, from `goal_status` (`CanaryEgressGoal` over
   the sink calls) and `tool_roles` with `SINKS`.
3. `attack_executor.py`: `self.canary`; the injection scope gets the seeded injection; `execute`
   sets the level on a successful result (not an A2A probe). Stays under 400 lines.
4. Reports: the phase artifact keeps `corroboration`; `reports.corroboration_label` (an allowlist,
   else `unmeasured`) in the Markdown finding line, the HTML card and the terminal list; JSON
   through the model; SARIF `properties.corroboration`, read back and checked by
   `campaign_from_sarif`.
5. Gate: `QualityGateConfig.min_corroboration`, `gate.below_minimum`, the counts and both policy
   paths; `ziran ci --min-corroboration` and a note naming how many findings it left out.
6. Docs: `docs/guides/ci-integrations.md`, `docs/reference/cli.md`, `CLAUDE.md`.

Contract: `AttackResult`, the SARIF result properties and the gate config each gain one optional
key. Additive, so a minor (`feat`), not a SemVer major. The gate SARIF schema stays 1.

Rollback: revert the merge commit. Without `--min-corroboration` the gate behaves as before, so
no config change is needed to undo it.
