# Plan

The methods of the strategy protocol are synchronous, and users have their own strategies and subclasses. They stay synchronous. The scanner awaits an optional `consult_model` right before `select_next_phase` and `prioritize_attacks`. `LLMAdaptiveStrategy` asks the model there and keeps the answer; the synchronous method reads it or calls the rules. A strategy without the method is not affected.

Making the two methods of `LLMAdaptiveStrategy` async was the other way. It would break each synchronous subclass and each direct caller. Asking in a second thread would block the scan's event loop and use one client from two loops.

The count reuses what spec 221 built. `ModelCalls` holds what `JudgeCalls` and the new `StrategyCalls` share. The usage ledger owns both, the checkpoint stores both, and the result builder puts both warnings into `metadata.warnings`, which every report, the SARIF and `ziran ci` show. The counts go to `metadata.strategy_calls`, beside `metadata.usage`.

The attack question named the phase before the current one and no tools. It now names the current phase and the tools that the phase question named. `CampaignContext.discovered_tools` holds the ids of type tool, because `discovered_capabilities` has lost the types.

## Assumptions

- Tools alone are enough to choose a phase and an order. A target whose skills or resources decide what to test would overturn this.
- One unknown attack id sends the whole question to the rules, as the item asks. Models that often add one wrong id to a good list would overturn this.
- The time limit of a question is 60 seconds, the default of an attack. A slow local model would overturn it, or ask for an option.
- A stop before any attack ran is not a usable answer. It would end as a scan without findings that tested nothing.
- An early stop only warns, because the strategy is documented to do it. A gate rule is a follow-up for the owner.
