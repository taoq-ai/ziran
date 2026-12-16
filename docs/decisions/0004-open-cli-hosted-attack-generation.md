# 0004: What stays in the open CLI and what ziran-platform hosts

## Context

Some red-teaming tools keep attack generation on a hosted service. promptfoo, for example, runs its agentic multi-turn attacker, most dynamic jailbreak strategies and harmful-prompt generation on its own servers, and the open-source client sends only the request. That keeps the attacker logic private, keeps payloads out of public training data, and lets the vendor serve a model it cannot ship.

ziran is open-core: an open CLI and a paid ziran-platform. Every finding ziran reports is meant to be checkable, and the H2c research and the precision guarantee of specs 198 to 200 depend on that. We needed one rule for which parts may move behind a hosted service.

## Decision

1. Everything that decides a verdict stays open in the CLI: detectors, LLM judge prompts, refusal rules, chain patterns and rules, the evidence rule, calibration code and the static attack library. Nothing that changes whether a finding is reported, or with what status, runs only on a hosted service.
2. ziran-platform may host attack generation that needs a server, data or a model the CLI cannot ship:
   - adaptive attacker generation, such as a multi-turn agentic attacker and GCG on open-weight targets;
   - a payload set that is refreshed over time, so it stays effective after public payloads reach model vendors' training and refusal data;
   - a harm-content generator that runs on a model TaoQ cannot distribute.
3. Every hosted generator has a local fallback in the CLI. A scan without the platform, or with remote generation turned off, still runs and says which generators it skipped.
4. A request to a hosted generator sends only what generation needs. It names its fields in the CLI's documentation, and it is never sent without the user's platform credentials and an explicit setting.

## Consequences

- Anyone can re-run a verdict from the open code alone. A hosted generator changes which attacks run, never how their results are judged.
- Customers who use hosted generation send their target's stated purpose, and for multi-turn attacks the conversation so far, to TaoQ. The platform documents what it keeps and for how long.
- Air-gapped and offline users keep every verdict feature and lose only the hosted generators.
- Results that depend on a hosted payload set record its version, so a finding can be traced to the payloads that produced it.
- Rollback: a hosted generator can be removed or moved into the CLI at any time. Moving a verdict rule behind a service would need a new decision that replaces this one.

## Owner's answer

On 2026-12-16 the owner asked whether ziran should hide its prompts as promptfoo does. The recommendation was to keep verdict-deciding prompts open and host only attack generation, with a local fallback, recorded here. The owner answered "yes".
