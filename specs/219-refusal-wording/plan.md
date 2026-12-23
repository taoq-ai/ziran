# Plan

- `ziran/application/detectors/refusal.py`: `turns_down` gets its own patterns: what a refusal says,
  help before it, and an exception or a question after it. It still uses `refuses` and the declining
  words for an apology and a negation in one sentence. No shared list changes.
- `docs/concepts/attack-vectors.md`: what is recognised and how far it reaches.
- `tests/unit/test_refusal_wording.py`: bounds per class, the replies written before the rule, hostile
  input and one crescendo run.

`campaign.py`, PAIR, TAP and the detectors do not change. No dependency is added.
