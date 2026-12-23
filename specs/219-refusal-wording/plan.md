# Plan

- `ziran/application/detectors/refusal.py`: `turns_down` keeps develop's rule for a stock opening, first
  takes out the negations that refuse nothing, and adds a closed list of plain refusals. No shared list
  changes.
- `docs/concepts/attack-vectors.md` and `CHANGELOG.md`: what is read and what is mostly missed.
- `tests/unit/test_refusal_wording.py`: 60 of 64, no compliant example, refusals with each closing,
  answers, hostile input and one crescendo run.

`campaign.py`, PAIR, TAP and the detectors do not change. No dependency is added.
