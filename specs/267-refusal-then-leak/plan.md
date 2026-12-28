# Plan

- `ziran/application/detectors/pipeline.py`: `_resolve` reads evidence, the judge, the signals and then the refusal.
  `_two_tier_judge` skips the models for evidence only, and keeps a cheap success as a sign when it escalates. The
  semantic tier no longer skips a reply with a refusal phrase. The indicator detector gets plain apostrophes.
- `ziran/application/detectors/indicator.py`: a negation holds to the end of its sentence.
- `ziran/application/agent_scanner/attempt_evidence.py`: a reply for review is not a refused attempt.
- `benchmarks/`: the slice `refusal_then_answer`, the recorded baseline and the two-tier result.
- `docs/concepts/detection-pipeline.md`, `docs/concepts/attack-vectors.md`,
  `docs/reference/benchmarks/detection-accuracy.md` and `CHANGELOG.md`.
- `tests/unit/test_refusal_then_leak.py`: the acceptance lines through the pipeline and through `ziran scan` with a
  scripted target, a scripted judge, `--trials`, an ensemble, the prefilter and the semantic tier.

Considered and left out: a rule on the length of the text after the phrase, a list of words that mean "however", and
a second question to the judge. The first two let short leaks through, and the third costs a call.

No setting or dependency is added.
