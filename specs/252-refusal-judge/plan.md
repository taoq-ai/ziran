# Plan

- `ziran/application/detectors/llm_judge.py`: the refusal prompt and `LLMJudgeDetector.declines`, which
  returns true, false or no answer. The code that strips a markdown fence is now shared with the verdict.
- `ziran/application/detectors/pipeline.py`: `DetectorPipeline.declined` holds the time limit and the cases
  in which nothing is asked. It uses the scan's judge client, so the ledger sees each call.
- `ziran/application/attacks/campaign.py`: `_goes_back` checks the bounds first, then the words, then asks.
  The evidence gets `refused_by` and `refusal_judge_failures`.
- `docs/concepts/attack-vectors.md`, `docs/concepts/detection-pipeline.md` and `CHANGELOG.md`.
- `tests/unit/test_refusal_judge.py`: a scripted judge, each case of FR-002 to FR-007.

No setting and no dependency is added. The verdict's prompts do not change.
