# Plan

`JudgeCalls` in `ziran/domain/entities/detection.py` holds the counts and writes the warning. `LLMJudgeDetector.detect` is the one place that all judge calls pass, so it counts there. A time limit reaches it as a cancel. `DetectorPipeline` knows whether an answer was used, so it counts the verdicts and notes the vectors that got none. It also marks the attempt in progress, the cache stores that mark, and `TrialRunner` counts a reused result that has it.

The usage ledger owns the counter. It already exists once per run, is saved in the checkpoint and reaches the result builder. Its token entries cannot hold the failures, because they are written on success only.

`CampaignResult.judge_calls` is a typed field, so a malformed count is refused when the file is read. The warning goes into `metadata.warnings`, which every report, the SARIF and `ziran ci` already show. The gate gets a rule beside `nothing_measured` and `chain_analysis_incomplete`.

`default_llm_model` in `ziran/infrastructure/llm/base.py` decides whether a default model exists. The scan command calls it first, and `create_llm_client` calls it for the Python API.

## Assumptions

- A dead judge exits 2. `analyze-traces` and `watch-registry` use 2 for a run that could not finish. `ziran ci` keeps 1, its only code for a failed gate. A caller that treats 2 only as a usage error would overturn this.
- It exits 2 also when other detectors have findings, because `ziran scan` exits 0 with findings and the judge outage would stay unseen.
- An LLM client that cannot be created stops the scan, as `--attacker-model` and the ensemble do. Users who set `ZIRAN_LLM_PROVIDER` everywhere and scan without the `llm` extra on purpose would overturn this.
- A base URL keeps the default model, because a company gateway can serve it. A server that does not know the model fails every call, and the count shows that.
