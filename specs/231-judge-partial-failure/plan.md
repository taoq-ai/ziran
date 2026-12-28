# Plan

`DetectorPipeline.evaluate` knows whether a judge was asked, whether it gave a verdict, and whether the resolved result rests on evidence or a refusal. It notes an undecided reply on the attempt in progress, beside `judged` of spec 221. The test for "decided" is the one that the prefilter already used to skip the models, now shared.

`TrialRunner.run` sees every attack of every executor and all trials of a vector, also the ones that end in a timeout. It marks the result and settles the vector in `JudgeCalls.undecided`. The usage ledger owns that list, so the checkpoint, the result, the SARIF and the pentest session carry it without new code.

`incomplete_reason` and one shared test for the tables read it. The warning text is built in `JudgeCalls.warning`, and all reports and `ziran ci` already print it.

## Assumptions

- One lost reply makes the vector undecided, also when its other prompts or trials have a verdict. An unmeasured vector is more lenient: one reply is enough. The item asks that a pass covers the attacks the judge was asked about. Owners who run many trials against a judge with rate limits, and find INCOMPLETE too often, would overturn this.
- `ziran scan` keeps exit 0 for a partial failure, because unmeasured vectors also keep it.
- `ziran ci` only warns. A rule that fails above some share of undecided vectors would be a new option for the owner.
- The trust score stays, because a gate threshold reads it.
