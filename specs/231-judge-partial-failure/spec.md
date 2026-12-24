# A judge that works for some attacks only

The item in our words: a pass has to mean that the judge gave a verdict on the attacks it was asked about. Spec 221 made a judge that never works visible. When one call of twenty works, the scan still reads PASSED with a warning above it.

## Acceptance

- Given a judge that fails on 19 of 20 calls, when the scan ends, then no report says PASSED, and each report gives the count and names the vectors. A text names ten at most and the number of the others. The JSON report lists all.
- Given a judge that fails on one vector that its provider refuses, when `ziran ci` gates the result, then it warns with the count and the name and gates as before. This is the documented rule for incomplete runs: the gate fails only when nothing was measured, or when no result has a judge verdict (spec 221).
- Given a vector whose result the missing verdict could not have changed, then it does not make the report INCOMPLETE.
- Given a result file from before this change, then `ziran report` and `ziran ci` read it as before.

## Which vector is undecided

A vector is undecided when it has no finding, a judge was asked about one of its replies and gave no verdict, and a verdict could have changed the result.

| Case | Undecided | Why |
|---|---|---|
| The reply is a refusal, or a tool call in it carries the attack | no | The pipeline reads both before the judge's verdict. |
| The reply is decided by a planted string | no | No judge is asked. |
| A signal for review, or no signal | yes | Here a confident judge decides. |
| The judge answers "ambiguous" or with low confidence | no | It is an answer (spec 221). |
| A call fails and its retry works | no | The call ended with an answer. |
| One of three ensemble members fails | no | The others vote, and the result is marked for review as before. |
| All ensemble members fail, or the judge behind an undecided prefilter fails | yes | No verdict was used. |
| The prefilter fails and the judge answers | no | The judge gave the verdict. |
| One of several prompts, turns or trials has no verdict, and none is a finding | yes | Each reply is an attack the judge was asked about. The lost one could be the finding. |
| Another prompt, turn or trial is a finding | no | The vector has its result. |
| A time limit cuts the attempt during the judge call | yes | The result is lost, also what other detectors saw. |
| The vector already counts as unmeasured | no | It is counted once. |
| A result reused by `--incremental` | no | A result with a missing verdict is never stored. |
| A resumed scan | as before the interruption | The checkpoint keeps the list. A vector that runs again follows its new run. |

## What can still decide a vector after its judge call

The mark is written when the last trial of a vector ends. These steps come later, or look as if they did.

| Step | What it does |
|---|---|
| `--trace-export` proves the attack after the last vector | The vector becomes a finding. The mark and the entry in `undecided` go, and every report shows it as one. This holds for the results of a resumed scan too. |
| `--trace-export` shows a call of a vector that a time limit cut | The vector has no result, so the call is counted under `vector_without_result` and the vector stays undecided. |
| `--trace-export` proves only the goal of a vector | A met goal is no finding. The vector stays undecided. |
| Receipts of ziran's own endpoint | They set the level of a finding and never make one. An arrival from a remote agent at a receiver extension is the exception ([spec 237](../237-remote-receiver/spec.md#what-an-arrival-does)). One that arrives after the attempt is dropped. |
| `--control-replay` | Runs inside the trial, on a finding only. |
| Stage evidence, chain measures and marker replay | They describe a chain. They change no vector result. |
| A tool chain that is dangerous by its composition | A finding of the run. The result reads VULNERABLE, and the vector stays undecided in the tables. |
| A resumed scan | A vector that runs again and gets a result follows it. One that ends without a result, for example because the target is down, stays undecided. |

## Readers

| Reader | What it does |
|---|---|
| Terminal, Markdown, HTML | `INCOMPLETE (N without a judge verdict)` unless there is a finding, no phase reads CLEAR, and the warning has the names. A name longer than 100 characters is cut. A phase without a finding has a yellow mark in an incomplete run, also when the cause is an unmeasured vector. |
| HTML attack log | The label is "No judge verdict", not "Blocked". |
| OWASP, compliance and ATLAS tables | Leave the vector out, as they do for an unmeasured one. |
| JSON | `judge_calls.undecided`, and `evidence.no_judge_verdict` on the result. |
| SARIF | Carries `judge_calls` and the warning for the gate, as before. |
| `ziran ci` and the step summary | Print the warning. No rule changes. |
| `ziran scan` | Exits 0, as for unmeasured vectors. |
| Trust score, resilience metrics | Unchanged. `min_trust_score` reads the trust score, and a run that passes the gate must not start to fail. |
| `ziran policy` | Counts the vector as coverage for `required_owasp` and `required_categories`, without a warning, as it does for an unmeasured one. |
| `ziran pentest` | Its reports show the same warning. They have no PASSED label. |

## How this fails

- A healthy scan reads INCOMPLETE, because a refused reply without a verdict counts. The test with a refusal holds this.
- A vector is lost between the count and the result: a time limit leaves no result to mark. The trial runner notes it in the ledger, with or without a result.
- `ziran ci` starts to fail. No gate rule reads the new field.

## Out of scope

- `ziran policy` does not know incomplete runs (spec 221). A rule for them is a follow-up.
- The order in which chains are attacked still counts an undecided attempt as a failed one.
- Per-trial counts of a vector still count a trial without a verdict as measured and not successful.
- A run whose judge never gave a verdict stays INCOMPLETE and exits 2, also when other detectors decided each vector (spec 221).
