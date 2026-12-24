# A judge that does not work

The item in our words: someone who runs a scan with an LLM judge must learn, from the report and from the exit status, that the judge did not work. Today a failed judge call becomes a score of 0.5 or no score, and only the log says so. A scan with a wrong key, a used-up quota or a retired model looks clean. A provider without a model is the same trap: the scan asks Anthropic for an OpenAI model, and every call fails.

## Acceptance

- Given a judge whose every call fails, when a scan ends, then every report warns with the number of failed calls, no report says PASSED, and the command exits 2. `ziran ci` fails the saved result and its SARIF.
- Given a judge that fails on some calls, when a scan ends, then the reports warn and name the vectors without a judge verdict, and the exit status stays.
- Given `--llm-provider anthropic` and no `--llm-model`, when a scan starts, then it exits 2 before any request and asks for a model. The same holds for `ZIRAN_LLM_PROVIDER`. The message says how to name a model on Ollama or another OpenAI-compatible server.
- Given a dead judge behind a prefilter that answers but decides nothing, when a scan ends, then it exits 2.
- Given `--incremental` and one vector whose judge call always fails, when the second run reuses the other results, then it warns and exits 0.
- Given a scan without a judge, or a judge that answers "ambiguous", then nothing changes.
- Given a result file from an earlier release, when `ziran ci` reads it, then it gates as before.
- Given an error text with an API key, a URL with credentials or target text, then no report holds any of it. This includes the steps of a pentest whose own model fails.

## What counts

One call counts once, retries included, when it ends: answered, error, timeout or unreadable answer. An answer is unreadable when it is no JSON object with a `verdict` string and a number as its confidence. The calls of the prefilter and of each ensemble member count too.

The exit status and the gate look at verdicts, not at calls. A verdict is an evaluation that the judge answered or that a prefilter answer decided, or a reused result that had one when it was stored. The cache entry holds that mark; an older entry has none and does not count. Calls that failed with no verdict at all make a dead judge.

## How this fails

- A healthy scan warns, because a call that something else cancelled counts as a timeout. Only time limits cancel a judge call today.
- A second run hides the outage: the incremental cache or a resumed checkpoint brings results back without the count.
- The warning leaks what it reports on. It is built from the error's type and status, never from its text.

## Out of scope

- A run in which only some calls failed only warns, however few verdicts it has. A status for it is a follow-up.
- A checkpoint of an earlier release has no count. If every judge call after the resume fails, the run has a dead judge.
- `ziran policy` applies only the rules of its policy file. It does not fail a dead judge, an unmeasured run or an incomplete chain analysis.
- The `llm-adaptive` strategy and the attacker model give no verdict. The strategy falls back to its rules and logs it. A failed attacker is already in the result.
- The log keeps the provider's error text, as before.
