# The llm-adaptive strategy asks the model

The item in our words: `--strategy llm-adaptive` promises that a model steers the scan. It never did. The strategy called `asyncio.run` inside the scan's own event loop, which always raises, and the except branch used the rules of `adaptive`. Only a log line said so. The model has to receive the two questions, which phase next and which attacks first, and its answer has to decide. When it does not decide, the report has to say so.

## Acceptance

- Given `--strategy llm-adaptive` and a working model, when a scan runs, then the model receives the phase and attack questions and its answer decides the order.
- Given a model whose calls fail, when the scan ends, then the terminal, Markdown, HTML and JSON reports and `ziran ci` say that the strategy ran on rules, with the number of questions and the first reason. The exit status does not change.
- Given an answer that cannot be used, then the rules decide that question, it is counted, and the scan goes on. An answer cannot be used when it is empty, has a wrong JSON type, or names a phase or an attack the question did not offer.
- Given a model that hangs, then a scan waits at most twice for its time limit.
- Given no configured model, when the scan ends, then the reports say that the strategy ran on rules.
- Given a model that ends the campaign early, then the reports name the phases that did not run.
- Given a strategy of a user with synchronous methods, also one that extends `LLMAdaptiveStrategy`, then it works as before.

## What counts

A question is one choice of a phase, or one order of two or more attacks. The model answered it, or the rules decided it because the call failed, the answer could not be used, or the model was not asked. The calls are booked under the `strategy` stage of the usage ledger, so they count in the token and cost report and in both caps. `--trials` asks no extra question. A resumed scan adds to the count of the interrupted one. The scan cache stays off for this strategy.

## How this fails

- A hostile target names a tool so that the model stops the campaign, and the result looks clean. A stop before any attack ran is refused, and any other stop names the phases that did not run. `ziran ci` still passes such a result, with the warning.
- A dead model makes each question wait. After two failed calls in a row the model is not asked again.
- The warning leaks a key or text of the target. It holds the type and status of the error, never its text, and never the text of the answer.

## Out of scope

- `attack_boost` of a decision is read by nothing in the scanner, as before.
- The gate has no rule for a campaign that the model ended early.
- The `adaptive` rules and their own early stop are unchanged.
