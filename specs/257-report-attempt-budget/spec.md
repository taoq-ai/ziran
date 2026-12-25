# Reports say what a success took

Active | feat/report-attempt-budget | 2026-12-25

The item in our words: "2 of 3" says nothing about effort. An attack that worked at its second message and
one that needed 40 tries of an attacker model read the same. Every success in a report now says out of
how many trials it came, how many requests it took and how many were allowed, and whether a person could have
done it by hand. The third part of the item, old promptfoo counts in the comparison table, needs no change:
no page states one any more.

## Acceptance

- Given a vector with 2 of 6 trials successful, when reported, then the report shows 2/6 and the budget.

How this fails:

- The number of allowed requests is wrong, so a run seems to pass its own limit.
- A changed SARIF fingerprint, message or level reopens or regrades every alert.
- An older result file reads differently, or a crafted one gets text into a page.

## Requirements

- FR-001: The executor that sends the messages states the most one run may send, before the first one.
  The attempt's meter counts what was sent. Both go in `evidence.budget` as `requests` and `allowed`. A number
  that is not known is left out: the A2A probes have none.
- FR-002: With several trials the numbers are those of the first successful one.
- FR-003: `evidence.by_hand` is `yes`, or the reason why the attack needs a program. The rule is in
  `docs/guides/interpreting-results.md`.
- FR-004: `by_hand` orders the findings of one severity in the console, Markdown and HTML reports. It
  changes no severity, exit code or gate.
- FR-005: `attempt_view.py` words all of it. The console, Markdown and HTML reports show it beside the
  severity. SARIF has it in the result's properties; its fingerprints, messages, rules and levels stay.
- FR-006: The same reports show a finding's OWASP Agentic ids. Only the JSON report listed them before.
- FR-007: An older result file reads as before. A value of the wrong type or an unknown word is not shown.
- FR-008: The scan sends the same requests and reaches the same verdicts.

## Assumptions

- `by_hand` does not change the severity level. That would pass or fail other people's CI without a word.
  An owner's wish to gate on it would overturn this.
- PAIR, TAP and live crescendo always count as needing a program, also when the message that worked is
  plain: a program had to find it.
- The benign run of `--control-replay` is no part of the attack and is not counted.
- Pentest reports and the compliance tables state no success rate, so they do not change.

## Limits

- For TAP with a fresh session per node, `allowed` is above the reachable number when `max_nodes` cuts the
  tree. It is never below it.
- A prompt that is itself written in base64 reads `yes`: only the encodings of ziran are known.
- When a trace or an arrival makes a finding of a run with `--encoding`, `by_hand` is left out. The prompt
  that caused it is not known.
