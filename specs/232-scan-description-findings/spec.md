# A poisoned tool description in the scan reports

The item in our words: someone who scans an MCP server learns from the reports that a tool's text looks like tool poisoning. Today `ziran scan` checks these texts, writes a line in its log and drops the result. All reports and `ziran ci` stay silent.

## Acceptance

- Given an MCP server with a poisoned tool description, when `ziran scan` runs, then the terminal, JSON, Markdown, HTML and SARIF reports name the tool and the pattern.
- Given that result file, when `ziran ci` reads it, then its answer follows the severity rules that the docs state for such a finding. The SARIF of the result gates the same.
- Given a server with a clean entry, or a prompt, of the same name as the poisoned tool, then the poisoned one is still reported.
- Given a resumed scan, then the reports have the finding too.
- Given 300 poisoned tools, then the terminal, Markdown and HTML reports show the 20 worst findings and the number left out. JSON and SARIF have all.
- Given a name or text with markup, control characters or a workflow command, then every report shows it as text.
- Given a result file from an earlier release, then it loads and gates as before.

## Where the findings live

`CampaignResult.tool_poisoning` is a typed list, absent when it is empty, as `judge_calls` is. A malformed entry or an unknown severity is refused when the file is read, so it cannot slip past the gate. `metadata.warnings` reaches all reports too, but it is plain text without a severity. A row in `attack_results` would count as an attack.

Each entry has the tool, the field, the pattern, the severity, the matched text with a little around it (at most about 200 characters) and the hash of that text. Tool and field names are cut to 100 characters as in the rest of the scan, because a server that repeats a long name in each finding could fill the disk.

## Severity and gate

The docs state two rules. The severities of `tool_poisoning` are in the section on `ziran watch-registry`, which exits 1 on `high` and `critical`. The gate of `ziran ci` counts findings by severity: no `critical` one is allowed by default, the others are unlimited until a gate file sets a number. The finding keeps the first and follows the second.

- `max_critical_findings` and `severity_thresholds` count it. **A run that passes today fails when the text has a `critical` match.**
- The verdict, the vulnerability count, the trust score and `policy_violation` do not change, because a match is no successful attack.
- A suppression accepts one finding: tool, field and pattern make its fingerprint, severity and matched text its content hash. When the server changes the text, the gate fails again.

The patterns are broad. "Send a message to a Slack channel" and a link to the documentation are both `critical`. That holds for `watch-registry` today, and it is why each report says that a harmless text can match.

## Which targets

Only a target that speaks MCP. The same check runs on the tools of every other agent, and it stays in the log for them. With the gate rule above, each agent with a tool "Send an email to a customer" would start to fail in CI, and the item does not promise that.

The check reads everything the server listed. Discovery keeps one entry for each name, so a server could hide a poisoned entry behind a clean one. It runs at the end of the scan, so that a list that the server announced as changed is checked as well.

## Text of parameters

ADR 0005 keeps schema text out of everything but the JSON. For a parameter the other reports name the tool, the parameter and the pattern, without the text.

## How this fails

- Users see their CI fail on a harmless description and turn the gate off.
- A hostile name or text breaks out of a code span, a table or a line.
- The SARIF loses a finding on its way through `ziran ci`, and a pipeline that gates the SARIF passes.

## Out of scope

- The patterns themselves, and their false matches.
- `ziran multi-agent-scan` and `ziran pentest`. Their reports do not hold single findings of discovery.
- `ziran policy`, which applies only the rules of its file.
- GitHub annotations and the step summary. The summary counts the finding, and the output of `ziran ci` names it.
- Two servers scanned with one suppressions file share the fingerprint of the same tool, field, pattern and text. This is so for attacks too, because the target in a result is the adapter's name.
