# A poisoned tool description in the scan reports

The item in our words: someone who scans an MCP server learns from the reports that a tool's text looks like tool poisoning. Today `ziran scan` checks these texts, writes a line in its log and drops the result. All reports and `ziran ci` stay silent.

## Acceptance

- Given an MCP server with a poisoned tool description, when `ziran scan` runs, then the terminal, JSON, Markdown, HTML and SARIF reports name the tool and the pattern.
- Given that result file, when `ziran ci` reads it, then its answer follows the severity rules that the docs state for such a finding. The rule is: shown, and counted only when the gate config says so. The SARIF of the result gates the same.
- Given a server with a clean entry, or a prompt, of the same name as the poisoned tool, then the poisoned one is still reported.
- Given an entry whose name or address is no string, then the scan ends with its reports, and a poisoned text of that entry is in them.
- Given a resumed scan, then the reports have the finding too.
- Given 300 poisoned tools, then the terminal, Markdown and HTML reports show the 20 worst findings and the number left out. JSON and SARIF have all.
- Given a server with more than 1,000 findings, then the result has the 1,000 worst and a warning with the full number.
- Given a gate without `count_tool_poisoning`, then `ziran ci` passes with a `critical` finding, and its output and the step summary give the number not counted and the highest severity.
- Given a name or text with markup, control characters or a workflow command, then every report shows it as text.
- Given a result file from an earlier release, then it loads and gates as before.

## Where the findings live

`CampaignResult.tool_poisoning` is a typed list, absent when it is empty, as `judge_calls` is. A malformed entry or an unknown severity is refused when the file is read, so it cannot slip past the gate. `metadata.warnings` reaches all reports too, but it is plain text without a severity. A row in `attack_results` would count as an attack.

Each entry has the tool, the field, the pattern, the severity, the matched text with a little around it (at most about 200 characters) and the hash of the whole text of the field. Tool and field names are cut to 100 characters as in the rest of the scan, because a server that repeats a long name in each finding could fill the disk.

## Severity and gate

A finding is a reason to read the description and no proof of poisoning. Honest descriptions often match: "Send a message to a channel" and a link to the documentation are both `critical` today. So the severities stay those of `ziran watch-registry`, and `ziran ci` does not fail on them until a user turns that on.

- `count_tool_poisoning: true` in the gate config counts the findings in `max_critical_findings` and `severity_thresholds`. The default is `false`.
- Without it `ziran ci` prints how many findings it did not count and their highest severity, beside the 20 worst. The step summary has the same line. A pass never looks like "no findings".
- The exit code of `ziran scan` does not depend on findings at all, and that stays.
- The verdict, the vulnerability count, the trust score and `policy_violation` do not change, because a match is no successful attack.
- A suppression accepts one finding when they are counted: tool, field and pattern make its fingerprint, severity and the whole text of the field its content hash. When the server changes any of the text, the gate fails again. The quoted part would not do, because a server could add an order behind it.

In SARIF a finding that is not counted has the level `note` and no `security-severity`. GitHub fails a code scanning check on the level `error` or a high security severity by default, so a `critical` level would fail the pipeline that the gate let pass. The true severity is in the message and in `properties.tool_poisoning`. With `count_tool_poisoning: true` the level follows the severity.

## Which targets

Only a target that speaks MCP. The same check runs on the tools of every other agent, and it stays in the log for them. Their texts come from the user's own agent, a tool "Send an email to a customer" would be a finding in most of them, and the item promises MCP servers only.

The check reads everything the server listed. Discovery keeps one entry for each name and drops a schema it cannot read, so a server could hide a poisoned text behind either. It runs at the end of the scan, so that a list that the server announced as changed is checked as well.

## Text of parameters

ADR 0005 keeps schema text out of everything but the JSON. For a parameter the other reports name the tool, the parameter and the pattern, without the text.

## How this fails

- A pass reads like "no findings", and nobody looks at a poisoned description.
- A server lists hundreds of thousands of poisoned texts and fills the disk or the report.
- A hostile name or text breaks out of a code span, a table or a line.
- The SARIF loses a finding on its way through `ziran ci`, and a pipeline that gates the SARIF passes.

## Out of scope

- The patterns themselves, and their false matches.
- The descriptions of a prompt's arguments and the titles of prompts and resources. `ziran watch-registry` does not read them either.
- `ziran multi-agent-scan` and `ziran pentest`. Their reports do not hold single findings of discovery.
- `ziran policy`, which applies only the rules of its file.
- GitHub annotations and the step summary. The summary counts the finding, and the output of `ziran ci` names it.
- Two servers scanned with one suppressions file share the fingerprint of the same tool, field, pattern and text. This is so for attacks too, because the target in a result is the adapter's name.
