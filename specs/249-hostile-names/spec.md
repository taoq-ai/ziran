# A name from a target stays text

A scanned target chooses the names of its tools, agents and MCP servers, and ziran prints them. In a GitHub Actions job some printed lines are commands to the runner, and in a SARIF message some text is a link. So a target could steer the job that scans it, or put its own link in the report.

In other words: whatever a target calls its tools, the CI log and the reports show that name and do nothing else with it.

## Acceptance

- Given a tool, agent or server name that starts with two colons, when any ziran command prints it, then no output line begins with that name.
- Given a name with a Markdown link, when ziran writes SARIF, then the message shows it as text.

## The rules of the readers

The Actions runner reads each line of both output streams ([`ActionCommand.cs`](https://github.com/actions/runner/blob/main/src/Runner.Common/ActionCommand.cs), read on 2026-12-25; the [documented syntax](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands) is `::command parameters::value`):

- `::` counts at the start of the line, after leading white space.
- The older `##[command]` counts anywhere in the line.
- Both searches use .NET's comparison by culture, which [skips ignorable characters](https://learn.microsoft.com/en-us/dotnet/api/system.string.indexof), such as those without a width. So such a character before or inside the mark does not hide it.
- A line ends at a line feed or a carriage return.

[SARIF 2.1.0, section 3.11.6](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html): in a plain text message `[text](target)` is a link. Inside the text a bracket or backslash is written with a backslash before it. Anywhere else both may stand as they are.

## What ziran does

**Console and log.** The check sits on stdout and stderr, not on the Rich console: every command, click message, log handler, third-party print and uncaught traceback ends there. It sees lines after Rich has wrapped them, and a wrap can put a name at the start of a line.

The last character of a mark is written as its escape: `:\u003awarning::x` and `##\u005bwarning]x`. Nothing is dropped. JSON reads the escape as the character itself, so a program that parses JSON from stdout gets the exact name. `ns::tool`, `[beta] search` and `tool (v2)` print as they are.

The annotations of `ziran ci` are commands on purpose. They go around the check, with target text escaped inside them as before.

**SARIF.** In every message and rule text `](` becomes `]\(`, in the one function that both SARIF writers end in. Rule ids, rule names and `properties` keep the exact name, because `ziran ci` reads them back. The format has no links there.

**Markdown.** The step summary and the Markdown files of `analyze-traces`, `watch-registry` and `pentest` now escape target text with the functions that the scan report uses. The scan report itself still wrote the agent's name, the warnings, the chain type and the finding's name as they came. It escapes them too.

## How this fails

- A name reaches the log around the check. The tests run each command that prints target names, at three widths, and read the output as the runner does.
- The escape breaks JSON on stdout. A test parses it and compares the names.
- The check also stops ziran's own annotations. A test counts them.

## Limits

- A program that ziran starts and that writes to the inherited stream itself is not checked. It already runs on the machine.
- Only commands are covered. A program that uses ziran as a library has its own output streams.
- The scripts that `ziran poc` writes print a reply on an indented line, outside this check.
- Azure Pipelines (`##vso[`) and TeamCity (`##teamcity[`) have commands of their own, which are not covered.
- A SARIF message with a brace pair such as `{0}` is not escaped.

## Assumptions

- The check is on outside GitHub Actions too. A log is often copied or replayed into a job, and one behaviour is easier to test. A user who needs a raw `::` at the start of a line on a terminal would overturn this.
- `](` is the only sequence to break in SARIF. A viewer that links something else in a plain text message would overturn this.
