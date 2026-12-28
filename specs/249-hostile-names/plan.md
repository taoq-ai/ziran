# Plan

- `domain/text.py`: `plain_line` finds the runner's marks in a piece of output, also when a mark is cut over two writes. `md_cell` escapes text for a table cell.
- `interfaces/cli/_text.py`: `PlainLines` wraps a stream, `guard_streams` puts it on stdout and stderr, and `print_command` writes ziran's own annotations.
- `interfaces/cli/main.py`: the command group calls `guard_streams` before the log handler takes its stream.
- `application/cicd/sarif.py`: `_sarif_document` breaks a link in every message and rule text.
- `application/cicd/github_actions.py`, `interfaces/cli/reports.py`, `interfaces/cli/analyze_traces.py`, `interfaces/cli/watch_registry.py` and `application/pentesting/orchestrator.py`: target text in Markdown goes through `md_text`, `md_code` or `md_cell`.
- Docs: the CI guide and the changelog.

No flag, no dependency, no change to a stored format.

Rollback: revert the pull request. No stored data changes.
