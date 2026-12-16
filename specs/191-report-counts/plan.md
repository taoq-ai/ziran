# Report counts on feat/report-counts

## Technical context

Use one typed Python 3.11 helper in ziran/interfaces/cli/reports.py for each mapping.
Pass the two relevant phase fields from Markdown and the existing phase dictionaries
from html_report.py. Keep presentation and tactic grouping in each renderer.

## Constitution check

Before and after design, this stays in CLI formatting with existing domain enums,
no new dependencies, storage or I/O. Exercise both outputs with pytest in
tests/unit/test_compliance_reports.py and run the repository checks.
