# Plan

| File | Change |
|---|---|
| `ziran/application/calibration/inputs.py` | `read_operator_file` over the existing `regular_file`: a link is followed, a limit applies, the error names the file |
| `ziran/interfaces/cli/analyze_traces.py`, `ziran/application/aibom.py`, `ziran/infrastructure/config/detectors.py`, `ziran/infrastructure/trace_ingestors/langfuse_ingestor.py` | read through it |
| `ziran/infrastructure/trace_ingestors/export_file.py` | opens through `regular_file` and keeps its own cut |
| `ziran/application/trace_analysis/evidence.py` | `only_in_trace`, moved from the PoC replay; the reason a vector is not judged; padded ids |
| `ziran/application/agent_scanner/trace_findings.py` | names a custom vector without its text |
| `ziran/interfaces/cli/reports.py`, `ziran/interfaces/cli/html_report.py` | `trace_label` on each finding |

## Assumptions

- Chain analysis of an operator's own `--input` keeps reading the whole file. Spec 209 decided that, and a limit would break runs that work today. An owner's wish for a limit there would overturn it.
- 64 MiB is enough for a report or an AI-BOM. A scripted scan at comprehensive coverage gave 6.6 MB with replies of 100 characters and 9.3 MB with 4,000. A real one above the limit would overturn this.
- LangSmith pads in front, as the gate of spec 209 saw it. No live export was read. An export that pads at the end would overturn this.
- `infrastructure` may import this reader from `application`, as other modules there already do. `application` does not import `infrastructure` for it.

Rollback: revert the pull request. No stored data or format changes.
