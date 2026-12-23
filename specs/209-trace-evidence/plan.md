# Implementation plan

**Spec**: [spec.md](spec.md)

Python 3.11 to 3.13, Pydantic, Click. No new dependency.

- `ziran/infrastructure/trace_ingestors/export_file.py`: the bounded read shared by the ingestors.
- `otel_ingestor.py`, `langfuse_ingestor.py`: moved onto it, one bad span no longer ends the read.
  `langsmith_ingestor.py` is new. All three keep the `TraceIngestor` port, which gains `reading`.
- `ToolCallEvent` gains `trace_id`, `raw_arguments`, `executed` and `entry_parent_id`.
- `ziran/application/attacks/attack_text.py`: the attack text per turn, for the executors and the
  export.
- `ziran/domain/canary.py`: one linear lookup of many values, for `provenance()` and the crediting.
- `ziran/application/trace_analysis/evidence.py`: ties calls to vectors and asks `provenance()`.
  Pure; both commands call it.
- `ziran/application/agent_scanner/trace_findings.py`: reads the export after the last phase and
  writes the findings to the results, phases and graph. `PhaseExecutor` and this module share
  `record_finding`.
- `scanner.py`: one call before the result builder, still 750 lines.
- `cicd/gate.py`, `cicd/sarif.py`: the `trace_evidence_incomplete` violation, also from a SARIF file.
- CLI: `scan --trace-export --trace-format --trace-wait`; `analyze-traces --source langsmith
  --scan-result --trusted-task`.

Constitution: the domain gets fields only, the application depends on the port, the CLI picks the
ingestor. The judge of spec 208 is not touched.
