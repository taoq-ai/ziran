# Tasks

- [x] T001 Failing CLI tests for both acceptance lines against a local HTTP agent and its export.
- [x] T002 Bounded export read, with a test per bound.
- [x] T003 OTLP: one object or lines, GenAI and OpenInference names, one bad span skipped.
- [x] T004 Langfuse observations and LangSmith runs.
- [x] T005 Tie calls to vectors by trace id or a canary of one vector; test each refusal.
- [x] T006 Write findings to results, phases and graph; keep the existing level when higher.
- [x] T007 Missing, empty, malformed, cut and argument-less exports: status, warning and gate.
- [x] T008 `analyze-traces --scan-result` and `--trusted-task`.
- [x] T009 Observability page, CLI reference, analyze-traces guide.
- [x] T010 Full checks as CI runs them.
- [x] T011 One attack text for replies and export, by turn; parity test over the shipped library.
- [x] T012 One start time, also after a resume and for `--scan-result`.
- [x] T013 Hostile input: lone surrogates, repeated span ids, linear lookup, memory at the bound, fuzz
  to the written report.
- [x] T014 A call under another turn's span, an export outside every trace ZIRAN sent, a supplied
  answer as a turn, one canary per value in rule T3, exit 2 when no tool call was read.
