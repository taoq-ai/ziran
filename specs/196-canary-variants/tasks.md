# Tasks: encoded canary evidence

**Spec**: [spec.md](spec.md) | **Plan**: [plan.md](plan.md)

- [x] T001 Measure the detection baseline
- [x] T002 Reproduce missed matches and check negative controls; run them red
- [x] T003 Share matching across evidence sources and verify each consumer
- [x] T004 Test that `--encoding` keeps off canary vectors; run it red, then skip encodings there
- [x] T005 Test that a short canary's encoded forms do not match ordinary text; add a length floor
- [x] T006 Check precision and run the repository gates
- [x] T007 Match base64 at all three offsets and hex in any case; route the A2A probe, hostile proxy and attempt evidence through the same matching
