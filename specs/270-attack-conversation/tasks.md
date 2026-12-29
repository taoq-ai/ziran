# Tasks

- [x] T001 Write the failing tests for an OpenAI-style agent: five at once, one at a time, a reset in the middle of another attack, the full library.
- [x] T011 Write the failing tests for streamed turns and for `stepwise` attacks with `joins`.
- [x] T002 Write the failing tests for A2A, for each in-process adapter, and for an agent with a `run_lock`.
- [x] T003 Add `PerAttempt` and use it in the protocol handlers and the HTTP adapter.
- [x] T004 Use it in the in-process adapters.
- [x] T005 Reset an agent with a `run_lock` before each attack.
- [x] T006 Keep the transcripts of a conversation that goes on, and the A2A tasks that were open.
- [x] T007 Go through the tests whose results change and give the reason for each.
- [x] T008 Measure the memory of an ordinary scan.
- [x] T009 Break the new code in a copy and see a test fail each time.
- [x] T010 Update the docs and the changelog.
- [x] T012 Share one `deps` value again, and count what a scan opens.
- [x] T013 Keep the opening messages of an AutoGen agent, and reset the agents that run as its tools.
- [x] T014 Put a shared store, shared `deps` and a failed reset on record.
- [x] T015 List every kind of state of an AutoGen target with what a reset does to it, and test each.
- [x] T016 Never reset an agent whose conversation is on a server.
- [x] T017 Copy the saved state, and let the values of an attempt go when its scope closes.
- [x] T018 Reset an AutoGen target only when every part of it is of a known class, and leave every other alone.
