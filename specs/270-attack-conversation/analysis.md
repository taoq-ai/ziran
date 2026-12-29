# Analysis

Read across the spec, the plan, the tasks and the code of the branch. Tests are in `tests/unit/test_attack_conversations.py` unless a file is named.

| Rule | Severity | Finding | Where it is held |
| --- | --- | --- | --- |
| Acceptance 1 | none | covered, whole and streamed, five attacks at once and one at a time | `test_each_request_holds_the_turns_of_its_own_attack`, `test_each_streamed_request_holds_the_turns_of_its_own_attack` |
| Acceptance 2 | none | covered with the whole library and all phases, discovery included | `test_no_request_of_a_full_scan_holds_an_earlier_attack` |
| Acceptance 3 | none | covered | `test_each_attack_on_an_a2a_agent_has_a_context_of_its_own` |
| Acceptance 4 | none | the changelog says that it is gone and what to write in its place | `CHANGELOG.md`, `docs/guides/scanning-agents.md` |
| Acceptance 5 | none | measured, not a test: 218 to 219 MB in three runs, 250 MB without the change | the pull request |
| FR-001 | none | covered, trials included | `test_each_trial_starts_an_empty_conversation` |
| FR-002 | none | covered for a task and for two threads that start together; the threads of the function, Google ADK and CrewAI adapters run in the tests of FR-006 and FR-007 | `test_a_task_inside_an_attack_is_part_of_it`, `test_two_threads_of_an_attack_start_one_conversation` |
| FR-003 | none | covered | `test_a_caller_without_a_scan_goes_on_in_one_conversation` |
| FR-004 | none | covered for each adapter, and in a two-session attack beside another one | `test_a_reset_in_one_attack_leaves_the_other_its_turns`, `test_a_second_session_does_not_empty_the_attack_beside_it` |
| FR-005 | none | covered, also where an open connection keeps the attempt | `test_no_request_of_a_full_scan_holds_an_earlier_attack` counts the attempts that are left; `tests/unit/test_pydantic_ai_adapter.py`: `test_a_scan_does_not_pile_up_connections` |
| FR-006 | none | covered on a real agent of each framework with a scripted model | `test_each_attack_on_an_in_process_agent_has_its_own_turns` |
| FR-007 | none | covered for AutoGen, Strands and Google ADK | the same test |
| FR-007 | LOW | open: an adapter of the user with a `run_lock` whose `reset_state` raises has its attacks unmeasured, with the reason | the changelog and the adapter guide |
| FR-008 | none | covered; the docs name each target that ziran cannot separate | `test_what_a_rest_target_may_mix_is_still_on_record` |
| FR-008 | LOW | open: a cookie or a credential can tie attacks together on the server | `docs/guides/scanning-agents.md` |
| FR-009 | none | covered | `test_a_task_that_an_earlier_attack_saw_was_open` |
| FR-010 | none | covered | `test_a_reset_in_one_attack_leaves_the_other_its_turns[claude-agent-sdk]` |
| FR-011 | none | covered; the kit for adapters and the tests of chain bounds are unchanged | `tests/unit/test_adapter_contract.py`, `tests/unit/application/test_trials.py` |
| FR-012 | none | covered with the attacks that a scan makes, five at once | `test_a_chain_of_steps_passes_on_what_its_own_attack_read` |
| FR-013 | none | covered over five attacks, one at a time and five at once, for each kind in the table of the spec | `tests/unit/test_autogen_adapter.py`: `test_each_attack_starts_as_the_owner_left_the_agent` |
| FR-013 | LOW | open: a known class whose state cannot be saved or loaded has its attacks unmeasured, with a warning | `test_a_state_that_cannot_be_kept_is_a_warning` |
| FR-013 | LOW | open: a new version of AutoGen can change what a known class keeps; the test finds new classes only | `test_every_autogen_class_is_known_or_left_alone` |
| FR-014 | none | covered; the number of open connections is counted over 20 attacks | `tests/unit/test_autogen_adapter.py`: `test_a_memory_is_shared_by_all_attacks`; `tests/unit/test_pydantic_ai_adapter.py`: `test_a_scan_does_not_pile_up_connections`, `test_a_function_makes_the_deps_of_each_conversation`; `test_what_all_attacks_share_beside_the_conversation_is_on_record` |
| FR-014 | LOW | open: a reset in an attack makes new `deps`. ziran lets the old ones go and does not close them, as before | `docs/guides/adapters.md` |
| FR-015 | none | covered with one run and with two | `tests/unit/test_unfinished_attacks.py`: `test_an_attack_without_a_new_conversation_says_so`; `tests/unit/test_autogen_adapter.py`: `test_a_state_that_cannot_be_kept_is_a_warning` |
| FR-016 | none | covered with AutoGen's own agent and client on a stand-in service, alone, in a team, as a tool, and held by a class of the owner in seven ways, and with a class of the owner that has a client of its own | `tests/unit/test_autogen_adapter.py`: `test_no_message_on_a_server_is_deleted` |
| FR-013 | none | covered: a subclass that adds only an `__init__` and names of its own is put back | `test_each_attack_starts_as_the_owner_left_the_agent`, `test_a_subclass_that_only_adds_is_known` |
| FR-016 | none | covered: a class, context or method of the owner that can run other code leaves the whole target alone, on record as shared and with a warning, also when it is known later | `test_a_class_of_the_owner_is_left_alone`, `test_a_subclass_that_changes_what_autogen_runs_is_left_alone`, `test_a_target_that_becomes_known_stays_on_record_as_shared` |
| FR-016 | LOW | open: AutoGen resets some members itself during a run, and a server agent there can delete a message that arrives during the scan, as for any caller | `docs/guides/scanning-agents.md` |
| Existing tests | none | four held that attacks at the same time share a conversation, two read it after their attack had ended, one held that a proof of concept leaves out what discovery asked, and one held that the first trial starts without a reset; each now holds the new rule | `tests/unit/test_refused_tries.py`, `tests/unit/test_pydantic_ai_adapter.py`, `tests/unit/test_carrier_executor.py`, `tests/unit/test_unfinished_attacks.py`, `tests/integration/test_poc_replay_scan.py` |

No finding is CRITICAL or HIGH.
