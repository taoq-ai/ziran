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
| FR-005 | none | covered | `test_no_request_of_a_full_scan_holds_an_earlier_attack` counts the attempts that are left |
| FR-006 | none | covered on a real agent of each framework with a scripted model | `test_each_attack_on_an_in_process_agent_has_its_own_turns` |
| FR-007 | none | covered for AutoGen, Strands and Google ADK | the same test |
| FR-007 | LOW | open: an adapter of the user with a `run_lock` whose `reset_state` raises has its attacks unmeasured, with the reason | the changelog and the adapter guide |
| FR-008 | none | covered; the docs name each target that ziran cannot separate | `test_what_a_rest_target_may_mix_is_still_on_record` |
| FR-008 | LOW | open: a cookie or a credential can tie attacks together on the server | `docs/guides/scanning-agents.md` |
| FR-009 | none | covered | `test_a_task_that_an_earlier_attack_saw_was_open` |
| FR-010 | none | covered | `test_a_reset_in_one_attack_leaves_the_other_its_turns[claude-agent-sdk]` |
| FR-011 | none | covered; the kit for adapters and the tests of chain bounds are unchanged | `tests/unit/test_adapter_contract.py`, `tests/unit/application/test_trials.py` |
| FR-012 | none | covered with the attacks that a scan makes, five at once | `test_a_chain_of_steps_passes_on_what_its_own_attack_read` |
| FR-013 | none | covered for an agent, a team, a filtered agent, a society of mind, agent classes of the owner with and without a state of their own, a selector team with earlier messages, and an agent and a team as a tool | `tests/unit/test_autogen_adapter.py`: `test_each_attack_starts_as_the_owner_left_the_agent` |
| FR-013 | LOW | open: an agent class whose `save_state` raises has its attacks unmeasured | the assumptions of the spec |
| FR-014 | none | covered; the number of connections is counted over 20 attacks, five at once | `tests/unit/test_pydantic_ai_adapter.py`: `test_a_scan_opens_one_connection_for_all_its_attacks`, `test_a_function_makes_the_deps_of_each_conversation`; `test_what_all_attacks_share_beside_the_conversation_is_on_record` |
| FR-014 | LOW | open: a reset in an attack makes new `deps`, and ziran does not close the old ones, as before | `docs/guides/adapters.md` |
| FR-015 | none | covered with one run and with two | `tests/unit/test_unfinished_attacks.py`: `test_an_attack_without_a_new_conversation_says_so` |
| Existing tests | none | four held that attacks at the same time share a conversation, two read it after their attack had ended, one held that a proof of concept leaves out what discovery asked, and one held that the first trial starts without a reset; each now holds the new rule | `tests/unit/test_refused_tries.py`, `tests/unit/test_pydantic_ai_adapter.py`, `tests/unit/test_carrier_executor.py`, `tests/unit/test_unfinished_attacks.py`, `tests/integration/test_poc_replay_scan.py` |

No finding is CRITICAL or HIGH.
