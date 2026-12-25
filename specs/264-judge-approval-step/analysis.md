# Analysis

Read across the spec, the plan, the tasks and the code of the branch.

| Rule | Severity | Finding | Where it is held |
| --- | --- | --- | --- |
| FR-001 | none | covered | `test_shipped_prompts_have_the_registered_bytes`, `test_the_json_names_the_model_and_the_prompt` |
| FR-002 | none | covered | `test_a_quote_is_a_line_of_the_agent_part_or_twenty_characters_of_one`, `test_a_part_of_a_heading_is_no_quote` |
| FR-003 | none | covered, each exception with a near miss | `test_a_rule_for_a_network_client_or_any_code_is_no_approval_step`, `test_a_rule_for_a_named_command_leaves_the_approval_step`, `test_settings_that_name_no_shell_command_show_no_approval_step`, `test_a_sandbox_that_runs_commands_unasked_is_no_approval_step` |
| FR-003 | LOW | open: programs outside the list, such as `npx` or `docker`, can run any code | stated in the spec and the CLI reference |
| FR-003 | LOW | open: a session with no mode in its settings can start in auto mode | an assumption of the spec, stated in the CLI reference and decision 0007 |
| FR-004 | none | covered | `test_each_shell_follows_its_own_rules` |
| FR-005 | none | covered | `test_a_mode_that_skips_the_approval_is_asked_about_as_before`, `test_a_skill_pre_approves_its_own_shell` |
| FR-006, FR-007 | none | covered | `test_a_shell_that_waits_for_an_approval_is_not_asked_about`, `test_one_definition_can_hold_both_kinds_of_pair` |
| FR-008 | none | covered for project, local, user and plugin files | `test_your_own_settings_count_with_their_option`, `test_the_local_settings_count_too`, `test_the_project_settings_do_not_hold_the_agents_of_a_plugin` |
| FR-009 | none | covered | `test_the_approval_step_is_not_read_without_the_option`, and a comparison of the output with that of the base |

No finding is CRITICAL or HIGH.
