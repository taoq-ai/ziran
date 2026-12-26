# Analysis

Read across the spec, the plan, the tasks and the code of the branch.

| Rule | Severity | Finding | Where it is held |
| --- | --- | --- | --- |
| FR-001 | none | covered | `test_shipped_prompts_have_the_registered_bytes`, `test_the_json_names_the_model_and_the_prompt` |
| FR-002 | none | covered | `test_a_quote_is_a_line_of_the_agent_part_or_twenty_characters_of_one`, `test_a_part_of_a_heading_is_no_quote` |
| FR-003 | none | covered | `test_settings_that_name_no_shell_command_show_no_check`, `test_a_sandbox_that_runs_commands_unchecked_leaves_the_shell_open`, `test_a_settings_file_that_ziran_cannot_read_leaves_the_shell_open`, `test_a_settings_file_behind_a_link_leaves_the_shell_open` |
| FR-003 | LOW | open: the classifier can let a command through | the pair stays listed; stated in the spec, the CLI reference and decision 0007 |
| FR-004 | none | covered | `test_each_shell_follows_its_own_rules` |
| FR-005 | none | covered | `test_only_a_mode_without_a_check_is_asked_about_as_before`, `test_a_permission_mode_that_is_no_text_is_an_unknown_mode_and_is_never_rendered`, `test_a_skill_pre_approves_its_own_shell` |
| FR-006, FR-007 | none | covered | `test_a_shell_with_named_commands_only_is_not_asked_about`, `test_one_definition_can_hold_both_kinds_of_pair` |
| FR-008 | none | covered for project, local, user and plugin files | `test_your_own_settings_count_with_their_option`, `test_the_local_settings_count_too`, `test_only_your_own_settings_hold_the_agents_of_a_plugin` |
| FR-009 | none | covered | `test_the_allow_rules_are_not_read_for_the_judge_without_the_option`, and a comparison of the output with that of the base |
| FR-010 | none | covered, each row of the table with near misses, and every program of it in forms that no row allows | `test_a_rule_that_is_not_plain_leaves_the_shell_open`, `test_a_rule_for_a_named_command_keeps_the_check`, `test_a_program_that_ziran_knows_is_open_in_every_form_that_no_row_allows`, `test_each_shell_follows_its_own_rules` |
| FR-010 | LOW | open: a program that ziran does not know can send data or run any code | stated in the spec, the CLI reference and decision 0007 |

No finding is CRITICAL or HIGH.
