# Analysis

Read across the spec, the plan, the tasks and the code of the branch.

| Rule | Severity | Finding | Where it is held |
| --- | --- | --- | --- |
| Acceptance 1 | none | covered | `test_without_the_option_no_client_is_made_and_no_judge_is_named`, `test_without_the_option_neither_the_jobs_nor_a_model_library_load` |
| FR-001 | none | covered | `test_two_answers_that_are_no_no_make_a_finding_that_shows_the_count`, `test_fewer_than_two_votes_leave_the_pair_possible` |
| FR-002 | none | covered in JSON and text, also without a quoted line | `test_two_answers_that_are_no_no_make_a_finding_that_shows_the_count` |
| FR-002 | LOW | open: SARIF holds the finding without the counts, as it held no quote before | the JSON and text reports have them |
| FR-003 | none | covered | `test_each_answer_is_shown_as_what_it_was` |
| FR-004 | HIGH | a hook in the frontmatter of a definition was not read as a guard, so its shell was asked about | Fixed: `frontmatter_hooks`, and `test_a_shell_with_a_hook_is_not_asked_about` runs each matcher from the settings and from the frontmatter |
| FR-004 | HIGH | a list with commas or blanks, and a name with a hyphen, counted as every tool and kept a shell from the judge that the hook never runs for | Fixed: `_matched` follows the rule of Claude Code; `test_a_shell_with_a_hook_is_not_asked_about`, `test_a_hook_guard_names_the_tools_of_its_matcher` |
| FR-004 | HIGH | a part of a regular expression was read as a whole name, so a shell that `^(Ba\|mcp__my-server__)` covers was asked about | Fixed: `_matched` reads a part unanchored; `test_a_matcher_is_read_as_the_regular_expression_it_is` compares it with the expression itself |
| FR-004 | LOW | open: a regular expression that ziran cannot read holds the shell also when it matches other tools only | the CLI reference; the pair stays listed |
| FR-004 | LOW | open: `disableAllHooks`, and the `async` and `if` of a single hook, are not read | the CLI reference; the pair stays listed with the reason |
| FR-005 | none | covered | `test_a_shell_with_a_hook_is_not_asked_about`, `test_the_text_report_counts_each_reason_by_itself` |
| FR-006 | none | covered | `test_each_shell_follows_its_own_hook`, `test_a_hook_of_one_definition_leaves_the_others_open`, `test_the_hooks_of_a_plugin_count_and_those_in_its_agents_do_not` |
| FR-007 | none | covered | `test_a_shell_with_a_hook_is_not_asked_about`, `test_an_agent_that_no_answer_can_change_is_never_sent` with the rows over the limit |
| FR-008 | HIGH | a tool that sends by itself lost its finding beside an MCP tool when it takes a `code`, `command` or `script`, also without typed chains | Fixed: `test_a_tool_that_sends_by_itself_keeps_its_finding_with_a_code_field`, `test_a_tool_named_as_code_has_no_proof_of_a_way_out`, `test_what_lowers_a_way_out_still_does_for_a_tool_that_sends_by_itself` |
| FR-008 | none | covered, also for a graph that is no Claude Code agent | `test_an_unscoped_shell_sends_only_beside_a_web_tool`, `test_an_mcp_server_is_no_network_of_a_code_tool_in_any_framework` |
| FR-009 | none | covered, also with a `code` or `url` argument (`test_a_field_does_not_make_a_web_search_a_way_out`) | `test_websearch_is_a_source_and_a_possible_egress_sink`, `test_websearch_stays_a_source_of_outside_text`, `test_a_role_override_keeps_websearch_a_send` |
| FR-010 | none | covered | `test_forced_labels_reproduce_the_recorded_oracle`: six recorded pairs change their tier and none is gone. `test_projection`: two recorded outputs lose their `WebSearch` rows from the findings |
| FR-010 | LOW | open: users of typed chains see fewer findings without a new option to go back | the changelog, the docs and `--tier all` |
| FR-011 | none | covered | `test_the_json_names_the_model_and_the_prompt` |
| FR-012 | HIGH | a long list in the `hooks` of a definition took more memory than the machine has, also without a judge | Fixed: `test_each_shell_is_checked_once_and_keeps_one_hook`, `test_a_part_longer_than_every_shell_is_not_compiled` |
| FR-012 | LOW | open: a settings file with very many different names still gives one guard for each | as before this change |

No finding is CRITICAL, and the five HIGH findings are fixed.
