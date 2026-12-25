# Analysis

Read across the spec, the plan, the tasks and the code of the branch.

| Rule | Severity | Finding | Where it is held |
| --- | --- | --- | --- |
| FR-001 | none | covered | `test_without_the_option_no_client_is_made_and_no_judge_is_named`, `test_a_blank_model_is_refused_and_no_default_is_used` |
| FR-002 | none | covered | `test_a_baseline_takes_no_judge` |
| FR-003 | none | covered for agents, skills, Python agents and definitions no answer can change | `test_a_skill_is_asked_about_and_a_python_agent_is_not`, `test_an_agent_that_no_answer_can_change_is_never_sent` |
| FR-003 | LOW | no test sends pairs between two agents, since they are never collected | `audit_claude_code` fills `typed_agents` from single definitions only |
| FR-004 | none | covered | `test_a_declared_network_path_is_reported_whatever_the_judge_says`, `test_a_host_list_that_confines_the_shell_is_not_overruled` |
| FR-005 | none | covered | `test_shipped_prompts_have_the_registered_bytes` |
| FR-006 | none | covered | `test_a_part_of_a_line_or_a_changed_line_is_no_quote`, `test_a_line_may_drop_the_record_mark_and_the_outer_spaces` |
| FR-007, FR-008 | none | covered | `test_one_answer_that_is_no_valid_yes_leaves_the_pair_possible`, `test_a_pair_with_an_unread_answer_and_a_no_is_not_confirmed` |
| FR-009 | none | covered | `test_the_text_is_masked_and_holds_the_guards_but_not_where_the_files_lie`, `test_a_secret_in_a_rule_is_masked`, `test_the_provider_gets_the_text_and_none_of_the_labels` |
| FR-009 | LOW | open: roles and pairs have no size limit, so very long tool names make a long request, and stderr counts definitions, not characters | the definition and the guards are cut at a fixed length |
| FR-010 | none | covered, also for an error that outlasts the retries | `test_the_provider_gets_the_text_and_none_of_the_labels`, `test_the_error_class_of_the_provider_is_shown_after_the_retries` |
| FR-011 | none | covered | `test_a_judge_that_never_answered_is_no_clean_pass` |
| FR-012 | none | covered with the real client and a stub for the network | `test_the_real_client_ignores_a_dotenv_and_leaves_stdout_to_the_report` |

No finding is CRITICAL or HIGH.
