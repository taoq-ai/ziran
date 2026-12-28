# Plan

- `ziran/application/knowledge_graph/scope_commands.py`, new: splits a line into commands and words, says which files a command writes, holds the tables of programs and options, and returns the addresses of a command or None.
- `ziran/application/knowledge_graph/scope_hosts.py`: finds the commands among the arguments of a call, and gives their addresses to the reader it has.
- `ziran/infrastructure/adapters/tool_intercept.py`: passes the name of the tool, and answers a command that is not understood with the second text of `ziran/domain/replies.py`. `turn_record.py` knows both texts.
- `ziran/domain/entities/stage.py`, `stages.py`, `attempt_evidence.py` and `chain_attempts.py`: the fact on the stored call, and the grade it gives. `state_change` moves to `chain_attempts.py` to keep `stages.py` under 400 lines.
- `tests/unit/test_scope_commands.py`, new: the tables, a comparison with bash, and long texts. `test_scope_command_grades.py`, new: the grades, through the wrapper and the trial runner. `test_scope_hosts.py` keeps its texts, no longer under `command`.
- `docs/concepts/red-teaming.md`, `docs/reference/cli.md` and `CHANGELOG.md`.

`shlex` is not used: it takes `\` before a line break for a line break, and says nothing about which characters were quoted. The guard rules keep their own small command reader, which answers another question (whether a rule certainly holds) and must not change here.

No option and no dependency is added.
