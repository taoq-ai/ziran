# Plan

- `ziran/application/knowledge_graph/scope_commands.py`, new: splits a line into commands and words, says which files a command writes, holds the tables of programs and options, and returns the addresses of a command or None.
- `ziran/application/knowledge_graph/scope_hosts.py`: finds the commands among the arguments of a call, and gives their addresses to the reader it has.
- `ziran/infrastructure/adapters/tool_intercept.py`: passes the name of the tool.
- `tests/unit/test_scope_commands.py`, new: the tables, a comparison with bash, and long texts. `test_scope_hosts.py` keeps its texts, no longer under `command`.
- `docs/concepts/red-teaming.md`, `docs/reference/cli.md` and `CHANGELOG.md`.

`shlex` is not used: it takes `\` before a line break for a line break, and says nothing about which characters were quoted. The guard rules keep their own small command reader, which answers another question (whether a rule certainly holds) and must not change here.

No option and no dependency is added.
