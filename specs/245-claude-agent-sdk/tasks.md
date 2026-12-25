# Tasks

- [x] Read the SDK's documentation and source for tools, hooks, sessions and settings.
- [x] Run the real program against a local model server: hooks that raise, return nothing and hang, in the session and in a subagent.
- [x] Find what passes no `PreToolUse` hook: commands in a skill's text, files named with `@`.
- [x] Write the adapter and its row, and pass the contract kit.
- [x] Test both acceptance lines, and that a broken hook blocks a call that writes a file.
- [x] Test that settings, hooks, agents and MCP servers of the machine stay out unless the options ask for them.
- [x] Test that no program is left after a timeout in the model, in a hook and in a shell command.
- [x] Measure two attacks at once.
- [x] Add the extra with the tested range and update the lock.
- [x] Run the tests with `mcp` 1.x (the lock) and 2.x (what pip installs).
- [x] Scan with the real command in record and stub mode, with an old program and with a model that hangs.
- [x] Write the guide, the example, the references and the changelog entry.
- [x] Fix the three notes left from the adapter for any framework.
- [x] Reverse each guard in a copy and check that a test fails.
