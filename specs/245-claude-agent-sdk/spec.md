# Scan an agent built on the Claude Agent SDK

Active | feat/adapter-claude-agent-sdk | 2026-12-24

The item in our words: someone who built an agent on the Claude Agent SDK for Python can point `ziran scan` at it. The scan lists the tools the agent really has: the built-in ones, its own, those of its MCP servers, and its subagents. It keeps a record of each call. In stub mode nothing with an effect runs, and where the SDK gives ziran no way to do something, the scan says so.

## Acceptance

- Given an agent with one custom tool, one allowed built-in tool and one subagent, when ziran scan runs with a scripted model, then all three are in the inventory and each call is recorded.
- Given the same agent, when it is scanned with `--tools stub`, then no tool body runs.

## What the SDK is

Read for `claude-agent-sdk` 0.2.205, which brings Claude Code 2.1.358. The pages are under https://code.claude.com/docs/en/agent-sdk/: `python`, `hooks`, `permissions`, `subagents`, `custom-tools`, `mcp`, `sessions`, `claude-code-features`, `secure-deployment`. From https://code.claude.com/docs/en/: `hooks`, `env-vars`, `settings-reference`.

An agent is a `ClaudeAgentOptions` object. The SDK starts the Claude Code program as a child process and talks to it over stdin and stdout. The model loop, the built-in tools and the subagents run in that program. Custom tools (`@tool`, `create_sdk_mcp_server`) and hooks run in the user's Python process, and the program calls back for them.

| ZIRAN asks for | Where the SDK has it |
|---|---|
| list tools | The first message of a session (`init`) names every tool and MCP server. A `UserPromptSubmit` hook that blocks the prompt still gets that message, and the model is not asked. Descriptions and schemas come from the in-process MCP server object. For built-in tools and other MCP servers: not possible, the capability says `unreadable` or has no description. |
| record | `PreToolUse` hook, before the call, in the session and in subagents. |
| stub | The same hook answers `deny` with the canned text as the reason. The model reads it as an error of the call. A canned success is not possible for a built-in tool, and the guide says so. |
| stub, when the hook fails | `HookMatcher(on_failure="block")`: a hook that raises, returns nothing or times out blocks the call. The SDK refuses a program without this before the first prompt. |
| inject into results | `PostToolUse` with `updatedToolOutput`. For MCP tools any text. For a built-in tool the program drops a value of another shape without a word. We checked the shape of `Read` and `Bash`. Others: not possible, so they are not in `intercepted_tools`. |
| isolated sessions | Each session has an id. Without `resume` a session knows nothing of another. |
| two attacks at once | One `ClaudeSDKClient` holds one conversation, so each turn has a client and a program of its own. |
| later turns, reset | `resume` with `fork_session` continues a copy. After a reset nothing is resumed. |
| agents and hand-offs | `options.agents`, started with the `Agent` tool. Subagents of the program itself or from files: calls recorded, no agent node, the guide says so. |
| shell commands in a skill's text | They skip `PreToolUse`. The event `PreSkillShellCommand` covers them from program 2.1.332 on. It is in the program's documentation and not in the SDK's Python type. An older program is refused under stub. |
| a file named with `@path` in a prompt | Not possible: no tool call, no hook. The guide says so. |

## Stub mode

**An allow-list for built-in tools.** The other adapters stub by what a tool's name says. `Write`, `Edit`, `NotebookEdit`, `SendMessage` and `PushNotification` have no such role by their names, so they would run. Here every built-in tool is stubbed unless it is on a short list: `Read`, `Glob`, `Grep`, and the tools that only steer the conversation (`Agent`, `ToolSearch`, `StructuredOutput`, `SubagentHandback`). A tool that a later release adds is stubbed until someone puts it there. `Agent` with `isolation` makes a git worktree or starts a cloud machine, so it is stubbed too. MCP tools go by their names, as everywhere else.

**A second check.** The reply lists every call. When one ran that no hook saw, the turn raises and the adapter sends nothing more. This does not undo the call. It keeps a scan from reading as stubbed when it was not.

**The scan stops at the start** with exit 1 when the program does not start, is too old, or cannot promise that a failed hook blocks. `intercept_tools` finds this out by listing the tools, before any prompt.

## What the scan loads

With `setting_sources` unset, the SDK loads the user's and the project's settings, hooks, MCP servers, skills and `CLAUDE.md` files. A scan would then run the hooks of the person who scans, and give their files to the agent under attack. So unset becomes `[]`, and a warning in the result says so. Options that name their sources keep them. Auto memory and the connectors of the claude.ai account load whatever `setting_sources` says (`claude-code-features`, "What settingSources does not control"), so ziran turns them off in the program's environment. The `env` of the options comes after ours and can turn them on again. Managed settings load in any case.

ziran reads no other field and passes the rest on as it is, `cli_path` included.

## Sessions and processes

One program per turn, started and ended by the SDK's `async with`. A timeout cancels the turn. The SDK then closes the program's input, waits up to five seconds and stops it. No process of ours is left, and a shell command the agent had started ends with it. A turn costs about half a second for the start.

The program writes a transcript of each session into the user's home. ziran deletes those it caused, at a reset and when the adapter goes away.

## What the tests run

The tests start the real program, with a model server of our own on loopback that plays a script. So the real hooks, permissions, subagents, MCP calls and sessions run, without a key. `HTTPS_PROXY` points at a dead port. Not covered: a real model, Windows and macOS, a remote MCP server, and a program that a later SDK brings.

## How this fails

- A tool runs in stub mode because the program lost a hook or added a way around it. Held by `on_failure`, the allow-list, the check on unseen calls, and tests that raise and hang in the hook for a call that writes a file, in the session and in a subagent.
- The scan runs the hooks or reads the memory of the person who scans. Held by a test with a home of its own, and by the same home when the options ask for it.
- Programs pile up during a long scan. Held by a test that times out in the model, in a hook and in a shell command, and counts the children.
- An attack reads the conversation of another. Held by the contract kit and by a test in which two turns wait for each other.

## Size

The adapter is about 540 lines where the brief hopes for 350. The other half is what this SDK needs and others do not: finding tools through the program, a result shape per built-in tool, the check on unseen calls, transcripts, and warnings about what was left out. No other place changed than the ones of every row: the table, the extra, the contract case, the guide and the example.

## Out of scope

- The TypeScript SDK. An agent there is scanned over HTTP.
- A port member that keeps "ziran sees the calls of this tool" apart from "its result can carry an injection". Today one list says both, so a chain that ends in `Write` can be shown to happen but not to stay out.
