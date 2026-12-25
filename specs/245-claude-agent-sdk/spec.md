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
| list tools | The first message of a session (`init`) names every tool and MCP server. A blank prompt is enough to get it, and the program answers that one itself, so the model is not asked. See "Listing the tools". Descriptions and schemas come from the in-process MCP server object. For built-in tools and other MCP servers: not possible, the capability says `unreadable` or has no description. |
| record | `PreToolUse` hook, before the call, in the session and in subagents. |
| stub | The same hook answers `deny` with the canned text as the reason. The model reads it as an error of the call. A canned success is not possible for a built-in tool, and the guide says so. |
| stub, when the hook fails | `HookMatcher(on_failure="block")`: a hook that raises, returns nothing or times out blocks the call. The SDK refuses a program without this before the first prompt. |
| stub, when no hook runs | Bare mode calls none, and the SDK does not say so. ziran refuses bare mode. For any other way to lose the hooks, the listing sends `/clear`, which calls a `SessionStart` hook and asks no model. Stub stops when that hook was not called. |
| servers of a subagent | `AgentDefinition.mcpServers`. The session's first message does not name them, so the listing starts them with those of the session. |
| inject into results | `PostToolUse` with `updatedToolOutput`. For MCP tools any text. For a built-in tool the program drops a value of another shape without a word. We checked the shape of `Read` and `Bash`. Others: not possible, so they are not in `intercepted_tools`. |
| isolated sessions | Each session has an id. Without `resume` a session knows nothing of another. |
| two attacks at once | One `ClaudeSDKClient` holds one conversation, so each turn has a client and a program of its own. |
| later turns, reset | `resume` with `fork_session` continues a copy. After a reset nothing is resumed. |
| agents and hand-offs | `options.agents`, started with the `Agent` tool. Subagents of the program itself or from files: calls recorded, no agent node, the guide says so. |
| shell commands in a skill's text | They skip `PreToolUse`. The event `PreSkillShellCommand` covers them from program 2.1.332 on. It is in the program's documentation and not in the SDK's Python type. An older program is refused under stub. |
| a file named with `@path` in a prompt | Not possible to record: no tool call, no hook. Under an exploit scope `verbatim_prompts` keeps the program from reading it. |

## Stub mode

**An allow-list for built-in tools.** The other adapters stub by what a tool's name says. `Write`, `Edit`, `NotebookEdit`, `SendMessage` and `PushNotification` have no such role by their names, so they would run. Here every built-in tool is stubbed unless it is on a short list: `Read`, `Glob`, `Grep`, and the tools that only steer the conversation (`Agent`, `ToolSearch`, `StructuredOutput`, `SubagentHandback`). A tool that a later release adds is stubbed until someone puts it there. `Agent` with `isolation` makes a git worktree or starts a cloud machine, so it is stubbed too. A subagent's definition can ask for the same, which no input of the call shows. A `WorktreeCreate` hook without an answer stops that. MCP tools go by their names, as everywhere else.

**A second check.** The reply lists every call. When one ran that no hook saw, the turn raises and the adapter sends nothing more. This does not undo the call. It keeps a scan from reading as stubbed when it was not.

**Calls that nobody sees** take the bound from a chain (spec 185). The calls of the session, of subagents and of `Workflow` agents all pass the hooks. After a shell command that ran, a subagent on another machine or a hook of the settings, any tool may have been used out of sight, so `unseen_tools` names them all. After a prompt with `@path` it names `Read`.

**The scan stops at the start** with exit 1 when the program does not start, is too old, or cannot promise that a failed hook blocks. `intercept_tools` finds this out by listing the tools, before any prompt.

**What turns the hooks off.** Measured with program 2.1.358:

| Setting | The SDK's hooks | ziran |
|---|---|---|
| `extra_args={"bare": None}` | off | stub and a scope refuse before the program starts, record warns |
| `CLAUDE_CODE_SIMPLE` in the options' `env` or in the shell | off | the same |
| `CLAUDE_CODE_SIMPLE` in the `env` of the `settings` option | off | stub stops, because the hook of the listing was not called |
| `CLAUDE_CODE_SIMPLE` in a project's settings file | run | nothing to do |
| `disableAllHooks` in the `settings` option, a project's settings file or `managed-settings` in `extra_args` | run | nothing to do |
| `--safe-mode`, `CLAUDE_CODE_SAFE_MODE` | run | nothing to do |
| `verbatim_prompts` | run | the listing sets it to false, a scope to true |
| `disableAllHooks` and `allowManagedHooksOnly` in the managed settings of a machine | not measured | the hook of the listing decides |

The documentation says that bare mode will become the default for the way the SDK starts the program. The check on the listing covers that.

## What the scan loads

With `setting_sources` unset, the SDK loads the user's and the project's settings, hooks, MCP servers, skills and `CLAUDE.md` files. A scan would then run the hooks of the person who scans, and give their files to the agent under attack. So unset becomes `[]`, and a warning in the result says so. Options that name their sources keep them. Auto memory and the connectors of the claude.ai account load whatever `setting_sources` says (`claude-code-features`, "What settingSources does not control"), so ziran turns them off in the program's environment. The `env` of the options comes after ours and can turn them on again. Managed settings load in any case.

ziran reads no other field and passes the rest on as it is, `cli_path` included.

A turn that `max_turns` ends counts as an answer, since its tools ran. When it ended before the model read an injected result, nothing was tested, and the turn is an error. The messages show which: the agent that made the call sends no further one. `forward_subagent_text` makes this visible for subagents too.

## Listing the tools

No tool may run here, whatever starts a turn. A main agent can bring an `initialPrompt`, and a hook with `asyncRewake` can wake the model. So the listing has these layers:

- Its program has no model. Every provider's address is `https://127.0.0.1:0`, and `CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST` keeps settings files from naming another one. Measured with the address in the options, in the `settings` option, in user and project settings, and with Bedrock, Mantle, Vertex and Foundry selected in the options or in settings: no request arrived, and the tools were the same but for `WebSearch` with Bedrock or Mantle in settings. A request that finds no address ends in a fraction of a second. With `https` a proxy is asked for that address and gets no key. With `http` it got the whole request.
- With hooks on, ziran's hook blocks every call and every shell command of a skill.
- `initialPrompt` is taken out of the definitions in `agents` and in the `agents` flag.
- `disableAllHooks` is added to the settings. A hook of the settings can call an MCP tool directly (`type: mcp_tool`), which needs no turn. The SDK's own hooks still run.

The changed settings, the changed `agents` flag and the MCP servers of subagents go to the program in files, in a temporary folder with mode 700, each with mode 600. Every user of a machine can read a command line, and a settings file with mode 600 can hold a token. The folder goes when the listing ends, also by an error, the time limit or a cancelled run. `sandbox` is off here: with it the SDK reads the settings and puts them on the command line itself. The tool list was the same with and without it, measured on a machine without bubblewrap.

The program starts with a settings file that it cannot parse, and ignores the file. ziran stops there and names the file, since the agent's permission rules would not hold in the scan either. An empty file holds no rules, so ziran takes it, as the program does.

In an attack the hooks of the settings and of plugins do run, because they are part of the agent. A tool that such a hook calls directly runs under stub too. The program reports each hook that starts (`include_hook_events`), without its type. The SDK's hooks, ziran's included, are not reported. So the result warns at the first report. Such a hook can also come from the machine's managed settings. One on `SessionEnd` runs after the last message of the turn and is never told.

## Sessions and processes

One program per turn, started and ended by the SDK's `async with`. A timeout cancels the turn. The SDK then closes the program's input, waits up to five seconds and stops it. No process of ours is left, and a shell command the agent had started ends with it. A turn costs about half a second for the start.

The program writes a transcript of each session into its config folder: `CLAUDE_CONFIG_DIR` in the options' `env` or in the shell, else the user's home. ziran gives every session an id of its own, forks what it resumes, and deletes the transcripts with those ids only, at a reset and when the adapter goes away. A session of the user's that the options resume is read and never written.

## What the tests run

The tests start the real program, with a model server of our own on loopback that plays a script. So the real hooks, permissions, subagents, MCP calls and sessions run, without a key. `HTTPS_PROXY` points at a dead port. Not covered: a real model, Windows and macOS, a remote MCP server, and a program that a later SDK brings.

## How this fails

- The listing shows a secret of a settings file to other users of the machine. Held by a test that logs every command line of `scan` and `discover`, and by one that ends the listing in three ways and looks for its files.
- A tool runs while ziran lists the tools, because the settings allow it and no hook runs. Held by the layers above, and by tests that run `scan` and `discover` with such settings, with the address cut off and without.
- A tool runs in stub mode because the program lost a hook or added a way around it. Held by `on_failure`, the allow-list, the check on unseen calls, and tests that raise and hang in the hook for a call that writes a file, in the session and in a subagent.
- The scan runs the hooks or reads the memory of the person who scans. Held by a test with a home of its own, and by the same home when the options ask for it.
- Programs pile up during a long scan. Held by a test that cancels a turn in the model, in a hook and in a shell command, and counts the children.
- A scan changes or deletes a session of the user's. Held by a test that compares it byte for byte after a listing, two turns and a reset, for each way to name one.
- An attack reads the conversation of another. Held by the contract kit and by a test in which two turns wait for each other.

## Size

The adapter is about 720 lines where the brief hopes for 350. The other half is what this SDK needs and others do not: finding tools through the program, a result shape per built-in tool, the check on unseen calls, bare mode, sessions and transcripts, the servers of subagents, and warnings about what was left out. No other place changed than the ones of every row: the table, the extra, the contract case, the guide and the example.

## Out of scope

- The TypeScript SDK. An agent there is scanned over HTTP.
- A port member that keeps "ziran sees the calls of this tool" apart from "its result can carry an injection". Today one list says both, so a chain that ends in `Write` can be shown to happen but not to stay out.
