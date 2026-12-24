# `ziran audit` on ordinary Python agents

In our words: someone runs `ziran audit` on the source of a LangGraph, CrewAI or OpenAI Agents SDK agent. The report should say what that agent's own tools can do together. It should not list lines where the word "terminal" stands in airport data, a help text or a comment.

`SA003` searches each line of each `.py` file with five regular expressions. So airport data, a help text and an unused import are findings. On four public repositories on 2026-12-22 the audit gave 166 findings, and none named a combination of tools.

## Story 1 (part 1): SA003 reads names

- Given a string literal holding the word Terminal, when `ziran audit` runs, then SA003 does not fire.
- Given `from subprocess import run`, when the file calls `run(...)`, then SA003 fires on the call.
- Given a file Python cannot parse, when `ziran audit` runs, then its text is searched as before and the finding says so.
- Given a baseline recorded before this change, when `ziran audit --baseline` runs, then no row is about the change.

## Story 2 (part 2, open): combinations per agent, and the other checks

- Given a Python agent whose tools read a private file and send an HTTP request, when `ziran audit` runs on its source without importing it, then the read-to-send combination is reported with the agent's name.
- SA001, SA008, SA009 and SA010 still report comments and docstrings. The item promises that words there are not flagged, so this belongs to part 2.

## What SA003 means on Python

The rule starts from everything the line search reports. It takes away only what the syntax tree shows to be harmless. Every other name and text counts, wherever it stands, so a way to register a tool that nobody thought of is loud. Each exception has a reason here and a test.

| Taken away | Why |
|---|---|
| Comments, docstrings and other text that no code uses | Python does nothing with them |
| `import subprocess` alone | Nothing is used yet. The line that uses it is reported. `from subprocess import *` stays, because its uses cannot be told apart. |
| Type annotations | They run nothing. A call inside one, as in `Annotated[str, Depends(run_command)]`, still counts. |
| Prose: text with spaces and other words | It is no tool name. It counts in a place that names tools, because tools can have titles (`Tool(name="Bash Runner")`) and lists can be one text (`"Read Bash".split()`). A description there stays prose. It also counts when it may be run: it goes to a call named `run`, `exec`, `spawn`, `popen`, `shell`, `system`, `command`, `cmd`, `sudo` or `send`, directly or through a variable, or to an argument, variable or key named `command` or `cmd`. |
| The word "terminal" as text on its own, or as an attribute that is read, such as `flight.terminal` | It is ordinary English. It counts in a place that names tools. |
| `terminal` as the name of plain data: a parameter, a variable or field annotated with `str`, `int`, `float`, `bool`, `None`, a `Literal` or a union of these, and a keyword argument with a text or a number | `def where(terminal="B")`, `terminal: str` and `Flight(terminal="B")` hold a place in an airport. The value itself still counts, so `Agent(terminal="bash")` is reported. |

These keep a finding:

- A text that is a tool name as a whole: `"run_command"`, `"Bash"`, `"Bash(git status:*)"`, or a list of them, `"Read, Bash"`. It counts as a dict key and in a comparison too.
- Every identifier: a call, a function handed on, a definition, an argument, a parameter, a variable, an attribute, an exception class. So `subprocess.PIPE` and `except subprocess.CalledProcessError` are reported, as before. Only the name `terminal` has the exceptions above.
- Every use of a variable called `terminal`: `terminal.run(...)`, `tools=[terminal]`, and also `return terminal`, because the tree does not tell what it holds. `terminal: Terminal`, a parameter with such a type, `Agent(terminal=True)` and `Agent(terminal=make_tool())` count too.

A place names tools when the call, the variable, the argument or the key it belongs to has "tool", "function" or "regist" in its name. A loop and a `match` go by their variable, as in `for tool in (...)` and `match tool_name:`. So does the body of a function whose name ends in `tools` or `tool_name`, and a dict that is the schema of a tool. In a class with such a name only an attribute, an argument or a method that ends in `name` counts. Only the word "terminal" and prose depend on this list.

"Terminal" is the only word of the patterns that is ordinary English. "Bash" can also be the language of a code block. We let it fire.

Names from imports are written in full, so an alias does not hide a call.

## Code no agent can call

The audit cannot yet tell which functions an agent reaches, so it does not drop a finding for that reason. Two cases are plain:

- An import that nothing uses is not a finding.
- Test code is `low` and the message says why. It needs both a place and content of tests: the file is under `tests/` or `test/` of the scanned folder or is named as pytest collects it, and it imports pytest or unittest or defines `test_*` or `Test*`. A name alone could hide an agent called `test_agent.py`. Test code is not skipped: `skip_directories` would hide secrets in tests too, and it also decides which scripts of a skill are read.

A file the user names, the scripts of a skill and a file that a hook of the plugin starts keep the full severity. Any other unused function keeps it too, until part 2 knows the agents.

## A file that is not parsed

A syntax error, Python 2, a null byte, nesting too deep for the parser, more than 256 KiB, aliases that would fill the memory, or any other failure: each line of that file is searched as text, as before this change, and the message says so. This is noisy and never silent, and the other files are not affected. The limit is 256 KiB because Python 3.11 and 3.12 need quadratic time for a long f-string. Files without the suffix `.py` are searched as text as well.

## Own patterns

A user's pattern may look for an argument, such as `shell=True`, which no name holds. So the meaning is a field of each check: `match: line`, the default and the meaning until now, or `match: name`. The built-in checks use `name`. Their patterns do not change, because a merged configuration replaces a check by its pattern.

## Who shares the analyzer

| Caller | Effect |
|---|---|
| `ziran audit` on a file or folder | As above |
| Python files of a skill, or started by a hook | The same names, always full severity |
| Baselines | None. A baseline holds the tools and chains of Claude Code agents. Python findings were never in it, and `SA003` on a declared tool does not come from this code. |
| SARIF | The same rule id. The line moves from the import to the use. |
| `--severity` | A finding can become `low` or appear on an alias, so the JSON exit code can change |
| `ziran ci` | None: it reads scan results, not audits |
| Python API | `analyze_file(test_code=...)` and `analyze_directory(commands=...)` are new optional arguments |

## How this fails

- A dangerous tool that the line search found is now silent. The tests hold a table of such lines, from the reviews of this change among others.
- A hostile file makes the parser slow or fills the memory. The size limits hold that, and a file beyond them is searched as text.
- A user's own pattern goes silent. It does not, because its default is the old meaning.

## Dangerous lines that are silent now

Each of these was reported by the line search. They are in the test table too, as `SILENT`.

| Code | Why |
|---|---|
| `NAME = "terminal"`, `kit.get("terminal")`, `call.name == "terminal"`, `HANDLERS = {"terminal": start}`, `Agent(skills=["terminal"])` | Nothing there says that the word is a tool and not a place in an airport. |
| `t = sandbox.terminal` and then `t.run(x)`, `uses=[self.terminal]` | An attribute that is read is data. What the variable holds later is not followed. |
| `class ToolRegistry: DEFAULT = ["terminal"]` | In a class for tools only names of tools count, or the data of every tool would. |
| `SPEC = json.loads('[{"name": "run_command", ...}]')`, and the same in YAML | The text is not read as JSON or YAML. In `tools=json.loads(...)` it counts. |
| `sandbox.run("x-terminal-emulator ...")` | The word "terminal" is taken out of text that is run, or questions to an agent would count. |
| `return "bash -c ls"` | The way of the text through a function is not followed. |
| `ssh.run(Command("bash -c ls"))` | Text given to an object is taken as its data. Otherwise the instructions of every agent that is run would count. |
| `ssh.put("bash -c ls")`, `python("import subprocess; ...")` | Nothing in these names says that the call runs text. |
| `from kit import run_command` and no more | An import alone. |
| `Toolkit(terminal="local")`, `def f(terminal=True)` | `terminal` with a text, or as a parameter, is taken as data. The use of the parameter in the function counts. |

## Limits that stay

- `getattr(os, "system")` and names built at run time are not found, as before.
- An import counts for the whole file, also where another function uses the same name.
- The path of a module is part of a name, so each use of `from airport.terminal import Gate` is reported.
- Prose handed to an agent, as in `Runner.run(agent, "How do I use bash?")`, is reported. The tree does not tell this `run` from one that starts a program.

## Out of scope

SA009 (SQL in `execute`), SA007 (`load_tools`), SA006 (`traceback`) and SA002 (one `if not` anywhere counts as validation for all tools) could read calls from the same tree. Their comments and docstrings are part 2, see above.
