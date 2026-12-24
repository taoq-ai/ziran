# `ziran audit` on ordinary Python agents

In our words: someone runs `ziran audit` on the source of a LangGraph, CrewAI or OpenAI Agents SDK agent. The report should say what that agent's own tools can do together. It should not list lines where the word "terminal" stands in airport data, a help text or a comment.

`SA003` searches each line of each `.py` file with five regular expressions. On four public repositories on 2026-12-22 most of the 166 findings of the audit were noise of this kind, and none named a combination of tools.

## Story 1 (part 1): SA003 reads names

- Given a string literal holding the word Terminal, when `ziran audit` runs, then SA003 does not fire.
- Given `from subprocess import run`, when the file calls `run(...)`, then SA003 fires on the call.
- Given a file Python cannot parse, when `ziran audit` runs, then its text is searched as before and the finding says so.
- Given a baseline recorded before this change, when `ziran audit --baseline` runs, then no row is about the change.

## Story 2 (part 2, open): combinations per agent

- Given a Python agent whose tools read a private file and send an HTTP request, when `ziran audit` runs on its source without importing it, then the read-to-send combination is reported with the agent's name.

## What SA003 means on Python

A pattern is searched in the names a line uses, taken from the syntax tree of the standard library:

| Code | Searched |
|---|---|
| A call | `subprocess.run(` |
| A function handed on, as in `Tool(func=os.system)` or `tools=[run_command]` | `os.system`, `run_command(` |
| A definition | `run_command(`, `BashTool(` |
| Text that names a tool: the name given to a tool, the entries of `tools`, a tool schema | `bash` |
| Text given to a call that starts a program or loads a module | the text |

Imports are written in full, so an alias does not hide a call. The import alone gives an agent nothing, and the line that uses it is reported. `from subprocess import *` is reported itself, because the later uses cannot be told apart.

A string that names a tool is the exception to "never text". With `Tool(name="bash", func=start)` or `allowed_tools=["Bash"]` the string is the only sign of the tool. A name of several words, such as "Airport Terminal Lookup", is a title and does not count: the calls in the tool's body do.

Types, exception classes in `except` and constants such as `subprocess.PIPE` are not uses.

## Code no agent can call

The audit cannot yet tell which functions an agent reaches, so it does not drop a finding for that reason. Two cases are plain:

- An import that nothing uses is not a finding.
- Test code is `low` and the message says why. Test code is a file under `tests/` or `test/` of the scanned folder, or one named as pytest collects it. It is not skipped: `skip_directories` would hide secrets in tests too, and it also decides which scripts of a skill are read.

A file the user names and the scripts of a skill keep the full severity, because an agent can run every script of its skill. Any other unused function keeps it too, until part 2 knows the agents.

## A file that is not parsed

A syntax error, Python 2, a null byte, nesting too deep for the parser, more than 1 MiB, or aliases that would fill the memory: each line is searched as text, as before this change, and the message says so. This is noisy and never silent. Files without the suffix `.py` are searched as text as well.

## Own patterns

A user's pattern may look for an argument, such as `shell=True`, which no name holds. So the meaning is a field of each check: `match: line`, the default and the meaning until now, or `match: name`. The built-in checks use `name`. Their patterns do not change, because a merged configuration replaces a check by its pattern.

## Who shares the analyzer

| Caller | Effect |
|---|---|
| `ziran audit` on a file or folder | As above |
| Python files of a skill | The same names, always full severity |
| Baselines | None. A baseline holds the tools and chains of Claude Code agents. Python findings were never in it, and `SA003` on a declared tool does not come from this code. |
| SARIF | The same rule id. The line moves from the import to the use. |
| `--severity` | A finding can become `low` or appear on an alias, so the JSON exit code can change |
| `ziran ci` | None: it reads scan results, not audits |
| Python API | `analyze_file(path, test_code=False)` is a new optional argument |

## How this fails

- A dangerous tool that the old search found by accident, in text, is now missed. The table above lists the texts that still count; a program started by another call, such as `ssh.run("bash ...")`, no longer does.
- A hostile file makes the parser slow or fills the memory. The size limits hold that, and a file beyond them is searched as text.
- A user's own pattern goes silent. It does not, because its default is the old meaning.

## Limits that stay

- `getattr(os, "system")` and other hidden names are not found, as before.
- An import counts for the whole file, also where another function uses the same name.
- The path of a module is part of a name, so each use of `from airport.terminal import Gate` is reported.
- A dangerous file named as a test is `low` even when an agent imports it.

## Out of scope

The other checks also search line by line. SA009 (SQL in `execute`), SA007 (`load_tools`), SA006 (`traceback`) and SA002 (one `if not` anywhere counts as validation for all tools) would gain from the same tree. SA001, SA008 and SA010 look for text, and would gain only in telling a comment from code.
