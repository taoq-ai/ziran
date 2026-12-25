# Follow the tools of a Python agent into other files of the folder

Follows on specs 229 (combinations of Python agents) and 255 (the baseline).

In our words: most LangGraph and CrewAI projects keep their tools in `tools.py` and the agent in another file. The audit read one file at a time, so it could only say that such an agent was not read in full. Now it looks up the import in the folder that it audits, and judges the agent as if its tools stood beside it.

## Acceptance

- Given a LangGraph template layout with `tools.py` and `agent.py`, when `ziran audit` runs on the folder, then a read-to-send combination is reported with the agent's name.
- Given an import that leaves the audited folder, when the audit runs, then the file is not opened and the agent is named as not read in full.

## Rules

- FR-001: `from x import y`, `import x` with `x.y`, both with a new name, relative imports, and a name that an `__init__.py` or another file hands on are followed. What they lead to goes through the same code as a tool of the same file. There is no second reader.
- FR-002: A relative import is looked up from the folder of its file. An absolute one is looked up in the audited folder, its `src/`, and each folder between the audited folder and the file. `sys.path`, installed packages and `PYTHONPATH` play no part, and nothing is imported or run.
- FR-003: A module that fits no file, or two, is not followed.
- FR-004: Only a regular file is opened whose path, with all links followed, is in the audited folder and in no folder that the audit skips. `ziran audit one_file.py` follows nothing.
- FR-005: An absolute import of a library that the reader of tools knows (Python's own, the SDKs, and those in its tables) keeps its meaning, in both forms of `import`, whatever file has its name. When a file has the name that is used, that is a gap too. `agents.<module>.<name>` is followed, since many projects call their own folder `agents`.
- FR-006: What is not followed stays the gap that it was. Other files only add: each row that the file of an agent gives alone is reported, and the file is read alone once more to make sure of it. The two readings are compared agent by agent, so the row of one agent never stands for that of another, and an agent for which other files leave no steps is still named.
- FR-007: The row stays at the file and line of the agent. An effect, and a tool with a gap, name the file when it is another one.
- FR-008: Each followed file has the limits of spec 229 for size and nesting, and is parsed once for all agents of a run, besides its own audit. A name is followed through 20 files. The files that the agents of one file pull in share one limit, and so do all files of a run.
- FR-009: A limit of FR-008 is a gap that names the limit. What is too large only because of other files is a gap too, and does not fail the audit, as it did not before. An agent that is too large in its own file still fails it.
- FR-010: The rows, severities and exit codes of agents whose tools are all in their file stay as they are.

## How this fails

- A link or a `..` leads the audit to a file outside the folder. Each has a test that looks at what was opened.
- A folder of files that import each other keeps the audit busy for hours. Work is counted over the whole run.
- A file named `requests.py` hides what the real library does, or the wrong one of two `tools.py` is read, and an agent reads as clean. Hence FR-003 and FR-005.

## Assumptions

- A limit that other files cause is no failed audit. A user could not make it pass: a baseline does not accept it, and the file can belong to somebody else. A wish to gate on it would overturn this.
- An agent keeps its name when that comes from another file (`name=NAME`): a baseline knows an agent by its name.
- Two files that fit are a gap also where Python would pick one, since the audit does not know where the program is started.

## Limits

- `from tools import *` is not followed.
- What a third file puts into a list or a module, as `registry.TOOLS.append(send)` or `state.client = Client()` do, is not seen. Neither is `tools.TOOLS.append(send)` for an agent that uses `from tools import TOOLS`.
- An absolute import in a file more than 30 folders deep is a gap.
- When the audited folder is the package itself (`ziran audit src/my_agent`), `from my_agent.tools import x` leaves the folder. `from .tools import x` does not.
- The scripts of a skill follow nothing.
- A module named like one of Python's library, such as `calendar`, that is not in the folder is taken for that library, as before.
