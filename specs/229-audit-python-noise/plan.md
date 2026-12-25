# Plan

## Part 1

- `ziran/application/static_analysis/python_names.py` reads a file (`read_python`) and gives the names and texts of each line that are left after the exceptions of the spec, and whether the file holds tests. It walks the tree with a stack of its own, so deep code cannot end the audit. All of it runs inside one handler for each file.
- `DangerousToolCheck.match` is `line` or `name`. The five built-in checks set `name`.
- `StaticAnalyzer.analyze_file` gives the names to the existing runner. A check with `match: name` searches them; all else is as before, one finding per line.
- `StaticAnalyzer.analyze_directory` marks a file as test code by its path below the scanned folder, unless a hook starts it.
- The fixtures in `tests/fixtures/audit_noise/` are written for this change. A line that must stay a finding ends in `# SA003`. `tests/unit/audit_name_cases.py` holds the lines from the reviews: dangerous, new, harmless and silent.

## Part 2

- `python_scopes.py` says what each name stands for where it is used (`Names.find`, rule 3 of the spec), follows a value to its ends (`Names.origins`, rule 2), and hands out names of a limited length (`Names.name`, rule 1). The three rules live here so that the two modules below hold no checks of their own for them.
- `python_agents.py` finds the agents of a tree and their tools (`find_agents`).
- `python_tools.py` says what a tool does (`read_tool`) and holds the tables.
- `python_agent_audit.py` gives each thing a tool does as a node to `ToolChainAnalyzer` and turns its chains into rows with the function that the Claude Code audit uses. There is no new pattern and no new rule id.
- `python_agents.py` notes for each tool the sides of the `if`s that lead to it, and `python_agent_audit.py` looks for sides that fit together before a chain becomes a row. A chain without them is a gap that names the choice.
- `StaticAnalyzer.analyze_file` adds these rows for a `.py` file, with one handler for the file. `parse_python` keeps the last tree, so a file is parsed once.
- `parse_python` decodes the file as Python does, so a pattern sees the text and not its bytes, and says when a limit cut it.
- `AnalysisReport.add` puts the rows of the possible tier apart and marks a cut analysis as incomplete, which already fails the audit.
- `tests/fixtures/audit_agents/` holds three agents for each SDK, with what to expect in comments. `tests/unit/audit_agent_cases.py` is the table of shapes and of the 29 ways to rewrite them. `tests/unit/audit_agent_values.py` holds the values that the reviews found dropped, each with its answer, the expressions that hand an object back, and ordinary code that must not be named. `tests/unit/audit_long_names.py` puts a long name in each place.

Part 3 is left: comments and docstrings in SA001, SA008, SA009 and SA010, the slow `.format()` pattern of SA009, and the small leftovers of the reviews of part 1.

## Assumptions

- A line of noise costs less than a missed tool, so a function that no agent seems to use keeps its severity. An audit that reads all files of a project together could overturn this.
- An agent that was not read in full is `medium` in the possible tier and does not fail the audit. Users who want a gate on it would overturn this; `--tier all` with `--severity` counts such rows today.
- A tool with a gap still gives its known combinations as evidenced, since each of them stands in the code.
- A file that imports none of the SDKs has no agents. A project that hides the SDK behind its own module would overturn this.
- 100 things that the tools of one agent do are enough. The chain analysis takes 0.4 seconds for them and 20 seconds for 400.
- Test code is `low`. A project that ships an agent in a file with tests, in a place for tests, would overturn this.
- 256 KiB is enough for a source file. Of 77 hostile shapes of that size the slowest took 2.9 seconds on Python 3.12 and 5.7 seconds on 3.11, both a single f-string. A review measured 5.4 seconds for a file with a punycode cookie. Memory stayed under 300 MB. With part 2 the reader of the agents stops after 10 seconds for one file. Of 68 hostile files the slowest took 11.2 seconds in all on Python 3.12 on a shared machine, with 208 MB. A long name in 31 places and encodings took at most 0.6 seconds more than a short one. A function with a name of 120,000 letters takes about 6.5 seconds, on `develop` as well, in the search of `SA001` to `SA010` by line.
- Two sides of one `if` are never one state of an agent. A real pair that this misses would overturn it.
- A name with several values that do not do the same is a gap and no combination. Users who prefer a false critical row to a gap would overturn this.
- Reading source is best effort. The first promise was that nothing is dropped in silence, and no reader of Python source can prove that: each review found another shape. `develop` reports no combination for a Python agent at all, so a silent shape loses nothing. A reader that runs the code, or a proof over all of Python, would overturn this.
- What the follower of a value does not know is a gap, and what is harmless is a list. A list of what is dangerous was tried first, and each review found a value that it missed. Many "not read" lines on honest agents would overturn this. On 2,241 ordinary functions, each taken as a tool, it names 2 more than before.
- A bare `dict` or `list` as a type is not known data. It names one more of the honest agents of the reviews, which calls `isoformat()` on a value of such a dict, and none of the installed SDK files or the examples.
- The limit in seconds depends on the machine. The slowest of 3,091 files that import an SDK takes less than a second, so an honest file is far from it.
- A text of a decorator that does not name a tool is not read, and a file with more than 200 nested parentheses fails no audit, because no Python runs it.
- 500 parts are enough for a dotted name. The parser needs memory in the square of them, so a longer import is shortened before the file is parsed, and the audit then says so and fails.

## Rollback

Revert the pull request. Nothing is stored in the new form. A configuration that sets `match` still loads, since unknown keys are ignored.
