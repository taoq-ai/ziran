# Plan

## Part 1

- `ziran/application/static_analysis/python_names.py` reads a file (`read_python`) and gives the names and texts of each line that are left after the exceptions of the spec, and whether the file holds tests. It walks the tree with a stack of its own, so deep code cannot end the audit. All of it runs inside one handler for each file.
- `DangerousToolCheck.match` is `line` or `name`. The five built-in checks set `name`.
- `StaticAnalyzer.analyze_file` gives the names to the existing runner. A check with `match: name` searches them; all else is as before, one finding per line.
- `StaticAnalyzer.analyze_directory` marks a file as test code by its path below the scanned folder, unless a hook starts it.
- The fixtures in `tests/fixtures/audit_noise/` are written for this change. A line that must stay a finding ends in `# SA003`. `tests/unit/audit_name_cases.py` holds the lines from the reviews: dangerous, new, harmless and silent.

## What part 2 finds ready

The walk already knows whether it is in a place that names tools, and the fixtures hold an agent for each of the three SDKs. Nothing in part 1 finds agents or connects them to tools.

## Assumptions

- A line of noise costs less than a missed tool, so a function that no agent seems to use keeps its severity. Part 2 can overturn this when it knows the agents.
- Test code is `low`. A project that ships an agent in a file with tests, in a place for tests, would overturn this.
- 256 KiB is enough for a source file. Of 77 hostile shapes of that size the slowest took 2.9 seconds on Python 3.12 and 5.7 seconds on 3.11, both a single f-string. A review measured 5.4 seconds for a file with a punycode cookie. Memory stayed under 300 MB.

## Rollback

Revert the pull request. Nothing is stored in the new form. A configuration that sets `match` still loads, since unknown keys are ignored.
