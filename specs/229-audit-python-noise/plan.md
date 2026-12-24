# Plan

## Part 1

- `ziran/application/static_analysis/python_names.py` parses a file (`parse_python`) and lists the names each line uses (`used_names`). It walks the tree with a stack of its own, so deep code cannot end the audit.
- `DangerousToolCheck.match` is `line` or `name`. The five built-in checks set `name`.
- `StaticAnalyzer.analyze_file` gives the names to the existing runner. A check with `match: name` searches them; all else is as before, one finding per line.
- `StaticAnalyzer.analyze_directory` marks test code by its path below the scanned folder.
- The fixtures in `tests/fixtures/audit_noise/` are written for this change. A line that must stay a finding ends in `# SA003`.

## What part 2 finds ready

`parse_python` returns the tree or None under the size limit, and the fixtures hold an agent for each of the three SDKs. Nothing in part 1 finds agents or connects them to tools.

## Assumptions

- A line of noise costs less than a missed tool, so a function that no agent seems to use keeps its severity. Part 2 can overturn this when it knows the agents.
- Test code is `low`. A project that ships agents in files named `test_*.py` would overturn this.
- 1 MiB is enough for a source file. It is also the limit for a script of a skill. Parsing the worst file we tried of that size took 4 seconds and 800 MB.

## Rollback

Revert the pull request. Nothing is stored in the new form. A configuration that sets `match` still loads, since unknown keys are ignored.
