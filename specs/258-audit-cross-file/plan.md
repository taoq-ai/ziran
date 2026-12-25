# Plan

- `static_analysis/python_imports.py`, new: `Folder` finds and reads the files of the audited folder, with the border and the limits of a run. `ImportedNames` is `Names` with one step more: an import that leads to a file of the folder is replaced by what the name is there. The index of that file is copied into the one of the agent's file, so all code after it works on nodes of both.
- `static_analysis/python_scopes.py`: another file is a `Module` node that `origins` can pass, and a `Bound` says how many modules a dotted name passed.
- `static_analysis/python_agents.py`: `SourceFile` builds on `ImportedNames`. An agent that a limit cut short is read once more without other files, to see whether the limit is its own.
- `static_analysis/python_tools.py`: a line can carry the name of its file.
- `static_analysis/python_agent_audit.py`, `analyzer.py`: `analyze_directory` hands the folder down. `analyze_file` alone has none.
- Docs: static analysis guide, CLI reference, changelog.
- `tests/unit/test_audit_cross_file.py`: each rule through `ziran audit` on real files.

No option or dependency is added.
