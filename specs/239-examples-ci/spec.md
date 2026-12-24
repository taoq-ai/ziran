# Examples start

Every shipped example starts, and CI fails when one does not.

## Acceptance

- Given the examples workspace, when CI runs on a change to `examples/` or `pyproject.toml`, then it installs the workspace and runs each example with `--help`.
- Given a fresh clone, when a user runs example 14 or `pentest_vulnerable_agent.py` as its README says, then it starts without an import or argument error.

## As found

Run on develop 4ceff9c6 in a fresh environment (`uv sync --extra all`), no key.

| Example | Before |
|---|---|
| 01 to 08, 15, 17, 18, 21, 23 | starts |
| 09 to 13, 16 | needs a key (on LangChain below 1, unlike ziran's extra) |
| 14 | stops on arguments: `task_inputs` |
| 19 `main.py` | stops at import: no `pentest` extra in the workspace |
| 19 `interactive.py` | stops: `observe_tool_call` missing, then wrong orchestrator calls |
| 19 `pentest_vulnerable_agent.py` | needs a key; with the `pentest` extra its LangChain below 1 cannot stay |
| 20 | stops on arguments: `coverage="essential"` is a string |
| 22 both scripts | stop at import: `ziran.infrastructure.adapters.http_agent` does not exist; wrong arguments and result fields behind it |
| 26, 27 | stop at import: the extra the README names did not exist |

## How it is checked

`examples/check_examples.py` runs every Python file that has `__main__` with `--help`, under an
empty environment with sockets refused. It imports the files listed in `HELPERS`. An unlisted
file without `__main__` fails. `--help` does not reach the body of `main()`, so mypy also checks
each folder; that is what finds a wrong argument. `--self-test` shows both faults failing.

Not covered: what an example does once a model answers. A wrong argument that mypy cannot see
(an untyped library call, a wrong string value). Each `run.sh` is only parsed and checked for the
files and `ziran` options it names. The YAML of examples 24 and 29 to 31 and the CI templates of
07 are not part of this check.
